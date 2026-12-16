package filecli

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"sync"

	"coursework/internal/fileclient"
)

const (
	MAX_THREADS = 4
)

var help = fmt.Sprintf(`
Файловый клиент
  ────────────────────────────────────────────────────────────────

  УЧЁТНАЯ ЗАПИСЬ
    register    Создать учётную запись
    login       Войти в систему
    logout      Выйти и отменить текущие запросы

  ФАЙЛЫ · требуется вход
    list        Показать файлы на сервере
    upload      Зашифровать и загрузить файл
    download    Скачать и расшифровать файл
    delete      Удалить файл с сервера

  ФОНОВЫЕ ОПЕРАЦИИ
    wait        Сообщить о завершении текущих задач в фоне
    sync        Дождаться задач перед следующей командой

  НАВИГАЦИЯ
    back        Отменить ввод параметров и вернуться к командам
    help        Показать эту справку
    exit        Дождаться запущенных задач и закрыть клиент

  ────────────────────────────────────────────────────────────────
  До %d операций одновременно. После wait можно вводить команды.
  Параметры вводятся по одному в строке, пути с пробелами — без кавычек.
`, MAX_THREADS)

type console struct {
	input  *bufio.Scanner
	output io.Writer
	mu     sync.Mutex
	jobs   sync.WaitGroup
	slots  chan struct{}
	tasks  []<-chan struct{}
}

func Run(ctx context.Context, client *fileclient.Client, in io.Reader, out io.Writer) error {
	c := &console{input: bufio.NewScanner(in), output: out, slots: make(chan struct{}, MAX_THREADS)}
	sessionCtx, cancelSession := context.WithCancel(ctx)
	defer func() { cancelSession() }()
	defer c.jobs.Wait()
	c.print("%s\n", help)
	var token string
	var pendingLogin chan string
	for c.input.Scan() {
		if pendingLogin != nil {
			select {
			case token = <-pendingLogin:
				pendingLogin = nil
			default:
			}
		}
		switch command := strings.TrimSpace(c.input.Text()); command {
		case "", "help", "back":
			c.print("%s\n", help)
		case "exit":
			return nil
		case "logout":
			previousToken, previousLogin := token, pendingLogin
			token, pendingLogin = "", nil
			cancelSession()
			sessionCtx, cancelSession = context.WithCancel(ctx)
			c.print("Локальный сеанс завершён, текущие запросы отменены.\n")
			// Logout must work even when all four operation slots are occupied.
			c.launch(command, func() error {
				if previousLogin != nil {
					previousToken = <-previousLogin
				}
				if previousToken == "" {
					return nil
				}
				return client.Logout(ctx, previousToken)
			})
		case "wait":
			tasks := append([]<-chan struct{}(nil), c.tasks...)
			c.print("Ожидание текущих операций в фоне. Можно вводить команды.\n")
			c.jobs.Go(func() {
				waitTasks(tasks)
				c.print("Операции, запущенные до wait, завершены.\n")
			})
		case "sync":
			waitTasks(c.tasks)
			c.print("Все операции завершены.\n")
		case "register", "login":
			if command == "login" && pendingLogin != nil {
				c.print("Вход выполняется. Дождитесь результата или введите sync.\n")
				continue
			}
			if command == "login" && token != "" {
				c.print("Вы уже вошли. Для смены сеанса выполните logout.\n")
				continue
			}
			requestCtx := sessionCtx
			values, ok := c.read("Логин", "Пароль")
			if !ok {
				return c.input.Err()
			}
			if values == nil {
				continue
			}
			if command == "register" {
				c.start(command, func() error {
					return client.Register(requestCtx, values[0], values[1])
				})
				continue
			}
			result := make(chan string, 1)
			if c.start(command, func() error {
				nextToken, err := client.Login(requestCtx, values[0], values[1])
				result <- nextToken
				return err
			}) {
				pendingLogin = result
			}
		case "list", "upload", "download", "delete":
			if pendingLogin != nil {
				c.print("Вход выполняется. Дождитесь результата или введите sync.\n")
				continue
			}
			if token == "" {
				c.print("Сначала выполните login.\n")
				continue
			}
			if !c.fileCommand(sessionCtx, client, token, command) {
				return c.input.Err()
			}
		default:
			c.print("Неизвестная команда. Введите help.\n")
		}
	}
	return c.input.Err()
}

func (c *console) fileCommand(ctx context.Context, client *fileclient.Client, token, command string) bool {
	switch command {
	case "list":
		c.start(command, func() error {
			files, err := client.List(ctx, token)
			if err != nil {
				return err
			}
			var lines strings.Builder
			if len(files) == 0 {
				lines.WriteString("Файлов пока нет.\n")
			}
			for _, file := range files {
				fmt.Fprintf(&lines, "%s\t%d байт\n", file.Path, file.Size)
			}
			c.print("%s", lines.String())
			return nil
		})
	case "delete":
		values, ok := c.read("Имя файла на сервере")
		if !ok {
			return false
		}
		if values == nil {
			return true
		}
		c.start(command, func() error { return client.Delete(ctx, token, values[0]) })
	case "upload", "download":
		values, ok := c.read("Имя файла на сервере", "Локальный путь", "Алгоритм (macguffin или magenta)", "Ключ в hex")
		if !ok {
			return false
		}
		if values == nil {
			return true
		}
		key, err := hex.DecodeString(strings.TrimSpace(values[3]))
		if err != nil || len(key) == 0 {
			c.print("Введите ключ шестнадцатеричными парами.\n")
			return true
		}
		c.start(command, func() error {
			if command == "upload" {
				return client.UploadFile(ctx, token, values[0], values[2], key, values[1])
			}
			return client.DownloadFile(ctx, token, values[0], values[2], key, values[1])
		})
	}
	return true
}

// A nil result with ok=true means back; ok=false means EOF or a read error.
func (c *console) read(labels ...string) ([]string, bool) {
	values := make([]string, 0, len(labels))
	for _, label := range labels {
		c.print("%s:\n", label)
		if !c.input.Scan() {
			return nil, false
		}
		if strings.TrimSpace(c.input.Text()) == "back" {
			c.print("Команда отменена. Введите команду или help.\n")
			return nil, true
		}
		values = append(values, c.input.Text())
	}
	return values, true
}

func (c *console) start(command string, run func() error) bool {
	select {
	case c.slots <- struct{}{}:
	default:
		c.print("Заняты четыре операции. Дождитесь результата и повторите команду.\n")
		return false
	}
	c.launch(command, func() error {
		defer func() { <-c.slots }()
		return run()
	})
	return true
}

func (c *console) launch(command string, run func() error) {
	// Only the input loop owns tasks. Keep unfinished operations for wait snapshots.
	active := c.tasks[:0]
	for _, task := range c.tasks {
		select {
		case <-task:
		default:
			active = append(active, task)
		}
	}
	done := make(chan struct{})
	c.tasks = append(active, done)
	c.jobs.Go(func() {
		defer close(done)
		if err := run(); err != nil {
			c.print("%s: %v\n", command, err)
		} else {
			c.print("%s: готово.\n", command)
		}
	})
}

func waitTasks(tasks []<-chan struct{}) {
	for _, done := range tasks {
		<-done
	}
}

func (c *console) print(format string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fmt.Fprintf(c.output, format, args...)
}
