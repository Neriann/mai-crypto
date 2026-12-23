package filecli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	"coursework/internal/fileapi"
	"coursework/internal/fileclient"
	"golang.org/x/term"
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
    logout      Выйти (cancel, wait или пустая строка)

  ФАЙЛЫ · требуется вход
    list        Показать файлы на сервере
    upload      Зашифровать ключом аккаунта и загрузить файл
    download    Скачать и расшифровать ключом аккаунта
    delete      Удалить файл с сервера

  ФОНОВЫЕ ОПЕРАЦИИ
    operations  История сервера и локальные ID
    status      Проверить результат по ID
    resume      Повторить отправку или скачивание по ID
    cancel      Отменить операцию по ID
    wait        Сообщить о завершении текущих задач в фоне
    sync        Дождаться задач перед следующей командой

  НАВИГАЦИЯ
    help        Показать эту справку
    exit        Дождаться запущенных задач и закрыть клиент

  ────────────────────────────────────────────────────────────────
  До %d операций одновременно. После wait можно вводить команды.
  Параметры вводятся по одному в строке, пути с пробелами — без кавычек.
`, MAX_THREADS)

type console struct {
	tty    *os.File
	input  *bufio.Scanner
	output io.Writer
	mu     sync.Mutex
	jobs   sync.WaitGroup
	slots  chan struct{}
	tasks  []<-chan struct{}
}

func runText(ctx context.Context, client *fileclient.Client, in io.Reader, out io.Writer) error {
	c := &console{input: bufio.NewScanner(in), output: out, slots: make(chan struct{}, MAX_THREADS)}
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		c.tty = f
	}
	sessionCtx, cancelSession := context.WithCancel(ctx)
	defer func() { cancelSession() }()
	defer c.jobs.Wait()
	c.print("%s\n%s\n%s\n", help, keyStartHelp, keyExchangeHelp)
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
		case "", "help":
			c.print("%s\n%s\n%s\n", help, keyStartHelp, keyExchangeHelp)
		case "exit":
			return nil
		case "logout":
			cancelActive := false
			if len(c.slots) > 0 {
				values, ok := c.read("Есть активные задачи. cancel — отменить и выйти, wait — дождаться и выйти, пустая строка — остаться")
				if !ok {
					return c.input.Err()
				}
				switch strings.TrimSpace(values[0]) {
				case "cancel":
					cancelActive = true
				case "wait":
					if !c.block(ctx) {
						continue
					}
				default:
					c.print("Сеанс сохранён.\n")
					continue
				}
			}
			tasks := append([]<-chan struct{}(nil), c.tasks...)
			previousToken, previousLogin := token, pendingLogin
			token, pendingLogin = "", nil
			cancelSession()
			sessionCtx, cancelSession = newSession(ctx)
			c.print("Локальный сеанс завершён.\n")
			// Logout must work even when all four operation slots are occupied.
			c.launch(command, func() error {
				if previousLogin != nil {
					previousToken = <-previousLogin
				}
				if previousToken == "" {
					return nil
				}
				if cancelActive {
					waitTasks(tasks)
					for _, id := range client.Active(previousToken) {
						c.cancelOperation(ctx, client, previousToken, id)
					}
				}
				revoke, stop := context.WithTimeout(ctx, 10*time.Second)
				defer stop()
				if err := client.Logout(revoke, previousToken); err != nil {
					return fmt.Errorf("отзыв сессии не подтверждён: %w", err)
				}
				return nil
			})
		case "wait":
			tasks := append([]<-chan struct{}(nil), c.tasks...)
			c.print("Ожидание текущих операций в фоне. Можно вводить команды.\n")
			c.jobs.Go(func() {
				waitTasks(tasks)
				c.print("Операции, запущенные до wait, завершены.\n")
			})
		case "sync":
			if !c.block(ctx) {
				continue
			}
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
			if command == "register" {
				c.start(command, func() error {
					return client.Register(requestCtx, values[0], values[1])
				})
				continue
			}
			result := make(chan string, 1)
			if c.start(command, func() error {
				nextToken, err := client.Login(requestCtx, values[0], values[1])
				if err == nil && errors.Is(client.AccountKeyStatus(nextToken), fileclient.ErrAccountKeyMissing) {
					c.print("%s\n", fileclient.ErrAccountKeyMissing)
				}
				result <- nextToken
				return err
			}) {
				pendingLogin = result
			}
		case "list", "upload", "download", "delete", "operations", "status", "resume", "cancel",
			"key-init", "key-sync", "key-requests", "key-accept", "key-status", "key-confirm", "key-cancel":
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
	if labels, ok := keyFields[command]; ok {
		values, ok := c.read(labels...)
		if !ok {
			return false
		}
		for i := range values {
			values[i] = strings.TrimSpace(values[i])
		}
		run := func() error {
			text, err := executeKey(ctx, client, token, command, values, func(progress string) {
				c.print("%s\n", progress)
			})
			if text != "" {
				c.print("%s\n", text)
			}
			return err
		}
		if command == "key-cancel" {
			c.launch(command, run)
		} else {
			c.start(command, run)
		}
		return true
	}
	switch command {
	case "operations":
		c.start(command, func() error {
			list, remoteErr := client.Operations(ctx, token)
			ids, e := client.Local(token)
			if e != nil {
				return e
			}
			c.print("Локальные ID: %v\n", ids)
			if remoteErr != nil {
				return remoteErr
			}
			newestOperationsFirst(list)
			for _, o := range list {
				c.print("[%s] %s %s %s %d байт%s\n", o.Type, o.ID, o.Status, o.Name, o.Size, publicationWarning(o.Status))
			}
			return nil
		})
	case "status", "resume", "cancel":
		values, ok := c.read("operation_id")
		if !ok {
			return false
		}
		id := values[0]
		if command == "cancel" {
			c.launch(command, func() error { return c.cancelOperation(ctx, client, token, id) })
			return true
		}
		c.start(command, func() error {
			if command == "resume" {
				return client.Resume(ctx, token, id)
			}
			o, err := client.Operation(ctx, token, id, false)
			if err != nil {
				return err
			}
			c.print("[%s] %s %s %s %d байт\n", o.Type, id, o.Status, o.Name, o.Size)
			if o.Status == fileapi.PublicationUnknown {
				return fileclient.ErrPublicationUnknown
			}
			return nil
		})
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
			newestFilesFirst(files)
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
		c.start(command, func() error { return client.Delete(ctx, token, values[0]) })
	case "upload", "download":
		labels := []string{"Имя файла на сервере", "Локальный путь"}
		if command == "upload" {
			labels = append(labels, "Алгоритм (macguffin или magenta)")
		}
		values, ok := c.read(labels...)
		if !ok {
			return false
		}
		c.start(command, func() error {
			if command == "upload" {
				return client.UploadAccountFile(ctx, token, values[0], strings.TrimSpace(values[2]), values[1])
			}
			return client.DownloadAccountFile(ctx, token, values[0], values[1])
		})
	}
	return true
}

func (c *console) read(labels ...string) ([]string, bool) {
	values := make([]string, 0, len(labels))
	for _, label := range labels {
		c.print("%s:\n", label)
		var value string
		if c.tty != nil && label == "Пароль" {
			raw, err := secretLine(c.tty)
			if err != nil {
				c.print("Ошибка безопасного ввода.\n")
				return nil, false
			}
			value = string(raw)
			clear(raw)
		} else {
			if !c.input.Scan() {
				return nil, false
			}
			value = c.input.Text()
		}
		values = append(values, value)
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
		if err := run(); errors.Is(err, fileclient.ErrPublicationUnknown) {
			c.print("%s: предупреждение: %v\n", command, err)
		} else if err != nil {
			c.print("%s: %s\n", command, taskErrorText(command, err))
		} else if command != "key-confirm" {
			c.print("%s: готово.\n", command)
		}
	})
}

func taskErrorText(command string, err error) string {
	var response *fileclient.ResponseError
	if command == "login" && errors.As(err, &response) && response.Status == http.StatusTooManyRequests {
		if response.RetryAfter > 0 {
			return fmt.Sprintf("Слишком много попыток входа. Повторите попытку через %d сек.", response.RetryAfter)
		}
		return "Слишком много попыток входа. Повторите попытку позже."
	}
	return err.Error()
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

func (c *console) cancelOperation(ctx context.Context, client *fileclient.Client, token, id string) error {
	req, stop := context.WithTimeout(ctx, 8*time.Second)
	defer stop()
	o, err := client.Operation(req, token, id, true)
	if errors.Is(err, fileclient.ErrPublicationUnknown) {
		return err
	}
	if err != nil {
		c.print("%s: результат отмены неизвестен, проверьте status после входа.\n", id)
		return err
	}
	c.print("[%s] %s: %s\n", o.Type, id, o.Status)
	return nil
}

// Run cancels the previous scope on logout and the final one on return.
func newSession(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithCancel(ctx)
}
func (c *console) block(ctx context.Context) bool {
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	defer signal.Stop(interrupt)
	for _, done := range c.tasks {
		select {
		case <-done:
		case <-ctx.Done():
			return false
		case <-interrupt:
			c.print("Ожидание прервано. Задачи продолжаются, для отмены используйте logout.\n")
			return false
		}
	}
	return true
}
