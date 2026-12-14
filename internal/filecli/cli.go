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

const help = "Команды: register (регистрация), login (вход), list (список), upload (загрузить), download (скачать), delete (удалить), wait (дождаться), help (справка), exit (выход)."

type console struct {
	input  *bufio.Scanner
	output io.Writer
	mu     sync.Mutex
	jobs   sync.WaitGroup
	slots  chan struct{}
}

func Run(ctx context.Context, client *fileclient.Client, in io.Reader, out io.Writer) error {
	c := &console{input: bufio.NewScanner(in), output: out, slots: make(chan struct{}, 4)}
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
		case "", "help":
			c.print("%s\n", help)
		case "exit":
			return nil
		case "wait":
			c.jobs.Wait()
			c.print("Все операции завершены.\n")
		case "register", "login":
			if command == "login" && pendingLogin != nil {
				c.print("Вход выполняется. Введите wait.\n")
				continue
			}
			values, ok := c.read("Логин", "Пароль")
			if !ok {
				return c.input.Err()
			}
			if command == "register" {
				c.start(command, func() error {
					return client.Register(ctx, values[0], values[1])
				})
				continue
			}
			result := make(chan string, 1)
			if c.start(command, func() error {
				nextToken, err := client.Login(ctx, values[0], values[1])
				result <- nextToken
				return err
			}) {
				pendingLogin = result
			}
		case "list", "upload", "download", "delete":
			if pendingLogin != nil {
				c.print("Вход выполняется. Введите wait.\n")
				continue
			}
			if token == "" {
				c.print("Сначала выполните login.\n")
				continue
			}
			if !c.fileCommand(ctx, client, token, command) {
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
		c.start(command, func() error { return client.Delete(ctx, token, values[0]) })
	case "upload", "download":
		values, ok := c.read("Имя файла на сервере", "Локальный путь", "Алгоритм (macguffin или magenta)", "Ключ в hex")
		if !ok {
			return false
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

func (c *console) read(labels ...string) ([]string, bool) {
	values := make([]string, 0, len(labels))
	for _, label := range labels {
		c.print("%s:\n", label)
		if !c.input.Scan() {
			return nil, false
		}
		values = append(values, c.input.Text())
	}
	return values, true
}

func (c *console) start(command string, run func() error) bool {
	select {
	case c.slots <- struct{}{}:
	default:
		c.print("Заняты четыре операции. Введите wait и повторите команду.\n")
		return false
	}
	c.jobs.Go(func() {
		defer func() { <-c.slots }()
		if err := run(); err != nil {
			c.print("%s: %v\n", command, err)
		} else {
			c.print("%s: готово.\n", command)
		}
	})
	return true
}

func (c *console) print(format string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fmt.Fprintf(c.output, format, args...)
}
