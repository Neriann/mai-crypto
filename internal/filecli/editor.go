package filecli

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"coursework/internal/validation"
	"github.com/gdamore/tcell/v2"
)

var commands = strings.Fields("help login register logout list upload download delete operations status resume cancel wait sync exit")
var fields = map[string][]string{
	"login": {"Логин", "Пароль"}, "register": {"Логин", "Пароль"},
	"upload":   {"Имя на сервере", "Путь к исходнику", "Алгоритм", "Ключ hex"},
	"download": {"Имя на сервере", "Путь назначения", "Алгоритм", "Ключ hex"},
	"delete":   {"Имя на сервере"},
	"status":   {"operation_id"}, "resume": {"operation_id"},
	"cancel": {"#задача или operation_id"},
	"logout": {"cancel / wait / Esc"},
}

func (u *terminal) field() string {
	if u.form == "" {
		return ""
	}
	if u.resumeAlgorithm != "" {
		return "Ключ hex"
	}
	return fields[u.form][len(u.values)]
}
func (u *terminal) secret() bool      { return u.field() == "Пароль" || u.field() == "Ключ hex" }
func (u *terminal) setInput(s string) { clear(u.input); u.input = []rune(s); u.cursor = len(u.input) }
func (u *terminal) reset() {
	u.setInput("")
	u.resumeAlgorithm = ""
	u.form = ""
	u.values = nil
	u.hint = ""
	u.index = len(u.history)
	u.draft = ""
}
func (u *terminal) key(e *tcell.EventKey) {
	if u.paste && e.Key() != tcell.KeyRune {
		return
	}
	switch e.Key() {
	case tcell.KeyPgUp:
		u.scroll += 4
		return
	case tcell.KeyPgDn:
		u.scroll = max(0, u.scroll-4)
		return
	case tcell.KeyEsc, tcell.KeyCtrlC:
		if u.barrier == "sync" || u.barrier == "wait" {
			u.barrier = ""
			u.note(warning, "! Ожидание прервано. Задачи продолжаются.")
			return
		}
		if u.form != "" {
			u.note(muted, "↩ "+u.form+" · ввод отменён")
		}
		u.reset()
		return
	case tcell.KeyEnter:
		if u.barrier != "" {
			return
		}
		u.scroll = 0
		value := string(u.input)
		u.setInput("")
		u.hint = ""
		if u.form != "" {
			u.submit(value)
		} else {
			u.command(strings.TrimSpace(value))
		}
		return
	case tcell.KeyLeft:
		u.cursor = max(0, u.cursor-1)
	case tcell.KeyRight:
		u.cursor = min(len(u.input), u.cursor+1)
	case tcell.KeyHome, tcell.KeyCtrlA:
		u.cursor = 0
	case tcell.KeyEnd, tcell.KeyCtrlE:
		u.cursor = len(u.input)
	case tcell.KeyCtrlU:
		u.setInput("")
	case tcell.KeyBackspace, tcell.KeyBackspace2:
		if u.cursor > 0 {
			u.cursor--
			u.input = slices.Delete(u.input, u.cursor, u.cursor+1)
		}
	case tcell.KeyDelete:
		if u.cursor < len(u.input) {
			u.input = slices.Delete(u.input, u.cursor, u.cursor+1)
		}
	case tcell.KeyUp, tcell.KeyDown:
		if u.form != "" {
			return
		}
		if u.index == len(u.history) {
			u.draft = string(u.input)
		}
		if e.Key() == tcell.KeyUp {
			u.index = max(0, u.index-1)
		} else {
			u.index = min(len(u.history), u.index+1)
		}
		if u.index < len(u.history) {
			u.setInput(u.history[u.index])
		} else {
			u.setInput(u.draft)
		}
	case tcell.KeyTab:
		if u.form != "" {
			return
		}
		var matches []string
		for _, cmd := range commands {
			if strings.HasPrefix(cmd, string(u.input)) {
				matches = append(matches, cmd)
			}
		}
		if len(matches) == 1 {
			u.setInput(matches[0])
			u.hint = ""
		} else {
			u.hint = strings.Join(matches, "  ")
		}
	case tcell.KeyRune:
		if unicode.IsPrint(e.Rune()) && len(u.input) < 4096 {
			u.input = slices.Insert(u.input, u.cursor, e.Rune())
			u.cursor++
		}
	}
}
func (u *terminal) command(cmd string) {
	u.reset()
	if cmd == "" {
		return
	}
	if !slices.Contains(commands, cmd) {
		u.note(failure, "× Неизвестная команда · help для справки")
		return
	}
	u.history = append(u.history, cmd)
	u.index = len(u.history)
	u.note(accent, "› "+cmd)
	switch cmd {
	case "help":
		u.note(normal, terminalHelp)
		u.scroll = -1
		return
	case "wait":
		if len(u.jobs) > 0 {
			u.waits = append(u.waits, u.serial)
			u.note(muted, fmt.Sprintf("… Ожидаю в фоне задачи до #%d", u.serial))
		} else {
			u.note(normal, "Нет активных задач")
		}
		return
	case "sync", "exit":
		if len(u.jobs) > 0 || cmd == "exit" {
			u.barrier = cmd
		} else {
			u.note(normal, "Все задачи завершены")
		}
		return
	case "logout":
		if len(u.jobs) == 0 {
			u.revoke()
			return
		}
	case "login":
		if u.token != "" || u.busy("login") {
			u.note(warning, "! Вход уже выполнен или выполняется")
			return
		}
	case "register":
	default:
		if u.token == "" {
			u.note(warning, "! Сначала выполните login")
			return
		}
	}
	if fields[cmd] != nil {
		u.form = cmd
		return
	}
	u.start(cmd, nil)
}
func (u *terminal) submit(v string) {
	field := u.field()
	if field != "Пароль" && !strings.HasPrefix(field, "Путь") && field != "Имя на сервере" {
		v = strings.TrimSpace(v)
	}
	switch field {
	case "Логин":
		if !validation.ValidLogin(v) {
			u.hint = "1–64 символа: A–Z, a–z, 0–9, _ или -"
			return
		}
	case "Пароль":
		if len(v) < 8 || len(v) > 256 {
			u.hint = "Нужно от 8 до 256 байт"
			return
		}
	case "Имя на сервере":
		if !validation.ValidName(v) {
			u.hint = "Имя без каталогов, до 200 байт, начните с буквы или цифры"
			return
		}
	case "Путь к исходнику":
		if info, e := os.Stat(v); e != nil || !info.Mode().IsRegular() {
			u.hint = "Укажите существующий обычный файл"
			return
		}
	case "Путь назначения":
		if _, e := os.Lstat(v); v == "" || !os.IsNotExist(e) {
			u.hint = "Укажите новый путь без перезаписи"
			return
		}
		if info, e := os.Stat(filepath.Dir(v)); e != nil || !info.IsDir() {
			u.hint = "Каталог назначения не найден"
			return
		}
	case "Алгоритм":
		v = strings.ToLower(v)
		if v != "magenta" && v != "macguffin" {
			u.hint = "Введите magenta или macguffin"
			return
		}
	case "Ключ hex":
		_, e := hex.DecodeString(v)
		if e != nil || len(v) != 32 && !(u.keyAlgorithm() == "magenta" && (len(v) == 48 || len(v) == 64)) {
			u.hint = u.keyHint()
			return
		}
	case "cancel / wait / Esc":
		if v != "wait" && v != "cancel" {
			u.hint = "Выберите cancel, wait или нажмите Esc"
			return
		}
		u.reset()
		if len(u.jobs) == 0 {
			u.revoke()
			return
		}
		u.barrier = v
		if v == "cancel" {
			for _, t := range u.jobs {
				if t.command != "cancel" {
					t.stopping = true
					t.cancel()
				}
			}
		}
		return
	case "operation_id", "#задача или operation_id":
		if u.form == "cancel" && strings.HasPrefix(v, "#") {
			id, _ := strconv.Atoi(v[1:])
			for _, t := range u.jobs {
				if t.id == id && t.command != "cancel" {
					t.stopping = true
					t.cancel()
					u.reset()
					u.note(muted, "… "+t.label()+" · запрошена остановка")
					return
				}
			}
			u.hint = "Нет такой активной задачи"
			return
		}
		if !validation.ValidID(v) {
			u.hint = "ID из operations · 32 строчные hex-цифры"
			return
		}
	}
	u.values = append(u.values, v)
	if u.form == "resume" && len(u.values) == 1 {
		u.resumeAlgorithm = u.client.DownloadAlgorithm(u.token, v)
	}
	if len(u.values) == u.steps() {
		cmd, args := u.form, u.values
		u.reset()
		u.start(cmd, args)
	}
}
func (u *terminal) keyHint() string {
	if u.keyAlgorithm() == "magenta" {
		return "MAGENTA · 32, 48 или 64 hex-цифры"
	}
	return "MacGuffin · 32 hex-цифры"
}

const terminalHelp = `
СЕАНС
  register   Создать аккаунт
  login      Войти
  logout     Выйти из аккаунта
  exit       Дождаться задач и закрыть
ФАЙЛЫ
  upload     Зашифровать и отправить файл
  download   Скачать и расшифровать в новый файл
  list       Список файлов
  delete     Удалить файл
ЗАДАЧИ
  operations История и локальные ID
  status     Проверить ID
  resume     Повторить отправку или скачивание по ID
  cancel     Остановить задачу или отменить операцию по ID
  wait       Уведомить в фоне
  sync       Дождаться в этом окне`

func (u *terminal) steps() int {
	if u.resumeAlgorithm != "" {
		return 2
	}
	return len(fields[u.form])
}
func (u *terminal) keyAlgorithm() string {
	if u.resumeAlgorithm != "" {
		return strings.ToLower(u.resumeAlgorithm)
	}
	return u.values[2]
}
