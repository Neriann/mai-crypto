package filecli

import (
	"fmt"
	"strings"
	"time"
	"unicode"

	"coursework/internal/fileclient"
	"github.com/gdamore/tcell/v2"
	"github.com/mattn/go-runewidth"
)

var width = runewidth.StringWidth

func clip(text string, w int) string {
	if w <= 0 {
		return ""
	}
	return runewidth.Truncate(text, w, "…")
}
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
}
func (u *terminal) style(k tone) tcell.Style {
	style := tcell.StyleDefault
	if !u.mono {
		palette := [...]string{"", "#78bde8", "#72c7a6", "#e7bc74", "#f38789", "#93a3b8"}
		if palette[k] != "" {
			style = style.Foreground(tcell.GetColor(palette[k]))
		}
	}
	return style.Bold(k == accent || k == failure || k == warning)
}

type canvas struct {
	tcell.Screen
	x, w int
}

func (c canvas) put(y int, text string, s tcell.Style) {
	x := c.x
	for _, r := range clean(text) {
		n := runewidth.RuneWidth(r)
		if n == 0 {
			if x > c.x {
				prev, comb, style, _ := c.GetContent(x-1, y)
				c.SetContent(x-1, y, prev, append(comb, r), style)
			}
			continue
		}
		if x+n > c.x+c.w {
			return
		}
		c.SetContent(x, y, r, nil, s)
		x += n
	}
}
func volume(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d Б", n)
	}
	size := float64(n)
	for _, unit := range []string{"КиБ", "МиБ", "ГиБ", "ТиБ"} {
		size /= 1024
		if size < 1024 || unit == "ТиБ" {
			return fmt.Sprintf("%.1f %s", size, unit)
		}
	}
	return ""
}
func meter(v fileclient.Snapshot, now time.Time, w int) string {
	if v.Stage == "" {
		return "подготовка"
	}
	if v.Stage == fileclient.Confirm || v.Stage == fileclient.Publish {
		return v.Stage + " · " + volume(v.Bytes)
	}
	spin := []rune("◐◓◑◒")[uint64(now.UnixMilli()/200)%4]
	mark := string(spin)
	detail := volume(v.Bytes)
	if v.Total > 0 {
		pct := min(100, int(100*float64(v.Bytes)/float64(v.Total)))
		mark = fmt.Sprintf("%d%%", pct)
		if w >= 52 {
			detail += " / " + volume(v.Total)
		}
		if w >= 76 {
			mark = strings.Repeat("━", pct/10) + strings.Repeat("─", 10-pct/10) + " " + mark
		}
	}
	base := fmt.Sprintf("%s  %s  %s", v.Stage, mark, detail)
	elapsed := now.Sub(v.Started).Seconds()
	if elapsed >= 1 && v.Bytes > 0 && (v.Total <= 0 || v.Bytes < v.Total) {
		speed := float64(v.Bytes) / elapsed
		extra := "  " + volume(int64(speed)) + "/с"
		if v.Total > 0 {
			extra += "  ≈" + (time.Duration(float64(v.Total-v.Bytes)/speed)*time.Second + time.Second).String()
		}
		if width(base+extra) <= w {
			base += extra
		}
	}
	return base
}
func (u *terminal) taskRows(t *task, w int, now time.Time, roomy bool) []string {
	title := t.label()
	v := t.progress.Snapshot()
	if t.stopping {
		return []string{clip(title, w-10) + " · отмена"}
	}
	if t.command != "upload" && t.command != "download" && t.command != "resume" {
		return []string{clip(title, w)}
	}
	direction := "↑"
	if t.command == "download" || t.progress.Operation().Type == "download" {
		direction = "↓"
	}
	title = strings.Replace(title, t.command, direction, 1)
	m := meter(v, now, w-2)
	if roomy {
		return []string{clip(title, w), clip("  "+m, w)}
	}
	if w-width(m) < 10 {
		m = meter(v, now, 0)
	}
	return []string{clip(title, max(6, w-width(m)-2)) + "  " + m}
}
func (u *terminal) prompt() (string, string) {
	if u.barrier != "" {
		switch u.barrier {
		case "sync", "wait":
			return u.barrier, "Ожидание · Esc прервать ожидание"
		case "exit":
			return "exit", "Завершение после текущих задач"
		default:
			return "logout", "Завершение сеанса…"
		}
	}
	if u.form == "" {
		if u.hint != "" {
			return "Команда", "! " + u.hint
		}
		return "Команда", "Tab дополнить · ↑ ↓ история · PgUp журнал · help справка"
	}
	tip := "Esc назад"
	switch u.field() {
	case "Пароль":
		tip = "8–256 байт · ввод скрыт"
	case "Ключ hex":
		tip = u.keyHint()
	case "Алгоритм":
		tip = "macguffin или magenta"
	case "cancel / wait / Esc":
		tip = "cancel отменить и выйти · wait дождаться · Esc остаться"
	case "#задача или operation_id":
		tip = "#3 остановить задачу · ID отменить операцию"
	}
	if u.hint != "" {
		tip = "! " + u.hint
	}
	return fmt.Sprintf("%s %d/%d · %s", u.form, len(u.values)+1, u.steps(), u.field()), tip
}
func (u *terminal) draw(screen tcell.Screen, now time.Time) {
	sw, h := screen.Size()
	rows := h
	if sw <= 0 || h <= 0 {
		return
	}
	pad := 0
	if sw >= 44 {
		pad = 2
	}
	c := canvas{screen, pad, sw - 2*pad}
	w := c.w
	screen.Clear()
	state := "гость"
	if u.user != "" {
		state = u.user
	} else if u.busy("login") {
		state = "вход…"
	}
	state = clip(state, max(4, w/3))
	left := clip("Secure File Storage", w-width(state)-1)
	c.put(0, left+strings.Repeat(" ", max(1, w-width(left)-width(state)))+state, u.style(accent))
	label, tip := u.prompt()
	if h >= 3 {
		if (u.form != "" || u.barrier != "") && width(label)+width(tip)+3 > w && h >= 6 {
			c.put(h-3, clip(label, w), u.style(accent))
			h--
			label = ""
		}
		line := tip
		if label != "" {
			line = label + "   " + tip
		}
		k := muted
		if u.hint != "" {
			k = warning
		}
		c.put(rows-2, clip(line, w), u.style(k))
	}

	input := u.input
	if u.secret() {
		input = []rune(strings.Repeat("•", len(input)))
	}
	offset := 0
	cw := 0
	for i := u.cursor - 1; i >= 0; i-- {
		n := runewidth.RuneWidth(input[i])
		if cw+n > w-3 {
			offset = i + 1
			break
		}
		cw += n
	}
	c.put(rows-1, "› "+string(input[offset:]), u.style(normal).Bold(true))
	screen.ShowCursor(min(sw-1, pad+2+cw), rows-1)
	end := h - 2
	if len(u.jobs) > 0 {
		roomy := end >= len(u.jobs)*2+5
		var lines []string
		for _, t := range u.jobs {
			lines = append(lines, u.taskRows(t, w, now, roomy)...)
		}
		first := max(1, end-len(lines))
		for i, line := range lines {
			if first+i >= end {
				break
			}
			c.put(first+i, line, u.style(normal))
		}
		end = first
		if end > 2 {
			end--
			c.put(end, fmt.Sprintf("ЗАДАЧИ  %d  %s", len(u.jobs), strings.Repeat("─", w)), u.style(accent))
		}
	}
	if end > 1 {
		history := u.lines(w)
		top := 1
		if end >= 5 {
			top++
		}
		count := end - top
		if len(u.log) == 1 && len(history) > count {
			history = startCommands(w, count)
		}
		if u.scroll < 0 {
			u.scroll = max(0, len(history)-u.resultStart-count)
		}
		u.scroll = min(u.scroll, max(0, len(history)-count))
		if top == 2 {
			heading := "ЖУРНАЛ  "
			if u.scroll > 0 {
				heading += fmt.Sprintf("↑ %d  ", u.scroll)
			}
			c.put(1, heading+strings.Repeat("─", w), u.style(muted))
		}
		stop := len(history) - u.scroll
		for i, line := range history[max(0, stop-count):stop] {
			c.put(top+i, line.text, u.style(line.style))
			for _, tag := range []string{"[upload]", "[download]"} {
				if strings.HasPrefix(line.text, tag) {
					style := u.style(accent)
					if tag == "[download]" {
						style = u.style(success).Bold(true)
					}
					c.put(top+i, tag, style)
				}
			}
		}
	}
	screen.Show()
}

// Wrap only on resize or journal changes. Keep the original text so a
// wider terminal can reflow paths and errors without losing characters.
func (u *terminal) lines(w int) []message {
	if u.wrapped != nil && u.wrapWidth == w {
		return u.wrapped
	}
	u.wrapWidth = w
	u.wrapped = nil
	for index, entry := range u.log {
		if index == max(0, len(u.log)+u.scroll) {
			u.resultStart = len(u.wrapped)
		}
		start, x := 0, 0
		for i, r := range entry.text {
			n := runewidth.RuneWidth(r)
			if r == '\n' || x > 0 && x+n > w {
				u.wrapped = append(u.wrapped, message{entry.style, entry.text[start:i]})
				start = i
				x = 0
				if r == '\n' {
					start++
					continue
				}
			}
			x += n
		}
		u.wrapped = append(u.wrapped, message{entry.style, entry.text[start:]})
	}
	return u.wrapped
}

// Keep command names intact when the full help would overflow the screen.
func startCommands(w, rows int) []message {
	var lines []message
	line := ""
	for _, cmd := range commands {
		if line != "" && len(line)+2+len(cmd) > w {
			lines = append(lines, message{normal, line})
			line = ""
		}
		if line != "" {
			line += "  "
		}
		line += cmd
	}
	lines = append(lines, message{normal, line})
	if len(lines) < rows {
		lines = append([]message{{accent, clip("Команды · help для подробностей", w)}}, lines...)
	}
	return lines
}
