package filecli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"coursework/internal/fileclient"
	"github.com/gdamore/tcell/v2"
)

func testTerminal(t *testing.T, addr string) (*terminal, tcell.SimulationScreen) {
	t.Helper()
	t.Setenv("MAI_STATE", t.TempDir()+"/client")
	c, e := fileclient.New(addr)
	if e != nil {
		t.Fatal(e)
	}
	screen := tcell.NewSimulationScreen("UTF-8")
	if e = screen.Init(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(screen.Fini)
	return newUI(t.Context(), c), screen
}
func press(u *terminal, k tcell.Key) { u.key(tcell.NewEventKey(k, 0, 0)) }
func typeText(u *terminal, text string) {
	for _, r := range text {
		if r == '\n' {
			press(u, tcell.KeyEnter)
		} else {
			u.key(tcell.NewEventKey(tcell.KeyRune, r, 0))
		}
	}
}
func display(s tcell.Screen) string {
	var text strings.Builder
	w, h := s.Size()
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			r, _, _, _ := s.GetContent(x, y)
			text.WriteRune(r)
		}
		text.WriteByte('\n')
	}
	return text.String()
}
func TestTerminalEditorAndSecrets(t *testing.T) {
	u, s := testTerminal(t, "https://example.test")
	typeText(u, "logi")
	press(u, tcell.KeyTab)
	if string(u.input) != "login" {
		t.Fatal(string(u.input))
	}
	typeText(u, "\nbad login\n")
	if u.field() != "Логин" || u.hint == "" {
		t.Fatal(u.field())
	}
	typeText(u, "alice\nshort\nHideMe123")
	u.draw(s, time.Now())
	if !u.secret() || !strings.Contains(display(s), "•••") || strings.Contains(display(s), "HideMe") || len(u.values) != 1 {
		t.Fatal(display(s))
	}
	press(u, tcell.KeyEsc)
	press(u, tcell.KeyUp)
	if string(u.input) != "login" {
		t.Fatal("history leaked form values")
	}
	press(u, tcell.KeyDown)
	u.token = "test"
	typeText(u, "download\n../invalid\n")
	if u.field() != "Имя на сервере" || u.hint == "" {
		t.Fatal("invalid download name accepted")
	}
	typeText(u, "report\n")
	if u.secret() || u.steps() != 2 || u.field() != "Путь назначения" {
		t.Fatal("download should ask for a name and a destination")
	}
	press(u, tcell.KeyEsc)
	if u.form != "" || len(u.history) != 2 || strings.Contains(fmt.Sprint(u.log), "HideMe") {
		t.Fatal("form retained")
	}
	typeText(u, "help\n")
	s.SetSize(42, 12)
	u.draw(s, time.Now())
	if !strings.Contains(display(s), "СЕАНС") {
		t.Fatal(display(s))
	}
	press(u, tcell.KeyPgDn)
	u.draw(s, time.Now())
	if u.scroll == 0 {
		t.Fatal("help not scrollable")
	}
}
func TestTerminalResizeAndProgress(t *testing.T) {
	u, s := testTerminal(t, "https://example.test")
	u.mono = true
	typeText(u, "список界")
	press(u, tcell.KeyLeft)
	name := strings.Repeat("файл-", 70) + "конец"
	u.note(failure, "× #1 download "+name+" ошибка")
	u.jobs = []*task{{id: 1, command: "download", name: name}}
	for _, size := range [][2]int{{95, 24}, {28, 9}, {4, 3}, {1, 1}, {120, 30}} {
		s.SetSize(size[0], size[1])
		u.draw(s, time.Now())
		x, y, show := s.GetCursor()
		if !show || x >= size[0] || y != size[1]-1 || string(u.input) != "список界" || u.cursor != 6 {
			t.Fatal(x, y, show)
		}
		if size[0] >= 95 && !strings.Contains(display(s), "конец") {
			t.Fatal(display(s))
		}
	}
	now := time.Now()
	v := fileclient.Snapshot{Stage: fileclient.Receive, Started: now.Add(-2 * time.Second), Bytes: 4096, Total: -1}
	m := meter(v, now, 88)
	if strings.ContainsAny(m, "%≈") || !strings.Contains(m, "КиБ/с") {
		t.Fatal(m)
	}
	v.Total = 8192
	m = meter(v, now, 88)
	if !strings.Contains(m, "50%") || !strings.Contains(m, "≈") {
		t.Fatal(m)
	}
	v.Stage = fileclient.Confirm
	if strings.Contains(meter(v, now, 88), "completed") {
		t.Fatal("premature success")
	}
}
func nextResult(t *testing.T, u *terminal) {
	t.Helper()
	select {
	case r := <-u.results:
		u.finish(r)
	case <-time.After(4 * time.Second):
		t.Fatal("task timeout")
	}
}
func TestTerminalTransfers(t *testing.T) {
	arrived := make(chan string, 4)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "HEAD":
			w.WriteHeader(404)
		case "PUT":
			n, _ := io.Copy(io.Discard, r.Body)
			arrived <- r.URL.Path
			select {
			case <-r.Context().Done():
				return
			case <-release:
			}
			w.WriteHeader(201)
			fmt.Fprintf(w, `{"operation_id":%q,"name":%q,"sha256":%q,"size":%d,"status":"completed"}`, r.Header.Get("Operation-ID"), strings.TrimPrefix(r.URL.Path, "/v1/files/"), r.Header.Get("Content-SHA256"), n)
		case "POST":
			if r.URL.Path == "/v1/login" {
				io.WriteString(w, `{"token":"token"}`)
				return
			}
			if r.URL.Path == "/v1/logout" || r.URL.Path == "/v1/operations" || r.URL.Path == "/v1/account-key/init" {
				w.WriteHeader(204)
				return
			}
			fmt.Fprintf(w, `{"operation_id":%q,"status":"cancelled"}`, strings.Split(r.URL.Path, "/")[3])
		default:
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	u, s := testTerminal(t, server.URL)
	typeText(u, "login\nalice\npassword12\n")
	nextResult(t, u)
	typeText(u, "key-init\n")
	nextResult(t, u)
	src := t.TempDir() + "/input"
	if e := os.WriteFile(src, bytes.Repeat([]byte{1}, 2048), 0600); e != nil {
		t.Fatal(e)
	}
	for i := range 4 {
		typeText(u, fmt.Sprintf("upload\nf%d\n%s\nmagenta\n", i, src))
	}
	for range 4 {
		select {
		case <-arrived:
		case <-time.After(4 * time.Second):
			t.Fatal("not concurrent")
		}
	}
	typeText(u, "list\nwait\nsync\nhepl")
	press(u, tcell.KeyLeft)
	u.draw(s, time.Now())
	if len(u.jobs) != 4 || strings.Count(display(s), "Ожидание подтверждения") != 4 || u.barrier != "sync" {
		t.Fatal(display(s))
	}
	press(u, tcell.KeyEnter)
	if string(u.input) != "hepl" || u.cursor != 3 {
		t.Fatal("sync lost input")
	}
	press(u, tcell.KeyEsc)
	press(u, tcell.KeyCtrlU)
	typeText(u, "logout\n")
	press(u, tcell.KeyEsc)
	typeText(u, fmt.Sprintf("cancel\n#%d\n", u.jobs[0].id))
	nextResult(t, u)
	if !strings.Contains(fmt.Sprint(u.log), "cancelled") || len(u.waits) != 1 {
		t.Fatal(u.log)
	}
	typeText(u, "sync\nlist")
	press(u, tcell.KeyLeft)
	close(release)
	for range 3 {
		nextResult(t, u)
		u.draw(s, time.Now())
	}
	if len(u.jobs) > 0 || len(u.waits) > 0 || u.barrier != "" || u.cursor != 3 || string(u.input) != "list" {
		t.Fatal(display(s))
	}
	if strings.Count(fmt.Sprint(u.log), "completed") != 3 || strings.Contains(display(s), "ЗАДАЧИ") {
		t.Fatal(display(s))
	}
	press(u, tcell.KeyCtrlU)
	typeText(u, "logout\n")
	nextResult(t, u)
	if u.token != "" || u.user != "" {
		t.Fatal("session retained")
	}
}
func TestTextFallbackAndSignal(t *testing.T) {
	u, s := testTerminal(t, "https://example.test")
	var out bytes.Buffer
	if e := Run(t.Context(), u.client, strings.NewReader("help\nexit\n"), &out); e != nil || strings.Contains(out.String(), "\x1b") || !strings.Contains(out.String(), "Файловый клиент") {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if e := loop(ctx, u.client, s, true); e != nil {
		t.Fatal(e)
	}
}

func TestStartupCommands(t *testing.T) {
	u, s := testTerminal(t, "https://example.test")
	for _, size := range [][2]int{{80, 24}, {28, 10}, {42, 12}, {100, 30}} {
		s.SetSize(size[0], size[1])
		u.draw(s, time.Now())
		text := display(s)
		header, _, _ := strings.Cut(text, "\n")
		if !strings.Contains(header, "Secure File Storage") || !strings.Contains(header, "гость") || strings.Contains(header, "http") {
			t.Fatal(header)
		}
		for _, cmd := range startupCommands {
			if !strings.Contains(text, cmd) {
				t.Fatalf("missing %s at %v:\n%s", cmd, size, text)
			}
		}
		if size[0] >= 80 && !strings.Contains(text, "Зашифровать") {
			t.Fatal("missing full help")
		}
	}
}

func TestEscapeAtEveryPrompt(t *testing.T) {
	u, _ := testTerminal(t, "https://example.test")
	u.token = "session"
	for cmd, labels := range fields {
		for i := range labels {
			u.form = cmd
			u.values = make([]string, i)
			typeText(u, "partial")
			press(u, tcell.KeyEsc)
			if u.form != "" || len(u.input) != 0 || len(u.values) != 0 || len(u.jobs) != 0 || u.token != "session" {
				t.Fatalf("%s step %d", cmd, i)
			}
		}
	}
	typeText(u, "download\nback\n")
	if u.field() != "Путь назначения" || u.values[0] != "back" {
		t.Fatal("file name reserved")
	}
}

func TestOperationTagsAndResumeForm(t *testing.T) {
	u, s := testTerminal(t, "https://example.test")
	s.SetSize(80, 24)
	u.note(success, "История\n[upload] A\n[download] B")
	u.form = "resume"
	typeText(u, "0123456789abcdef")
	u.draw(s, time.Now())
	text := display(s)
	if u.steps() != 1 || u.secret() || !strings.Contains(text, "[download] B") || !strings.Contains(text, "[upload] A") {
		t.Fatal(text)
	}
	styles := map[tcell.Style]bool{}
	for y := 0; y < 24; y++ {
		for x := 0; x < 80; x++ {
			ch, _, style, _ := s.GetContent(x, y)
			if ch == '[' {
				next, _, _, _ := s.GetContent(x+1, y)
				if next == 'u' || next == 'd' {
					styles[style] = true
				}
			}
		}
	}
	if len(styles) != 2 {
		t.Fatal(styles)
	}
	press(u, tcell.KeyEsc)
	if u.form != "" || len(u.input) != 0 {
		t.Fatal("resume form retained")
	}
}

func TestTimestampedListAndOperations(t *testing.T) {
	created := time.Date(2026, 12, 16, 19, 3, 7, 0, time.Local).UnixNano()
	finished := time.Date(2026, 12, 17, 8, 1, 2, 0, time.Local).UnixNano()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/files":
			fmt.Fprintf(w, `[{"path":"one","added_at_ns":%d},{"path":"two","added_at_ns":%d}]`, created, finished)
		case "/v1/operations":
			fmt.Fprintf(w, `[{"type":"upload","status":"pending","name":"one","created_at_ns":%d,"updated_at_ns":%d},{"type":"download","status":"completed","name":"two","created_at_ns":%d,"updated_at_ns":%d}]`, created, finished, created, finished)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	u, s := testTerminal(t, server.URL)
	u.token = "test"
	for i, cmd := range []string{"list", "operations"} {
		u.start(cmd, nil)
		nextResult(t, u)
		msg := u.log[len(u.log)-1].text
		lines := strings.Split(msg, "\n")
		if len(lines) != 3 || strings.Count(msg, "#") != 1 || !strings.Contains(lines[0], fmt.Sprintf("#%d %s", i+1, cmd)) {
			t.Fatal(msg)
		}
		if !strings.Contains(lines[1], "two") || !strings.Contains(lines[2], "one") {
			t.Fatalf("expected newest first: %s", msg)
		}
		for _, line := range lines[1:] {
			if strings.Contains(line, "one") && !strings.Contains(line, "16.12.26 19:03:07") || strings.Contains(line, "two") && !strings.Contains(line, "17.12.26 08:01:02") {
				t.Fatal(line)
			}
		}
	}
	s.SetSize(42, 22)
	u.draw(s, time.Now())
	if !strings.Contains(display(s), "[download]") || !strings.Contains(display(s), "[upload]") {
		t.Fatal(display(s))
	}
}

func TestLongResultsOpenAtNewestRow(t *testing.T) {
	for _, cmd := range []string{"list", "operations"} {
		u, s := testTerminal(t, "https://example.test")
		s.SetSize(60, 12)
		job := &task{id: 1, command: cmd, cancel: func() {}}
		u.jobs = []*task{job}
		u.barrier = "sync"
		u.finish(outcome{job: job, text: "result\nnewest\n" + strings.Repeat("older\n", 20) + "oldest"})
		u.draw(s, time.Now())
		if got := display(s); !strings.Contains(got, "newest") || strings.Contains(got, "oldest") {
			t.Fatal(got)
		}
		for range 8 {
			press(u, tcell.KeyPgDn)
		}
		u.draw(s, time.Now())
		if got := display(s); !strings.Contains(got, "oldest") {
			t.Fatal(got)
		}
	}
}

func TestKeyCommandsInTerminal(t *testing.T) {
	u, s := testTerminal(t, "https://example.test")
	u.token = "session"
	typeText(u, "key-con")
	press(u, tcell.KeyTab)
	if string(u.input) != "key-confirm" {
		t.Fatalf("unexpected completion %q", u.input)
	}
	typeText(u, "\ninvalid\n")
	if u.field() != exchangeLabel || u.hint == "" {
		t.Fatal("missing exchange ID validation")
	}
	typeText(u, strings.Repeat("a", 32)+"\n")
	if u.field() != confirmationLabel {
		t.Fatal("missing fingerprint comparison field")
	}
	typeText(u, "maybe\n")
	if u.field() != confirmationLabel || u.hint == "" {
		t.Fatal("accepted a response other than yes/no")
	}
	press(u, tcell.KeyEsc)
	typeText(u, "download\n")
	if len(commandFields(u.form)) != 2 {
		t.Fatal("account download prompted for a key or algorithm")
	}
	press(u, tcell.KeyEsc)
	typeText(u, "help\n")
	s.SetSize(100, 50)
	u.draw(s, time.Now())
	if text := display(s); !strings.Contains(text, "key-init") || !strings.Contains(text, "key-sync") || !strings.Contains(text, "key-confirm") {
		t.Fatal("missing key exchange commands in help")
	}
}
