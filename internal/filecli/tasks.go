package filecli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"coursework/internal/fileapi"
	"coursework/internal/fileclient"
)

type task struct {
	id                  int
	command, name, path string
	progress            fileclient.Progress
	cancel              context.CancelFunc
	stopping            bool
}

func (t *task) label() string {
	name := t.name
	if op := t.progress.Operation(); op.Name != "" {
		name = op.Name
	}
	return strings.TrimSpace(fmt.Sprintf("#%d %s %s", t.id, t.command, name))
}

type outcome struct {
	update                  bool
	job                     *task
	token, user, name, text string
	kind                    tone
	err                     error
}
type tone int

const (
	normal tone = iota
	accent
	success
	warning
	failure
	muted
)

type message struct {
	style tone
	text  string
}
type terminal struct {
	ctx                    context.Context
	client                 *fileclient.Client
	token, user            string
	serial                 int
	jobs                   []*task
	results                chan outcome
	waits                  []int
	barrier                string
	log                    []message
	scroll                 int
	wrapped                []message
	wrapWidth, resultStart int
	mono, paste            bool
	form                   string
	values                 []string
	input                  []rune
	cursor, index          int
	history                []string
	draft, hint            string
}

func newUI(ctx context.Context, c *fileclient.Client) *terminal {
	u := &terminal{ctx: ctx, client: c, results: make(chan outcome, MAX_THREADS+2)}
	u.note(normal, terminalHelp)
	return u
}
func (u *terminal) note(style tone, text string) {
	u.wrapped = nil
	// A negative scroll targets a result by its offset from the end of the
	// journal. Preserve it if wait or sync adds a message before the next frame.
	if u.scroll < 0 {
		u.scroll--
	}
	u.log = append(u.log, message{style, clean(text)})
	if len(u.log) > 1500 {
		u.log = u.log[1:]
	}
}
func (u *terminal) busy(command string) bool {
	for _, t := range u.jobs {
		if t.command == command {
			return true
		}
	}
	return false
}
func (u *terminal) start(command string, args []string) {
	// Server cancellation remains available even with all transfer slots busy.
	if command == "cancel" && u.busy("cancel") {
		u.hint = "Уже запрошена отмена"
		return
	}
	if command != "cancel" && command != "key-cancel" && len(u.jobs) >= MAX_THREADS {
		u.note(warning, "! Заняты четыре слота. Повторите после завершения задачи.")
		return
	}
	u.serial++
	ctx, cancel := context.WithCancel(u.ctx)
	t := &task{id: u.serial, command: command, cancel: cancel}
	switch command {
	case "upload", "download":
		t.name = args[0]
		t.path = args[1]
	case "delete", "resume", "status", "cancel":
		t.name = args[0]
	}
	u.jobs = append(u.jobs, t)
	u.note(muted, "… "+t.label()+" "+t.path)
	token := u.token
	go func() {
		r := execute(fileclient.WithProgress(ctx, &t.progress), u.client, t, token, args, func(progress string) {
			select {
			case u.results <- outcome{job: t, text: progress, update: true}:
			case <-ctx.Done():
			}
		})
		// Local interruption and remote cancellation are distinct outcomes.
		if op := t.progress.Operation(); ctx.Err() != nil && op.ID != "" && r.err != nil && u.ctx.Err() == nil {
			r = operation(u.ctx, u.client, t, token, op.ID, true)
		}
		select {
		case u.results <- r:
		case <-u.ctx.Done():
		}
	}()
}
func operation(ctx context.Context, c *fileclient.Client, t *task, token, id string, cancel bool) outcome {
	if cancel {
		var stop context.CancelFunc
		ctx, stop = context.WithTimeout(ctx, 8*time.Second)
		defer stop()
	}
	o, e := c.Operation(ctx, token, id, cancel)
	r := outcome{job: t, name: o.Name, err: e, text: fmt.Sprintf("[%s] %s · %s · %d Б", o.Type, id, o.Status, o.Size)}
	if o.Status == fileapi.PublicationUnknown {
		r.kind = warning
		r.text += publicationWarning(o.Status)
		r.err = nil
	} else if e != nil {
		r.kind = warning
		if cancel {
			r.text = "результат отмены неизвестен · status " + id
		} else {
			r.text = "результат неизвестен · " + id
		}
	} else if o.Status == fileapi.Expired {
		r.kind = warning
		r.text += " · срок действия истёк"
	} else if o.Status == fileapi.Cancelled {
		r.kind = warning
	} else if o.Status == fileapi.Pending {
		r.kind = accent
	}
	return r
}
func publicationWarning(status string) string {
	if status == fileapi.PublicationUnknown {
		return " · предупреждение: " + fileclient.ErrPublicationUnknown.Error()
	}
	return ""
}

func localDate(ns int64) string {
	if ns == 0 {
		return "—"
	}
	return time.Unix(0, ns).Local().Format("02.01.06 15:04:05")
}
func operationTime(o fileapi.Operation) int64 {
	if o.Status == fileapi.Pending {
		return o.CreatedAt
	}
	return o.UpdatedAt
}

func newestFilesFirst(files []fileapi.File) {
	slices.SortStableFunc(files, func(a, b fileapi.File) int { return cmp.Compare(b.AddedAt, a.AddedAt) })
}
func newestOperationsFirst(list []fileapi.Operation) {
	slices.SortStableFunc(list, func(a, b fileapi.Operation) int { return cmp.Compare(operationTime(b), operationTime(a)) })
}

func execute(ctx context.Context, c *fileclient.Client, t *task, token string, a []string, notify func(string)) outcome {
	r := outcome{job: t}
	if _, ok := keyFields[t.command]; ok {
		r.text, r.err = executeKey(ctx, c, token, t.command, a, notify)
		return r
	}
	switch t.command {
	case "login":
		r.user = a[0]
		r.token, r.err = c.Login(ctx, a[0], a[1])
		if r.err == nil && errors.Is(c.AccountKeyStatus(r.token), fileclient.ErrAccountKeyMissing) {
			r.text = fileclient.ErrAccountKeyMissing.Error()
		}
	case "register":
		r.err = c.Register(ctx, a[0], a[1])
	case "logout":
		req, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		r.err = c.Logout(req, token)
		if r.err != nil {
			r.kind = warning
			r.text = "локальный выход выполнен, отзыв сессии не подтверждён"
		}
	case "delete":
		r.err = c.Delete(ctx, token, a[0])
	case "resume":
		r.err = c.Resume(ctx, token, a[0])
	case "status", "cancel":
		return operation(ctx, c, t, token, a[0], t.command == "cancel")
	case "upload":
		r.err = c.UploadAccountFile(ctx, token, a[0], a[2], a[1])
	case "download":
		r.err = c.DownloadAccountFile(ctx, token, a[0], a[1])
	case "list":
		files, e := c.List(ctx, token)
		r.err = e
		var lines strings.Builder
		newestFilesFirst(files)
		for _, f := range files {
			fmt.Fprintf(&lines, "\n%s  %s  ·  %d Б", localDate(f.AddedAt), f.Path, f.Size)
		}
		if e == nil {
			r.text = fmt.Sprintf("файлов: %d%s", len(files), lines.String())
		}
	case "operations":
		list, remoteErr := c.Operations(ctx, token)
		ids, e := c.Local(token)
		if e != nil {
			r.err = e
			break
		}
		r.err = remoteErr
		var lines strings.Builder
		fmt.Fprintf(&lines, "локальные ID: %v", ids)
		newestOperationsFirst(list)
		for _, o := range list {
			fmt.Fprintf(&lines, "\n%-10s  %s  %-9s  %s  %s  %d Б%s", "["+o.Type+"]", localDate(operationTime(o)), o.Status, o.Name, o.ID, o.Size, publicationWarning(o.Status))
			if o.Status == fileapi.PublicationUnknown {
				r.kind = warning
			}
		}
		r.text = lines.String()
	}
	return r
}
func (u *terminal) finish(r outcome) {
	t := r.job
	i := slices.Index(u.jobs, t)
	if i < 0 {
		return
	}
	if r.update {
		u.note(accent, r.text)
		return
	}
	u.jobs = slices.Delete(u.jobs, i, i+1)
	t.cancel()
	if r.name != "" {
		t.name = r.name
	}
	if t.command == "login" && r.err == nil {
		u.token, u.user = r.token, r.user
	}
	label := t.label()
	if r.kind == normal {
		switch {
		case r.err == nil:
			r.kind = success
		case errors.Is(r.err, fileclient.ErrPublicationUnknown), errors.Is(r.err, fileclient.ErrKeyCompletionUnconfirmed):
			r.kind = warning
		case errors.Is(r.err, fileclient.ErrCancelled):
			r.kind = warning
			r.text = "cancelled"
		case errors.Is(r.err, context.Canceled):
			r.kind = warning
			r.text = "локальная задача остановлена"
		case t.progress.Operation().ID != "" && strings.Contains(r.err.Error(), "неизвестен"):
			r.kind = warning
			r.text = "проверьте status"
		default:
			r.kind = failure
		}
	}
	if r.err != nil && (!errors.Is(r.err, context.Canceled) || errors.Is(r.err, fileclient.ErrKeyCompletionUnconfirmed)) {
		r.text = strings.TrimSpace(r.text + " " + taskErrorText(t.command, r.err))
	}
	if r.text == "" {
		r.text = "готово"
		if op := t.progress.Operation(); op.ID != "" {
			r.text = "[" + op.Type + "] completed · " + op.ID
		}
	}
	mark := map[tone]string{success: "✓", failure: "× Ошибка", warning: "!", accent: "…"}[r.kind]
	u.note(r.kind, time.Now().Format("15:04:05")+"  "+mark+" "+label+" · "+r.text)
	if r.err == nil && (t.command == "list" || t.command == "operations") && u.scroll <= 0 {
		u.scroll = -1
	}
	for len(u.waits) > 0 && (len(u.jobs) == 0 || u.jobs[0].id > u.waits[0]) {
		u.note(accent, fmt.Sprintf("wait · задачи до #%d завершены", u.waits[0]))
		u.waits = u.waits[1:]
	}
	if len(u.jobs) == 0 {
		switch u.barrier {
		case "sync":
			u.barrier = ""
			u.note(accent, "sync · все задачи завершены")
		case "wait", "cancel":
			u.revoke()
		case "logout":
			u.barrier = ""
		}
	}
}
func (u *terminal) revoke() {
	u.barrier = ""
	if u.token != "" {
		u.barrier = "logout"
		u.start("logout", nil)
	}
	u.token = ""
	u.user = ""
}
