package filecli

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"coursework/internal/fileclient"
	"github.com/gdamore/tcell/v2"
	"golang.org/x/term"
)

func interactive(in io.Reader, out io.Writer) bool {
	a, ok := in.(*os.File)
	b, ok2 := out.(*os.File)
	if !ok || !ok2 || a != os.Stdin || b != os.Stdout || os.Getenv("TERM") == "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	return term.IsTerminal(int(a.Fd())) && term.IsTerminal(int(b.Fd()))
}
func Run(ctx context.Context, c *fileclient.Client, in io.Reader, out io.Writer) error {
	if !interactive(in, out) {
		return runText(ctx, c, in, out)
	}
	screen, err := tcell.NewScreen()
	if err != nil {
		return runText(ctx, c, in, out)
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGQUIT)
	defer stop()
	if err = screen.Init(); err != nil {
		return err
	}
	defer screen.Fini()
	screen.EnablePaste()
	_, mono := os.LookupEnv("NO_COLOR")
	return loop(ctx, c, screen, mono || screen.Colors() == 0)
}

func loop(parent context.Context, c *fileclient.Client, screen tcell.Screen, mono bool) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	ui := newUI(ctx, c)
	ui.mono = mono
	events := make(chan tcell.Event, 32)
	quit := make(chan struct{})
	defer close(quit)
	go screen.ChannelEvents(events, quit)
	ticker := time.NewTicker(time.Second / 20)
	defer ticker.Stop()
	dirty := true
	for {
		if ui.barrier == "exit" && len(ui.jobs) == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-events:
			if !ok {
				return nil
			}
			switch v := ev.(type) {
			case *tcell.EventKey:
				ui.key(v)
			case *tcell.EventPaste:
				ui.paste = v.Start()
			case *tcell.EventError:
				return v
			}
			dirty = true
		case r := <-ui.results:
			ui.finish(r)
			dirty = true
		case now := <-ticker.C:
			if dirty || len(ui.jobs) > 0 {
				ui.draw(screen, now)
				dirty = false
			}
		}
	}
}

// When only stdout is redirected, the keyboard may still echo secrets.
func secretLine(f *os.File) ([]byte, error) {
	fd := int(f.Fd())
	state, e := term.GetState(fd)
	if e != nil {
		return nil, e
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGQUIT)
	defer signal.Stop(sig)
	defer term.Restore(fd, state)
	type line struct {
		data []byte
		err  error
	}
	done := make(chan line, 1)
	go func() { data, err := term.ReadPassword(fd); done <- line{data, err} }()
	select {
	case v := <-done:
		return v.data, v.err
	case <-sig:
		return nil, context.Canceled
	}
}
