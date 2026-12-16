package fileclient

import (
	"context"
	"coursework/internal/fileapi"
	"io"
	"sync/atomic"
	"time"
)

// Progress holds only the latest phase. Readers from a previous HTTP attempt
// may still be closing, so each phase has an independent byte counter.
type Progress struct {
	current   atomic.Pointer[phase]
	operation atomic.Pointer[fileapi.Operation]
}
type phase struct {
	stage string
	total int64
	start time.Time
	bytes atomic.Int64
}
type Snapshot struct {
	Stage        string
	Bytes, Total int64
	Started      time.Time
}
type progressKey struct{}

func WithProgress(ctx context.Context, p *Progress) context.Context {
	return context.WithValue(ctx, progressKey{}, p)
}
func (p *Progress) Snapshot() Snapshot {
	v := p.current.Load()
	if v == nil {
		return Snapshot{}
	}
	return Snapshot{Stage: v.stage, Bytes: v.bytes.Load(), Total: v.total, Started: v.start}
}

const (
	Encrypt = "Шифрование"
	Send    = "Отправка"
	Confirm = "Ожидание подтверждения"
	Receive = "Получение"
	Verify  = "Проверка HMAC"
	Decrypt = "Расшифрование"
	Publish = "Публикация"
)

func startPhase(ctx context.Context, stage string, total int64) *phase {
	p, _ := ctx.Value(progressKey{}).(*Progress)
	if p == nil {
		return nil
	}
	v := &phase{stage: stage, total: total, start: time.Now()}
	p.current.Store(v)
	return v
}

type countedReader struct {
	r     io.Reader
	phase *phase
}

func (r *countedReader) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	if r.phase != nil {
		r.phase.bytes.Add(int64(n))
	}
	return n, err
}
func (p *Progress) Operation() fileapi.Operation {
	if o := p.operation.Load(); o != nil {
		return *o
	}
	return fileapi.Operation{}
}
func (c *Client) Address() string { return c.base }
