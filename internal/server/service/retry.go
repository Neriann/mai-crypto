package service

import (
	"context"
	"errors"
	"time"

	"coursework/internal/domain"
)

// Only transactions known to have aborted are retried. In particular a
// connection error during COMMIT cannot establish whether the write committed.
func retryTransaction[T any](ctx context.Context, run func() (T, error)) (T, error) {
	var result T
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		result, err = run()
		if !errors.Is(err, domain.ErrTransactionRetry) || attempt == 2 {
			return result, err
		}
		delay := time.NewTimer(time.Duration(attempt+1) * 10 * time.Millisecond)
		select {
		case <-ctx.Done():
			delay.Stop()
			return result, ctx.Err()
		case <-delay.C:
		}
	}
	return result, err
}
