package service

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestStartWithRetry_RetriesUntilSuccess(t *testing.T) {
	calls := 0
	start := func(context.Context) error {
		calls++
		if calls < 4 {
			return errors.New("obtain certificate: timed out")
		}
		return nil
	}
	var attempts []int
	var waits []time.Duration
	err := startWithRetry(context.Background(), start, []time.Duration{time.Millisecond, 2 * time.Millisecond},
		func(attempt int, wait time.Duration, err error) {
			attempts = append(attempts, attempt)
			waits = append(waits, wait)
		})
	if err != nil {
		t.Fatalf("startWithRetry: %v", err)
	}
	if calls != 4 {
		t.Errorf("start calls: got %d, want 4", calls)
	}
	if want := []int{1, 2, 3}; !reflect.DeepEqual(attempts, want) {
		t.Errorf("attempts: got %v, want %v", attempts, want)
	}
	// The last delay repeats once the schedule runs out.
	if want := []time.Duration{time.Millisecond, 2 * time.Millisecond, 2 * time.Millisecond}; !reflect.DeepEqual(waits, want) {
		t.Errorf("waits: got %v, want %v", waits, want)
	}
}

func TestStartWithRetry_SucceedsWithoutRetry(t *testing.T) {
	err := startWithRetry(context.Background(), func(context.Context) error { return nil }, certRetryDelays,
		func(int, time.Duration, error) { t.Error("onRetry must not be called on success") })
	if err != nil {
		t.Fatalf("startWithRetry: %v", err)
	}
}

func TestStartWithRetry_StopsWhenContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	start := func(context.Context) error {
		calls++
		return errors.New("obtain certificate: timed out")
	}
	done := make(chan error, 1)
	go func() {
		done <- startWithRetry(ctx, start, []time.Duration{time.Hour}, func(int, time.Duration, error) { cancel() })
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("error: got %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("startWithRetry kept waiting after the context was canceled")
	}
	if calls != 1 {
		t.Errorf("start calls: got %d, want 1", calls)
	}
}

func TestCertRetryDelaysStayUnderFailedValidationLimit(t *testing.T) {
	// Let's Encrypt allows five failed validations per hostname per hour.
	// The first attempt plus the retries that start within its hour must not
	// exceed that.
	var elapsed time.Duration
	attempts := 1
	for i := 0; elapsed < time.Hour; i++ {
		elapsed += certRetryDelays[min(i+1, len(certRetryDelays))-1]
		if elapsed < time.Hour {
			attempts++
		}
	}
	if attempts > 5 {
		t.Errorf("%d attempts within the first hour, want at most 5", attempts)
	}
}
