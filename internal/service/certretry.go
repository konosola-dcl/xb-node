package service

import (
	"context"
	"time"
)

// certRetryDelays spaces out attempts while a node's certificate cannot be
// obtained. Returning the error instead stopped the node: the process exited,
// systemd restarted it within seconds, every restart placed a new ACME order,
// and in a multi-node process the other nodes went down with it. With this
// spacing a node that keeps failing stays under Let's Encrypt's limit of five
// failed validations per hostname per hour.
var certRetryDelays = []time.Duration{
	time.Minute,
	5 * time.Minute,
	15 * time.Minute,
	30 * time.Minute,
	time.Hour,
}

// startWithRetry calls start until it succeeds or ctx is done. After the n-th
// failure it reports the error through onRetry and waits delays[n-1]; the last
// delay repeats.
func startWithRetry(ctx context.Context, start func(context.Context) error, delays []time.Duration, onRetry func(attempt int, wait time.Duration, err error)) error {
	for attempt := 1; ; attempt++ {
		err := start(ctx)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return err
		}
		wait := delays[min(attempt, len(delays))-1]
		onRetry(attempt, wait, err)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
