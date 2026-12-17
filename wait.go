package agentauth

import (
	"context"
	"errors"
	"time"
)

// ErrWaitTimeout is returned when a Wait* helper hits Timeout before a terminal
// status. The last observed value is still returned for recovery.
var ErrWaitTimeout = errors.New("agentauth: wait timed out")

const (
	defaultWaitTimeout      = 30 * time.Second
	defaultWaitPollInterval = time.Second
)

// WaitOption configures polling after an async control-plane write.
// Zero Timeout uses 30s; zero PollInterval uses 1s. Nil IsTerminal uses the
// built-in terminal set for that Wait helper.
// Timeout bounds both the poll loop and each individual GET.
type WaitOption struct {
	Timeout      time.Duration
	PollInterval time.Duration
	IsTerminal   func(status string) bool
}

func (opt WaitOption) normalized() (timeout, interval time.Duration, isTerminal func(string) bool) {
	timeout = opt.Timeout
	if timeout <= 0 {
		timeout = defaultWaitTimeout
	}
	interval = opt.PollInterval
	if interval <= 0 {
		interval = defaultWaitPollInterval
	}
	return timeout, interval, opt.IsTerminal
}

// WaitPaymentModeOperation polls GetPaymentModeOperation until a terminal
// status (SUCCEEDED / FAILED / BLOCKED by default) or timeout.
// Empty operationID fails immediately without HTTP (WALLET_DIRECT has no apo_).
func (c *ControllerClient) WaitPaymentModeOperation(ctx context.Context, operationID string, opt WaitOption) (PaymentModeOperation, error) {
	var last PaymentModeOperation
	if operationID == "" {
		return last, errors.New("agentauth: operation_id is required")
	}
	timeout, interval, isTerminal := opt.normalized()
	if isTerminal == nil {
		isTerminal = func(status string) bool {
			switch status {
			case "SUCCEEDED", "FAILED", "BLOCKED":
				return true
			default:
				return false
			}
		}
	}
	deadline := time.Now().Add(timeout)
	for {
		reqCtx, cancel, err := waitRequestContext(ctx, deadline)
		if err != nil {
			return last, err
		}
		op, err := c.GetPaymentModeOperation(reqCtx, operationID)
		cancel()
		if err != nil {
			return last, mapWaitPollError(ctx, deadline, err)
		}
		last = op
		if isTerminal(op.Status) {
			return op, nil
		}
		if err := waitOrTimeout(ctx, deadline, interval); err != nil {
			return last, err
		}
	}
}

// WaitProtectionEnable polls GetPaymentProtectionOperation until a terminal
// status (READY / CANCELLED by default) or timeout.
func (c *ControllerClient) WaitProtectionEnable(ctx context.Context, operationID string, opt WaitOption) (ProtectionEnableOperation, error) {
	var last ProtectionEnableOperation
	timeout, interval, isTerminal := opt.normalized()
	if isTerminal == nil {
		isTerminal = func(status string) bool {
			switch status {
			case "READY", "CANCELLED":
				return true
			default:
				return false
			}
		}
	}
	deadline := time.Now().Add(timeout)
	for {
		reqCtx, cancel, err := waitRequestContext(ctx, deadline)
		if err != nil {
			return last, err
		}
		op, err := c.GetPaymentProtectionOperation(reqCtx, operationID)
		cancel()
		if err != nil {
			return last, mapWaitPollError(ctx, deadline, err)
		}
		last = op
		if isTerminal(op.Status) {
			return op, nil
		}
		if err := waitOrTimeout(ctx, deadline, interval); err != nil {
			return last, err
		}
	}
}

// WaitIntegrationReady polls GetIntegrationStatus until Status is READY or timeout.
func (c *ControllerClient) WaitIntegrationReady(ctx context.Context, sessionID string, opt WaitOption) (IntegrationStatus, error) {
	var last IntegrationStatus
	timeout, interval, isTerminal := opt.normalized()
	if isTerminal == nil {
		isTerminal = func(status string) bool { return status == "READY" }
	}
	deadline := time.Now().Add(timeout)
	for {
		reqCtx, cancel, err := waitRequestContext(ctx, deadline)
		if err != nil {
			return last, err
		}
		snap, err := c.GetIntegrationStatus(reqCtx, sessionID)
		cancel()
		if err != nil {
			return last, mapWaitPollError(ctx, deadline, err)
		}
		last = snap
		if isTerminal(snap.Status) {
			return snap, nil
		}
		if err := waitOrTimeout(ctx, deadline, interval); err != nil {
			return last, err
		}
	}
}

func waitRequestContext(ctx context.Context, deadline time.Time) (context.Context, context.CancelFunc, error) {
	if !time.Now().Before(deadline) {
		return nil, nil, ErrWaitTimeout
	}
	// Attach ErrWaitTimeout as the cause so HTTP Client.Timeout (also DeadlineExceeded)
	// is not mistaken for the wait budget being exhausted.
	reqCtx, cancel := context.WithDeadlineCause(ctx, deadline, ErrWaitTimeout)
	return reqCtx, cancel, nil
}

func mapWaitPollError(ctx context.Context, deadline time.Time, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// Only the wait-owned deadline (WithDeadlineCause) or an already-elapsed
	// wall-clock deadline map to ErrWaitTimeout. Client/transport timeouts stay raw.
	if errors.Is(err, ErrWaitTimeout) || !time.Now().Before(deadline) {
		return ErrWaitTimeout
	}
	return err
}

func waitOrTimeout(ctx context.Context, deadline time.Time, interval time.Duration) error {
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return ErrWaitTimeout
	}
	sleep := interval
	if sleep > remaining {
		sleep = remaining
	}
	timer := time.NewTimer(sleep)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		if time.Until(deadline) <= 0 {
			return ErrWaitTimeout
		}
		return nil
	}
}
