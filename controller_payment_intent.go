package agentauth

import (
	"context"
	"errors"
)

// ErrAcknowledgementRequired is returned when DisablePaymentProtection is called
// without Acknowledged=true. No HTTP request is sent.
var ErrAcknowledgementRequired = errors.New("agentauth: payment protection disable requires acknowledged=true")

// DisablePaymentProtectionRequest closes wallet payment protection (target LEGACY).
// This affects the whole wallet; callers must record Owner confirmation first.
type DisablePaymentProtectionRequest struct {
	BindingID       string
	ConfirmationRef string
	Acknowledged    bool // must be true
	Reason          string
	WalletID        string
	WalletProjectID string
	DowngradePolicy string // empty → FORCE_WALLET_LEGACY
	IdempotencyKey  string
	Wait            *WaitOption
}

// SwitchToAuthPaymentModeRequest switches an existing binding back to AGENT_AUTH.
// This is not the same as EnablePaymentProtection (first-time Session I1.5 enable).
type SwitchToAuthPaymentModeRequest struct {
	BindingID       string
	ConfirmationRef string
	Reason          string
	WalletID        string
	WalletProjectID string
	IdempotencyKey  string
	Wait            *WaitOption
}

// DisablePaymentProtection starts a LEGACY mode operation after Owner acknowledgement.
// Empty DowngradePolicy defaults to FORCE_WALLET_LEGACY.
// When Wait is set, polls until a terminal mode status or ErrWaitTimeout.
func (c *ControllerClient) DisablePaymentProtection(ctx context.Context, in DisablePaymentProtectionRequest) (PaymentModeOperation, error) {
	if !in.Acknowledged {
		return PaymentModeOperation{}, ErrAcknowledgementRequired
	}
	if in.ConfirmationRef == "" {
		return PaymentModeOperation{}, errors.New("agentauth: confirmation_ref is required")
	}
	if !validID(in.BindingID, "arb_") {
		return PaymentModeOperation{}, errors.New("agentauth: invalid binding ID")
	}
	if err := validateKey(in.IdempotencyKey); err != nil {
		return PaymentModeOperation{}, err
	}
	policy := in.DowngradePolicy
	if policy == "" {
		policy = "FORCE_WALLET_LEGACY"
	}
	op, err := c.CreatePaymentModeOperation(ctx, CreatePaymentModeOperationRequest{
		BindingID:             in.BindingID,
		TargetMode:            "LEGACY",
		Reason:                in.Reason,
		ConfirmationRef:       in.ConfirmationRef,
		WalletID:              in.WalletID,
		WalletProjectID:       in.WalletProjectID,
		WalletDowngradePolicy: policy,
		IdempotencyKey:        in.IdempotencyKey,
	})
	if err != nil || in.Wait == nil {
		return op, err
	}
	return waitModeOpPreservingCreate(ctx, c, op, *in.Wait)
}

// SwitchToAuthPaymentMode starts an AGENT_AUTH mode operation for a binding that
// previously left Auth (for example after DisablePaymentProtection).
// Do not confuse with EnablePaymentProtection, which enables protection on a Session
// for the first time.
// When Wait is set, polls until a terminal mode status or ErrWaitTimeout.
func (c *ControllerClient) SwitchToAuthPaymentMode(ctx context.Context, in SwitchToAuthPaymentModeRequest) (PaymentModeOperation, error) {
	if in.ConfirmationRef == "" {
		return PaymentModeOperation{}, errors.New("agentauth: confirmation_ref is required")
	}
	if !validID(in.BindingID, "arb_") {
		return PaymentModeOperation{}, errors.New("agentauth: invalid binding ID")
	}
	if err := validateKey(in.IdempotencyKey); err != nil {
		return PaymentModeOperation{}, err
	}
	op, err := c.CreatePaymentModeOperation(ctx, CreatePaymentModeOperationRequest{
		BindingID:       in.BindingID,
		TargetMode:      "AGENT_AUTH",
		Reason:          in.Reason,
		ConfirmationRef: in.ConfirmationRef,
		WalletID:        in.WalletID,
		WalletProjectID: in.WalletProjectID,
		IdempotencyKey:  in.IdempotencyKey,
	})
	if err != nil || in.Wait == nil {
		return op, err
	}
	return waitModeOpPreservingCreate(ctx, c, op, *in.Wait)
}

// waitModeOpPreservingCreate polls after a successful Create. If the first GET
// fails before any status is observed, the Create operation is returned so the
// caller still has OperationID for recovery.
func waitModeOpPreservingCreate(ctx context.Context, c *ControllerClient, created PaymentModeOperation, opt WaitOption) (PaymentModeOperation, error) {
	waited, err := c.WaitPaymentModeOperation(ctx, created.OperationID, opt)
	if err != nil && waited.OperationID == "" {
		return created, err
	}
	return waited, err
}
