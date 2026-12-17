package agentauth

import (
	"context"
	"errors"
	"strings"
)

// ErrAcknowledgementRequired is returned when DisablePaymentProtection is called
// without Acknowledged=true. No HTTP request is sent.
var ErrAcknowledgementRequired = errors.New("agentauth: payment protection disable requires acknowledged=true")

// DisablePaymentProtectionRequest closes wallet payment protection (target LEGACY).
// This affects the whole wallet; callers must record Owner confirmation first.
//
// BindingID may be empty for zero-binding / whole-wallet exit: then WalletID and
// WalletProjectID are required. When WalletID is set (complete wallet pair), the
// SDK forces FORCE_WALLET_LEGACY and coerces SAFE_SKIP. EOA / single-binding
// without wallet fields may still use SAFE_SKIP.
type DisablePaymentProtectionRequest struct {
	BindingID       string
	ConfirmationRef string
	Acknowledged    bool // must be true
	Reason          string
	WalletID        string
	WalletProjectID string
	// WalletExitAssertion is required when BindingID is empty and Auth has no
	// binding history for this wallet (pre-bind WALLET_DIRECT). Obtain via
	// agent-wallet CreateWalletExitAssertion with the Wallet project API key.
	WalletExitAssertion string
	DowngradePolicy     string // empty → FORCE_WALLET_LEGACY
	IdempotencyKey      string
	Wait                *WaitOption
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
// When Wait is set, polls until a terminal mode status or ErrWaitTimeout, except
// terminal WALLET_DIRECT (or WALLET_DIRECT without OperationID) which return immediately.
func (c *ControllerClient) DisablePaymentProtection(ctx context.Context, in DisablePaymentProtectionRequest) (PaymentModeOperation, error) {
	if !in.Acknowledged {
		return PaymentModeOperation{}, ErrAcknowledgementRequired
	}
	if in.ConfirmationRef == "" {
		return PaymentModeOperation{}, errors.New("agentauth: confirmation_ref is required")
	}

	walletPath := false
	switch {
	case in.BindingID == "":
		if in.WalletID == "" || in.WalletProjectID == "" {
			return PaymentModeOperation{}, errors.New("agentauth: wallet_id and wallet_project_id are required when binding_id is empty")
		}
		// WalletExitAssertion：Auth 仅在本项目零历史（绑前）时强制；有 REVOKED/ACTIVE 历史时可不传。
		walletPath = true
	default:
		if !validID(in.BindingID, "arb_") {
			return PaymentModeOperation{}, errors.New("agentauth: invalid binding ID")
		}
		if (in.WalletID == "") != (in.WalletProjectID == "") {
			return PaymentModeOperation{}, errors.New("agentauth: wallet_id and wallet_project_id must both be set or both empty")
		}
		if in.WalletID != "" {
			walletPath = true
		}
	}

	if err := validateKey(in.IdempotencyKey); err != nil {
		return PaymentModeOperation{}, err
	}

	policy := in.DowngradePolicy
	if walletPath {
		// Wallet path: only FORCE; coerce empty / SAFE_SKIP (拒或忽略 SAFE_SKIP).
		if policy == "" || policy == "SAFE_SKIP" {
			policy = "FORCE_WALLET_LEGACY"
		}
	} else if policy == "" {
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
		WalletExitAssertion:   strings.TrimSpace(in.WalletExitAssertion),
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

// waitModeOpPreservingCreate polls after a successful Create.
// WALLET_DIRECT short-circuits only when already terminal or when there is no
// OperationID (sync exit). Non-terminal WALLET_DIRECT with apo_ still polls.
// If the first GET fails before any status is observed, the Create operation is
// returned so the caller still has OperationID for recovery.
func waitModeOpPreservingCreate(ctx context.Context, c *ControllerClient, created PaymentModeOperation, opt WaitOption) (PaymentModeOperation, error) {
	if created.Source == PaymentModeSourceWalletDirect &&
		(created.OperationID == "" || isTerminalPaymentModeStatus(created.Status)) {
		return created, nil
	}
	if created.OperationID == "" {
		if isTerminalPaymentModeStatus(created.Status) {
			return created, nil
		}
		return created, errors.New("agentauth: payment mode operation missing operation_id")
	}
	waited, err := c.WaitPaymentModeOperation(ctx, created.OperationID, opt)
	if err != nil && waited.OperationID == "" {
		return created, err
	}
	return waited, err
}

func isTerminalPaymentModeStatus(status string) bool {
	switch status {
	case "SUCCEEDED", "FAILED", "BLOCKED":
		return true
	default:
		return false
	}
}
