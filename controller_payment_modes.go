package agentauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// PaymentModeWallet is the platform-wallet slice of a payment-modes view.
// Nil Wallet on PaymentModesView means an EOA binding.
type PaymentModeWallet struct {
	WalletID    string `json:"wallet_id"`
	AuthMode    string `json:"auth_mode,omitempty"`
	QueryFailed bool   `json:"query_failed,omitempty"`
}

// PaymentModesView is the Auth control-plane snapshot for a binding's payment modes.
type PaymentModesView struct {
	BindingID             string             `json:"binding_id"`
	AvailablePaymentModes []string           `json:"available_payment_modes"`
	Pause                 bool               `json:"pause"`
	Gaps                  []string           `json:"gaps,omitempty"`
	Wallet                *PaymentModeWallet `json:"wallet,omitempty"`
	Protections           json.RawMessage    `json:"protections,omitempty"`
	OpenAuthExecutions    int                `json:"open_auth_executions"`
	ActiveOperationID     *string            `json:"active_operation_id,omitempty"`
	ObservedAt            time.Time          `json:"observed_at"`
}

// PaymentModesOptions are optional query filters for GetPaymentModes.
type PaymentModesOptions struct {
	WalletID        string
	WalletProjectID string
}

// Payment mode operation Source values returned by Auth / AgentPay.
const (
	PaymentModeSourceModeOperation = "MODE_OPERATION"
	PaymentModeSourceWalletDirect  = "WALLET_DIRECT"
)

// CreatePaymentModeOperationRequest starts a durable LEGACY / AGENT_AUTH mode switch.
// BindingID may be empty for zero-binding / wallet-scoped LEGACY exit when WalletID
// and WalletProjectID are both set; empty BindingID is omitted from JSON.
type CreatePaymentModeOperationRequest struct {
	BindingID             string `json:"binding_id,omitempty"`
	TargetMode            string `json:"target_mode"`
	Reason                string `json:"reason,omitempty"`
	ConfirmationRef       string `json:"confirmation_ref"`
	WalletID              string `json:"wallet_id,omitempty"`
	WalletProjectID       string `json:"wallet_project_id,omitempty"`
	WalletDowngradePolicy string `json:"wallet_downgrade_policy,omitempty"`
	// WalletExitAssertion is required for pre-bind (zero history) WALLET_DIRECT exit.
	// Issued by Wallet POST /v1/auth-wallet-exit-assertions (project API key).
	WalletExitAssertion string `json:"wallet_exit_assertion,omitempty"`
	IdempotencyKey      string `json:"-"`
}

// PaymentModeOperation is a durable Auth payment-mode operation.
// Source is MODE_OPERATION (async apo_) or WALLET_DIRECT (zero-binding sync exit).
type PaymentModeOperation struct {
	WalletID              string    `json:"wallet_id,omitempty"`
	WalletProjectID       string    `json:"wallet_project_id,omitempty"`
	OperationID           string    `json:"operation_id,omitempty"`
	BindingID             string    `json:"binding_id,omitempty"`
	TargetMode            string    `json:"target_mode"`
	Status                string    `json:"status"`
	Step                  string    `json:"step"`
	Source                string    `json:"source,omitempty"` // MODE_OPERATION | WALLET_DIRECT
	WalletModeSkipped     string    `json:"wallet_mode_skipped,omitempty"`
	ResultReason          string    `json:"result_reason,omitempty"`
	AvailablePaymentModes []string  `json:"available_payment_modes,omitempty"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
	Replayed              bool      `json:"replayed,omitempty"`
}

// GetPaymentModes reads available payment modes and wallet protection state for a binding.
func (c *ControllerClient) GetPaymentModes(ctx context.Context, bindingID string, opts PaymentModesOptions) (PaymentModesView, error) {
	var out PaymentModesView
	if !validID(bindingID, "arb_") {
		return out, errors.New("agentauth: invalid binding ID")
	}
	path := "auth-payment-modes/" + bindingID
	query := url.Values{}
	if opts.WalletID != "" {
		query.Set("wallet_id", opts.WalletID)
	}
	if opts.WalletProjectID != "" {
		query.Set("wallet_project_id", opts.WalletProjectID)
	}
	if encoded := query.Encode(); encoded != "" {
		path += "?" + encoded
	}
	if err := c.callData(ctx, http.MethodGet, path, "", nil, &out, http.StatusOK); err != nil {
		return out, err
	}
	if out.BindingID != bindingID {
		return PaymentModesView{}, errors.New("agentauth: payment modes response binding ID mismatch")
	}
	return out, nil
}

// CreatePaymentModeOperation starts or associates a payment-mode switch operation.
// Empty BindingID is allowed when WalletID and WalletProjectID are set and
// TargetMode is LEGACY (zero-binding / wallet-scoped exit).
// HTTP 409 with a same binding/target BLOCKED operation body is treated as a
// correlatable result (aligned with the Raise Demo matrix); other conflicts remain errors.
// When BindingID is empty, correlatable 409 still requires matching BindingID
// (both empty), TargetMode, WalletID and WalletProjectID.
func (c *ControllerClient) CreatePaymentModeOperation(ctx context.Context, in CreatePaymentModeOperationRequest) (PaymentModeOperation, error) {
	var out PaymentModeOperation
	if in.BindingID != "" {
		if !validID(in.BindingID, "arb_") {
			return out, errors.New("agentauth: invalid binding ID")
		}
	} else {
		if in.WalletID == "" || in.WalletProjectID == "" {
			return out, errors.New("agentauth: wallet_id and wallet_project_id are required when binding_id is empty")
		}
		if in.TargetMode != "LEGACY" {
			return out, errors.New("agentauth: empty binding_id requires target_mode LEGACY")
		}
	}
	if in.TargetMode != "LEGACY" && in.TargetMode != "AGENT_AUTH" {
		return out, errors.New("agentauth: target_mode must be LEGACY or AGENT_AUTH")
	}
	if in.ConfirmationRef == "" {
		return out, errors.New("agentauth: confirmation_ref is required")
	}
	if err := validateKey(in.IdempotencyKey); err != nil {
		return out, err
	}
	raw, status, err := c.callRaw(ctx, http.MethodPost, "auth-payment-mode-operations", in.IdempotencyKey, in)
	if err != nil {
		return out, err
	}
	if status == http.StatusOK || status == http.StatusAccepted {
		out, err = decodeDataEnvelope[PaymentModeOperation](raw)
		if err != nil {
			return PaymentModeOperation{}, err
		}
		// MODE_OPERATION (or empty Source) requires apo_; WALLET_DIRECT may omit it.
		if out.OperationID == "" && out.Source != PaymentModeSourceWalletDirect {
			return PaymentModeOperation{}, errors.New("agentauth: payment mode operation response missing operation_id")
		}
		return out, nil
	}
	if status == http.StatusConflict {
		if op, ok := acceptConflictModeOperation(raw, in); ok {
			return op, nil
		}
	}
	return out, decodeAPIError(status, raw)
}

// GetPaymentModeOperation reads a durable payment-mode operation by ID.
func (c *ControllerClient) GetPaymentModeOperation(ctx context.Context, operationID string) (PaymentModeOperation, error) {
	var out PaymentModeOperation
	if !validID(operationID, "apo_") {
		return out, errors.New("agentauth: invalid payment mode operation ID")
	}
	if err := c.callData(ctx, http.MethodGet, "auth-payment-mode-operations/"+operationID, "", nil, &out, http.StatusOK); err != nil {
		return out, err
	}
	if out.OperationID != operationID {
		return PaymentModeOperation{}, errors.New("agentauth: payment mode operation response ID mismatch")
	}
	return out, nil
}

func acceptConflictModeOperation(raw []byte, in CreatePaymentModeOperationRequest) (PaymentModeOperation, bool) {
	var empty PaymentModeOperation
	op, err := decodeDataEnvelope[PaymentModeOperation](raw)
	if err != nil || op.OperationID == "" {
		return empty, false
	}
	if op.BindingID != in.BindingID || op.TargetMode != in.TargetMode {
		return empty, false
	}
	if in.BindingID == "" && (op.WalletID == "" || op.WalletProjectID == "" ||
		op.WalletID != in.WalletID || op.WalletProjectID != in.WalletProjectID) {
		return empty, false
	}
	if op.Status != "BLOCKED" {
		return empty, false
	}
	return op, true
}

// decodeDataEnvelope accepts either a bare T JSON object or {"data": T}.
func decodeDataEnvelope[T any](raw []byte) (T, error) {
	var out T
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err == nil {
		if data, ok := probe["data"]; ok {
			if err := json.Unmarshal(data, &out); err != nil {
				return out, fmt.Errorf("agentauth: decode data envelope: %w", err)
			}
			return out, nil
		}
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, fmt.Errorf("agentauth: decode response: %w", err)
	}
	return out, nil
}

// callData is like call but peels a top-level {"data": ...} envelope when present.
// Existing call behavior is unchanged; modes APIs use this path.
func (c *ControllerClient) callData(ctx context.Context, method, path, key string, body, out any, success ...int) error {
	raw, status, err := c.callRaw(ctx, method, path, key, body)
	if err != nil {
		return err
	}
	for _, code := range success {
		if status == code {
			return decodeDataEnvelopeInto(raw, out)
		}
	}
	return decodeAPIError(status, raw)
}

func decodeDataEnvelopeInto(raw []byte, out any) error {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err == nil {
		if data, ok := probe["data"]; ok {
			if err := json.Unmarshal(data, out); err != nil {
				return fmt.Errorf("agentauth: decode data envelope: %w", err)
			}
			return nil
		}
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("agentauth: decode response: %w", err)
	}
	return nil
}

func decodeAPIError(status int, raw []byte) error {
	apiErr := &APIError{StatusCode: status}
	if json.Unmarshal(raw, apiErr) == nil && apiErr.Code != "" {
		return apiErr
	}
	return fmt.Errorf("agentauth: HTTP %d: invalid error response", status)
}
