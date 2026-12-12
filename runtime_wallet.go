package agentauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func jsonObjectOrArrayPayload(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false
	}
	return true
}

const maxWalletResponseBytes = 64 << 10

// SignAuthWalletPaymentRequest asks the Wallet API to Auth-sign a prepared claim.
// Body carries only payment_context_token and claim_receipt.
type SignAuthWalletPaymentRequest struct {
	WalletBaseURL       string // preferred; empty falls back to RuntimeConfig.WalletURL
	WalletID            string
	PaymentContextToken string
	ClaimReceipt        string
	BusinessKey         string
}

// SignAuthWalletPaymentResult is a SIGNED wallet Auth authorization payload.
type SignAuthWalletPaymentResult struct {
	AuthorizationID string          `json:"authorization_id,omitempty"`
	Status          string          `json:"status"`
	PaymentPayload  json.RawMessage `json:"payment_payload"`
	ExpiresAt       time.Time       `json:"expires_at,omitempty"`
	Replayed        bool            `json:"replayed,omitempty"`
}

// SignAuthWalletPayment posts to Wallet x402-authorizations with a Runtime
// signature (audience=wallet). It never sends X-API-Key, Controller Key, or Admin Token.
func (c *RuntimeClient) SignAuthWalletPayment(ctx context.Context, in SignAuthWalletPaymentRequest) (SignAuthWalletPaymentResult, error) {
	var out SignAuthWalletPaymentResult
	if c == nil || c.signer == nil {
		return out, errors.New("agentauth: nil RuntimeClient")
	}
	if in.ClaimReceipt == "" {
		return out, errors.New("agentauth: claim receipt required")
	}
	if in.PaymentContextToken == "" {
		return out, errors.New("agentauth: payment context token required")
	}
	if err := validateKey(in.BusinessKey); err != nil {
		return out, err
	}
	if !validWalletPathID(in.WalletID) {
		return out, errors.New("agentauth: invalid wallet ID")
	}
	base, err := resolveWalletBaseURL(c.walletURL, in.WalletBaseURL)
	if err != nil {
		return out, err
	}
	body, err := json.Marshal(struct {
		PaymentContextToken string `json:"payment_context_token"`
		ClaimReceipt        string `json:"claim_receipt"`
	}{in.PaymentContextToken, in.ClaimReceipt})
	if err != nil {
		return out, err
	}
	target, err := url.JoinPath(base, "v1", "wallets", in.WalletID, "x402-authorizations")
	if err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Type", "application/json")
	if err := c.signer.Sign(req, "wallet", in.BusinessKey); err != nil {
		return out, err
	}
	if req.Header.Get("X-API-Key") != "" || req.Header.Get("X-Controller-Key") != "" ||
		req.Header.Get("X-Internal-Admin-Token") != "" || req.Header.Get("Authorization") != "" {
		return out, errors.New("agentauth: mixed credentials are forbidden")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return out, fmt.Errorf("agentauth: wallet x402-authorizations: %w", err)
	}
	defer resp.Body.Close()
	raw, err := readLimited(resp.Body, maxWalletResponseBytes)
	if err != nil {
		return out, err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return out, decodeWalletAPIError(resp.StatusCode, raw)
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return SignAuthWalletPaymentResult{}, fmt.Errorf("agentauth: decode wallet authorization: %w", err)
	}
	if out.Status != "SIGNED" || !jsonObjectOrArrayPayload(out.PaymentPayload) {
		return SignAuthWalletPaymentResult{}, fmt.Errorf("agentauth: wallet authorization status=%s payload_len=%d", out.Status, len(out.PaymentPayload))
	}
	return out, nil
}

func validWalletPathID(id string) bool {
	if id == "" || len(id) > 64 || strings.ContainsAny(id, "/?#\\") {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func decodeWalletAPIError(status int, raw []byte) error {
	var envelope struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		ErrorCode    string `json:"error_code"`
		ErrorMessage string `json:"error_message"`
	}
	_ = json.Unmarshal(raw, &envelope)
	code := envelope.Error.Code
	if code == "" {
		code = envelope.ErrorCode
	}
	msg := envelope.Error.Message
	if msg == "" {
		msg = envelope.ErrorMessage
	}
	if code != "" {
		return &APIError{StatusCode: status, Code: code, Message: msg}
	}
	return fmt.Errorf("agentauth: HTTP %d: invalid error response", status)
}
