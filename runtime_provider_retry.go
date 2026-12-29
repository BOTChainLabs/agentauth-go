package agentauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// RetryProviderWithAuthPaymentRequest retries a frozen business request with the
// Auth payment headers from AgentAuth《付款接入指南》§5.3.
type RetryProviderWithAuthPaymentRequest struct {
	// Request is the original business *http.Request (same method/URL/headers/body).
	// Body must be replayable via GetBody when present.
	Request        *http.Request
	PaymentPayload json.RawMessage // encoded as standard Base64 into PAYMENT-SIGNATURE
	ExecutionID    string          // X-AgentAuth-Payment-Execution (ape_...)
	ClaimReceipt   string          // X-AgentAuth-Claim-Receipt
	HTTPClient     *http.Client    // optional; defaults to the RuntimeClient HTTP client
}

// RetryProviderWithAuthPayment attaches the Auth payment triad and Do's the
// frozen Provider request. It does not interpret business status or PAYMENT-RESPONSE.
func (c *RuntimeClient) RetryProviderWithAuthPayment(ctx context.Context, in RetryProviderWithAuthPaymentRequest) (*http.Response, error) {
	if c == nil {
		return nil, errors.New("agentauth: nil RuntimeClient")
	}
	if in.Request == nil {
		return nil, errors.New("agentauth: frozen provider request required")
	}
	if !jsonObjectOrArrayPayload(in.PaymentPayload) {
		return nil, errors.New("agentauth: payment payload required")
	}
	if !validID(in.ExecutionID, "ape_") {
		return nil, errors.New("agentauth: invalid payment execution ID")
	}
	if in.ClaimReceipt == "" {
		return nil, errors.New("agentauth: claim receipt required")
	}
	req := in.Request.Clone(ctx)
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	// A frozen request may carry a stale quote. Only the signed acceptance
	// identifies the quote for this attempt, including on replay.
	const quoteHeader = "X-AgentPay-Quote-Id"
	for key := range req.Header {
		if strings.EqualFold(key, quoteHeader) {
			delete(req.Header, key)
		}
	}
	var payload struct {
		Accepted struct {
			Extra struct {
				QuoteID json.RawMessage `json:"quoteId"`
			} `json:"extra"`
		} `json:"accepted"`
	}
	if err := json.Unmarshal(in.PaymentPayload, &payload); err != nil {
		return nil, errors.New("agentauth: invalid payment payload")
	}
	if raw := payload.Accepted.Extra.QuoteID; raw != nil {
		var id string
		if json.Unmarshal(raw, &id) != nil || len(id) > 128 || !validID(id, "") {
			return nil, errors.New("agentauth: invalid payment quote ID")
		}
		req.Header.Set(quoteHeader, id)
	}
	if req.Body != nil && req.GetBody == nil {
		return nil, errors.New("agentauth: request body must be replayable")
	}
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, fmt.Errorf("agentauth: replay provider body: %w", err)
		}
		req.Body = body
	}
	req.Header.Set("PAYMENT-SIGNATURE", base64.StdEncoding.EncodeToString(in.PaymentPayload))
	req.Header.Set("X-AgentAuth-Payment-Execution", in.ExecutionID)
	req.Header.Set("X-AgentAuth-Claim-Receipt", in.ClaimReceipt)

	client := in.HTTPClient
	if client == nil {
		client = c.httpClient
	} else {
		copyClient := *client
		if copyClient.CheckRedirect == nil {
			copyClient.CheckRedirect = func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			}
		}
		client = &copyClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("agentauth: provider retry: %w", err)
	}
	return resp, nil
}
