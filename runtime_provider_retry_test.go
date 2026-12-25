package agentauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRetryProviderWithAuthPaymentSetsTriad(t *testing.T) {
	t.Parallel()
	payload := json.RawMessage(`{"sig":"0xabc"}`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/paid" {
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("content-type=%q", r.Header.Get("Content-Type"))
		}
		if got := r.Header.Get("PAYMENT-SIGNATURE"); got != base64.StdEncoding.EncodeToString(payload) {
			t.Fatalf("PAYMENT-SIGNATURE=%q", got)
		}
		if r.Header.Get("X-AgentAuth-Payment-Execution") != "ape_1" {
			t.Fatalf("execution=%q", r.Header.Get("X-AgentAuth-Payment-Execution"))
		}
		if r.Header.Get("X-AgentAuth-Claim-Receipt") != "receipt" {
			t.Fatalf("receipt=%q", r.Header.Get("X-AgentAuth-Claim-Receipt"))
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != `{"hello":"world"}` {
			t.Fatalf("body=%s", body)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	body := []byte(`{"hello":"world"}`)
	req, err := http.NewRequest(http.MethodPost, server.URL+"/paid", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}

	client, err := NewRuntimeClient(RuntimeConfig{
		AuthURL: "https://auth.example", Signer: testRuntimeSigner(t), RetryAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.RetryProviderWithAuthPayment(context.Background(), RetryProviderWithAuthPaymentRequest{
		Request: req, PaymentPayload: payload, ExecutionID: "ape_1", ClaimReceipt: "receipt",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}

func TestRetryProviderWithAuthPaymentRejectsMissingFields(t *testing.T) {
	t.Parallel()
	client, err := NewRuntimeClient(RuntimeConfig{
		AuthURL: "https://auth.example", Signer: testRuntimeSigner(t), RetryAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://provider.example/x", nil)
	cases := []RetryProviderWithAuthPaymentRequest{
		{PaymentPayload: json.RawMessage(`{}`), ExecutionID: "ape_1", ClaimReceipt: "r"},
		{Request: req, ExecutionID: "ape_1", ClaimReceipt: "r"},
		{Request: req, PaymentPayload: json.RawMessage(`{}`), ExecutionID: "pex_1", ClaimReceipt: "r"},
		{Request: req, PaymentPayload: json.RawMessage(`{}`), ExecutionID: "ape_1"},
	}
	for i, in := range cases {
		if _, err := client.RetryProviderWithAuthPayment(context.Background(), in); err == nil {
			t.Fatalf("case %d: expected error", i)
		}
	}
}

func TestRetryProviderWithAuthPaymentRejectsNonReplayableBody(t *testing.T) {
	t.Parallel()
	client, err := NewRuntimeClient(RuntimeConfig{
		AuthURL: "https://auth.example", Signer: testRuntimeSigner(t), RetryAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, "https://provider.example/x", bytes.NewReader([]byte(`{}`)))
	// Body set without GetBody → not replayable after Clone still has Body from original;
	// Clone copies GetBody; without GetBody, Body is not safely rewindable per our check.
	req.Body = io.NopCloser(bytes.NewReader([]byte(`{}`)))
	req.GetBody = nil
	_, err = client.RetryProviderWithAuthPayment(context.Background(), RetryProviderWithAuthPaymentRequest{
		Request: req, PaymentPayload: json.RawMessage(`{}`), ExecutionID: "ape_1", ClaimReceipt: "r",
	})
	if err == nil {
		t.Fatal("expected replayable-body error")
	}
}

func TestRetryProviderWithAuthPaymentQuote(t *testing.T) {
	const header = "X-AgentPay-Quote-Id"
	for _, tc := range []struct {
		name, payload, want string
		invalid             bool
	}{
		{"dynamic", `{"accepted":{"extra":{"quoteId":"quote_abc-1"}}}`, "quote_abc-1", false},
		{"fixed", `{"accepted":{"extra":{}}}`, "", false},
		{"empty", `{"accepted":{"extra":{"quoteId":""}}}`, "", true},
		{"null", `{"accepted":{"extra":{"quoteId":null}}}`, "", true},
		{"numeric", `{"accepted":{"extra":{"quoteId":123}}}`, "", true},
		{"unsafe", `{"accepted":{"extra":{"quoteId":"a\r\nb"}}}`, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.invalid || r.Header.Get(header) != tc.want || len(r.Header.Values(header)) > 1 || r.Header.Get("PAYMENT-SIGNATURE") != base64.StdEncoding.EncodeToString([]byte(tc.payload)) {
					t.Error("unexpected payment headers")
				}
			}))
			defer srv.Close()
			req, _ := http.NewRequest(http.MethodPost, srv.URL, bytes.NewReader([]byte("body")))
			req.Header.Add(header, "stale")
			req.Header.Add(header, "duplicate")
			c := &RuntimeClient{httpClient: srv.Client()}
			for i := 0; i < 2; i++ {
				resp, err := c.RetryProviderWithAuthPayment(context.Background(), RetryProviderWithAuthPaymentRequest{Request: req, PaymentPayload: json.RawMessage(tc.payload), ExecutionID: "ape_1", ClaimReceipt: "receipt"})
				if resp != nil {
					resp.Body.Close()
				}
				if (err != nil) != tc.invalid {
					t.Fatalf("retry error: %v", err)
				}
				if len(req.Header.Values(header)) != 2 || req.Header.Get(header) != "stale" {
					t.Fatal("modified original request")
				}
			}
		})
	}
}
