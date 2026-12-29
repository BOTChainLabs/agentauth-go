package agentauth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSignAuthWalletPaymentSigned(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/wallets/wal_1/x402-authorizations" {
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("X-API-Key") != "" || r.Header.Get("X-Controller-Key") != "" ||
			r.Header.Get("X-Internal-Admin-Token") != "" || r.Header.Get("Authorization") != "" {
			t.Fatal("management credentials must not be set")
		}
		if r.Header.Get("X-Request-Signature") == "" || r.Header.Get("X-Session-ID") != "ses_test" {
			t.Fatal("missing runtime wallet signature")
		}
		if r.Header.Get("Idempotency-Key") != "biz-sign" {
			t.Fatalf("idempotency=%q", r.Header.Get("Idempotency-Key"))
		}
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatal(err)
		}
		if body["payment_context_token"] != "ctx" || body["claim_receipt"] != "receipt" {
			t.Fatalf("body=%v", body)
		}
		if _, ok := body["approval_token"]; ok {
			t.Fatal("approval_token must not be sent")
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorization_id": "wax_1",
			"status":           "SIGNED",
			"payment_payload":  map[string]any{"sig": "0xabc"},
			"replayed":         false,
		})
	}))
	defer server.Close()

	client, err := NewRuntimeClient(RuntimeConfig{
		AuthURL: "https://auth.example", WalletURL: server.URL, Signer: testRuntimeSigner(t), RetryAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := client.SignAuthWalletPayment(context.Background(), SignAuthWalletPaymentRequest{
		WalletID: "wal_1", PaymentContextToken: "ctx", ClaimReceipt: "receipt", BusinessKey: "biz-sign",
	})
	if err != nil || out.Status != "SIGNED" || len(out.PaymentPayload) == 0 || out.AuthorizationID != "wax_1" {
		t.Fatalf("out=%+v err=%v", out, err)
	}
}

func TestSignAuthWalletPaymentReplayed(t *testing.T) {
	t.Parallel()
	const businessKey = "biz-replay"
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("Idempotency-Key") != businessKey {
			t.Fatalf("idempotency=%q", r.Header.Get("Idempotency-Key"))
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorization_id": "wax_replay",
			"status":           "SIGNED",
			"payment_payload":  map[string]any{"sig": "0xreplay"},
			"replayed":         true,
		})
	}))
	defer server.Close()

	client, err := NewRuntimeClient(RuntimeConfig{
		AuthURL: "https://auth.example", WalletURL: server.URL, Signer: testRuntimeSigner(t), RetryAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := SignAuthWalletPaymentRequest{
		WalletID: "wal_1", PaymentContextToken: "ctx", ClaimReceipt: "receipt", BusinessKey: businessKey,
	}
	first, err := client.SignAuthWalletPayment(context.Background(), req)
	if err != nil || !first.Replayed || first.Status != "SIGNED" || first.AuthorizationID != "wax_replay" ||
		len(first.PaymentPayload) == 0 {
		t.Fatalf("first=%+v err=%v", first, err)
	}
	second, err := client.SignAuthWalletPayment(context.Background(), req)
	if err != nil || !second.Replayed || second.Status != "SIGNED" || second.AuthorizationID != "wax_replay" {
		t.Fatalf("second=%+v err=%v", second, err)
	}
	if hits != 2 {
		t.Fatalf("hits=%d want 2 same-key calls", hits)
	}
}

func TestSignAuthWalletPaymentRejectsNullPayload(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"SIGNED","payment_payload":null}`))
	}))
	defer server.Close()

	client, err := NewRuntimeClient(RuntimeConfig{
		AuthURL: "https://auth.example", WalletURL: server.URL, Signer: testRuntimeSigner(t), RetryAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.SignAuthWalletPayment(context.Background(), SignAuthWalletPaymentRequest{
		WalletID: "wal_1", PaymentContextToken: "ctx", ClaimReceipt: "receipt", BusinessKey: "biz-null",
	})
	if err == nil {
		t.Fatal("expected null payment_payload rejection")
	}
}

func TestSignAuthWalletPaymentRejectsEmptyReceipt(t *testing.T) {
	t.Parallel()
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	defer server.Close()

	client, err := NewRuntimeClient(RuntimeConfig{
		AuthURL: "https://auth.example", WalletURL: server.URL, Signer: testRuntimeSigner(t), RetryAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.SignAuthWalletPayment(context.Background(), SignAuthWalletPaymentRequest{
		WalletID: "wal_1", PaymentContextToken: "ctx", ClaimReceipt: "", BusinessKey: "biz-empty",
	})
	if err == nil || called {
		t.Fatalf("err=%v called=%v", err, called)
	}
}

func TestSignAuthWalletPaymentUsesRequestWalletURL(t *testing.T) {
	t.Parallel()
	cfgHit, reqHit := false, false
	cfgServer := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		cfgHit = true
	}))
	defer cfgServer.Close()
	reqServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqHit = true
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":          "SIGNED",
			"payment_payload": map[string]any{"ok": true},
		})
	}))
	defer reqServer.Close()

	client, err := NewRuntimeClient(RuntimeConfig{
		AuthURL: "https://auth.example", WalletURL: cfgServer.URL, Signer: testRuntimeSigner(t), RetryAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := client.SignAuthWalletPayment(context.Background(), SignAuthWalletPaymentRequest{
		WalletBaseURL: reqServer.URL, WalletID: "wal_1",
		PaymentContextToken: "ctx", ClaimReceipt: "receipt", BusinessKey: "biz-url",
	})
	if err != nil || out.Status != "SIGNED" || cfgHit || !reqHit {
		t.Fatalf("out=%+v err=%v cfgHit=%v reqHit=%v", out, err, cfgHit, reqHit)
	}
}
