package agentauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestDisablePaymentProtectionRequiresAck(t *testing.T) {
	t.Parallel()
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.DisablePaymentProtection(context.Background(), DisablePaymentProtectionRequest{
		BindingID: "arb_1", ConfirmationRef: "pmode_1", Acknowledged: false,
		IdempotencyKey: "idem-ack",
	})
	if !errors.Is(err, ErrAcknowledgementRequired) {
		t.Fatalf("err=%v", err)
	}
	if called {
		t.Fatal("must not send HTTP when Acknowledged=false")
	}
}

func TestDisablePaymentProtectionZeroBindingWalletDirectWaitNoGet(t *testing.T) {
	t.Parallel()
	var posts, gets atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth-payment-mode-operations":
			posts.Add(1)
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			var body map[string]any
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Fatal(err)
			}
			if _, ok := body["binding_id"]; ok {
				t.Fatalf("zero-binding body must omit binding_id, got %v", body)
			}
			if body["wallet_id"] != "wal_1" || body["wallet_project_id"] != "prj_1" {
				t.Fatalf("wallet fields=%v", body)
			}
			if body["wallet_exit_assertion"] != "eyJexit" {
				t.Fatalf("wallet_exit_assertion=%v", body["wallet_exit_assertion"])
			}
			if body["wallet_downgrade_policy"] != "FORCE_WALLET_LEGACY" {
				t.Fatalf("policy=%v", body["wallet_downgrade_policy"])
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"operation_id": "apo_wallet_direct",
				"target_mode":  "LEGACY",
				"status":       "SUCCEEDED",
				"step":         "done",
				"source":       PaymentModeSourceWalletDirect,
			})
		case r.Method == http.MethodGet:
			gets.Add(1)
			t.Fatalf("WALLET_DIRECT Wait must not GET, got %s %s", r.Method, r.URL.Path)
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := client.DisablePaymentProtection(context.Background(), DisablePaymentProtectionRequest{
		// BindingID empty
		WalletID: "wal_1", WalletProjectID: "prj_1",
		WalletExitAssertion: "eyJexit",
		ConfirmationRef:     "pmode_zb", Acknowledged: true,
		Reason: "exit-auth-before-binding", IdempotencyKey: "idem-zb",
		Wait: &WaitOption{Timeout: time.Second, PollInterval: 10 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	if op.Source != PaymentModeSourceWalletDirect || op.Status != "SUCCEEDED" || posts.Load() != 1 || gets.Load() != 0 {
		t.Fatalf("op=%+v posts=%d gets=%d", op, posts.Load(), gets.Load())
	}
}

func TestDisablePaymentProtectionWalletPathCoercesSafeSkip(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatal(err)
		}
		if body["wallet_downgrade_policy"] != "FORCE_WALLET_LEGACY" {
			t.Fatalf("SAFE_SKIP must coerce to FORCE, got %v", body["wallet_downgrade_policy"])
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"operation_id": "apo_force",
			"binding_id":   "arb_1",
			"target_mode":  "LEGACY",
			"status":       "PAUSING",
			"step":         "pause",
			"source":       PaymentModeSourceModeOperation,
		})
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := client.DisablePaymentProtection(context.Background(), DisablePaymentProtectionRequest{
		BindingID: "arb_1", WalletID: "wal_1", WalletProjectID: "prj_1",
		ConfirmationRef: "pmode_1", Acknowledged: true,
		DowngradePolicy: "SAFE_SKIP", IdempotencyKey: "idem-coerce",
	})
	if err != nil || op.OperationID != "apo_force" {
		t.Fatalf("op=%+v err=%v", op, err)
	}
}

func TestDisablePaymentProtectionHalfWalletZeroHTTP(t *testing.T) {
	t.Parallel()
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.DisablePaymentProtection(context.Background(), DisablePaymentProtectionRequest{
		BindingID: "arb_1", WalletID: "wal_1", // missing WalletProjectID
		ConfirmationRef: "pmode_1", Acknowledged: true, IdempotencyKey: "idem-half",
	})
	if err == nil || called {
		t.Fatalf("err=%v called=%v", err, called)
	}

	called = false
	_, err = client.DisablePaymentProtection(context.Background(), DisablePaymentProtectionRequest{
		// empty BindingID, incomplete wallet
		WalletID: "wal_1", ConfirmationRef: "pmode_1", Acknowledged: true, IdempotencyKey: "idem-empty-half",
	})
	if err == nil || called {
		t.Fatalf("empty-binding half wallet err=%v called=%v", err, called)
	}
}

func TestDisablePaymentProtectionDefaultsForcePolicy(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/auth-payment-mode-operations" {
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatal(err)
		}
		if body["target_mode"] != "LEGACY" {
			t.Fatalf("target_mode=%v", body["target_mode"])
		}
		if body["wallet_downgrade_policy"] != "FORCE_WALLET_LEGACY" {
			t.Fatalf("wallet_downgrade_policy=%v", body["wallet_downgrade_policy"])
		}
		if body["confirmation_ref"] != "pmode_1" || body["binding_id"] != "arb_1" {
			t.Fatalf("body=%v", body)
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"operation_id": "apo_disable",
			"binding_id":   "arb_1",
			"target_mode":  "LEGACY",
			"status":       "PAUSING",
			"step":         "pause",
		})
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := client.DisablePaymentProtection(context.Background(), DisablePaymentProtectionRequest{
		BindingID: "arb_1", ConfirmationRef: "pmode_1", Acknowledged: true,
		Reason: "exit-auth", IdempotencyKey: "idem-disable",
	})
	if err != nil || op.OperationID != "apo_disable" || op.TargetMode != "LEGACY" {
		t.Fatalf("op=%+v err=%v", op, err)
	}
}

func TestDisablePaymentProtectionWaitPreservesOperationOnPollError(t *testing.T) {
	t.Parallel()
	var posts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth-payment-mode-operations":
			posts.Add(1)
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"operation_id": "apo_created",
				"binding_id":   "arb_1",
				"target_mode":  "LEGACY",
				"status":       "PAUSING",
				"step":         "pause",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/auth-payment-mode-operations/apo_created":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error_code":"UPSTREAM","error_message":"boom"}`))
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := client.DisablePaymentProtection(context.Background(), DisablePaymentProtectionRequest{
		BindingID: "arb_1", ConfirmationRef: "pmode_1", Acknowledged: true,
		IdempotencyKey: "idem-wait-err",
		Wait:           &WaitOption{Timeout: 50 * time.Millisecond, PollInterval: 10 * time.Millisecond},
	})
	if err == nil || op.OperationID != "apo_created" || posts.Load() != 1 {
		t.Fatalf("op=%+v err=%v posts=%d", op, err, posts.Load())
	}
}

func TestSwitchToAuthPaymentModePostsAgentAuth(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/auth-payment-mode-operations" {
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatal(err)
		}
		if body["target_mode"] != "AGENT_AUTH" {
			t.Fatalf("target_mode=%v", body["target_mode"])
		}
		if _, ok := body["wallet_downgrade_policy"]; ok {
			t.Fatalf("Switch must not set wallet_downgrade_policy, got %v", body["wallet_downgrade_policy"])
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"operation_id": "apo_switch",
			"binding_id":   "arb_1",
			"target_mode":  "AGENT_AUTH",
			"status":       "ENABLING_WALLET",
			"step":         "wallet",
		})
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := client.SwitchToAuthPaymentMode(context.Background(), SwitchToAuthPaymentModeRequest{
		BindingID: "arb_1", ConfirmationRef: "pmode_2", Reason: "back-to-auth",
		IdempotencyKey: "idem-switch",
	})
	if err != nil || op.OperationID != "apo_switch" || op.TargetMode != "AGENT_AUTH" {
		t.Fatalf("op=%+v err=%v", op, err)
	}
}
