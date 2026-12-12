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
