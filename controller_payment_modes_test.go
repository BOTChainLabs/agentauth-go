package agentauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGetPaymentModesBareJSON(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet ||
			r.URL.Path != "/v1/auth-payment-modes/arb_1" ||
			r.Header.Get("X-Controller-Key") != "ck_demo" {
			t.Fatalf("unexpected request method=%s path=%s key=%q", r.Method, r.URL.Path, r.Header.Get("X-Controller-Key"))
		}
		if r.Header.Get("Idempotency-Key") != "" {
			t.Fatal("GET must not carry Idempotency-Key")
		}
		if r.URL.Query().Get("wallet_id") != "wal_1" || r.URL.Query().Get("wallet_project_id") != "prj_1" {
			t.Fatalf("query=%v", r.URL.Query())
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"binding_id":              "arb_1",
			"available_payment_modes": []string{"AGENT_AUTH"},
			"pause":                   false,
			"open_auth_executions":    0,
			"protections":             map[string]any{"enabled": true},
			"observed_at":             "2026-11-17T08:00:00Z",
		})
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	view, err := client.GetPaymentModes(context.Background(), "arb_1", PaymentModesOptions{
		WalletID: "wal_1", WalletProjectID: "prj_1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if view.BindingID != "arb_1" || len(view.AvailablePaymentModes) != 1 || view.AvailablePaymentModes[0] != "AGENT_AUTH" {
		t.Fatalf("view=%+v", view)
	}
}

func TestGetPaymentModesDataEnvelope(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"binding_id":              "arb_1",
				"available_payment_modes": []string{"LEGACY"},
				"pause":                   false,
				"open_auth_executions":    1,
				"observed_at":             "2026-11-17T08:00:00Z",
			},
		})
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	view, err := client.GetPaymentModes(context.Background(), "arb_1", PaymentModesOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if view.BindingID != "arb_1" || view.AvailablePaymentModes[0] != "LEGACY" || view.OpenAuthExecutions != 1 {
		t.Fatalf("view=%+v", view)
	}
}

func TestGetPaymentModesRejectsWrongBinding(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"binding_id":              "arb_other",
			"available_payment_modes": []string{"AGENT_AUTH"},
			"observed_at":             "2026-11-17T08:00:00Z",
		})
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetPaymentModes(context.Background(), "arb_1", PaymentModesOptions{}); err == nil {
		t.Fatal("accepted mismatched binding")
	}
}

func TestCreatePaymentModeOperationAccepted(t *testing.T) {
	t.Parallel()
	var sawIdempotency bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/auth-payment-mode-operations" {
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Idempotency-Key") != "idem-1" || r.Header.Get("X-Controller-Key") != "ck_demo" {
			t.Fatalf("headers idem=%q key=%q", r.Header.Get("Idempotency-Key"), r.Header.Get("X-Controller-Key"))
		}
		sawIdempotency = true
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"operation_id":            "apo_1",
			"binding_id":              "arb_1",
			"target_mode":             "LEGACY",
			"status":                  "PAUSING",
			"step":                    "pause",
			"available_payment_modes": []string{"SWITCHING"},
		})
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := client.CreatePaymentModeOperation(context.Background(), CreatePaymentModeOperationRequest{
		BindingID: "arb_1", TargetMode: "LEGACY", Reason: "exit", ConfirmationRef: "pmode_1",
		IdempotencyKey: "idem-1",
	})
	if err != nil || op.OperationID != "apo_1" || op.Status != "PAUSING" || !sawIdempotency {
		t.Fatalf("op=%+v err=%v saw=%v", op, err, sawIdempotency)
	}
}

func TestCreatePaymentModeOperationDataEnvelope(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"operation_id": "apo_env",
				"binding_id":   "arb_1",
				"target_mode":  "AGENT_AUTH",
				"status":       "SUCCEEDED",
				"step":         "VERIFYING",
			},
		})
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := client.CreatePaymentModeOperation(context.Background(), CreatePaymentModeOperationRequest{
		BindingID: "arb_1", TargetMode: "AGENT_AUTH", ConfirmationRef: "pmode_1",
		IdempotencyKey: "idem-env",
	})
	if err != nil || op.OperationID != "apo_env" || op.Status != "SUCCEEDED" {
		t.Fatalf("op=%+v err=%v", op, err)
	}
}

func TestCreatePaymentModeOperation409BlockedOK(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"operation_id":  "apo_blocked",
			"binding_id":    "arb_1",
			"target_mode":   "AGENT_AUTH",
			"status":        "BLOCKED",
			"step":          "WALLET_UPGRADE_BLOCKED",
			"result_reason": "WALLET_UPGRADE_BLOCKED",
		})
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := client.CreatePaymentModeOperation(context.Background(), CreatePaymentModeOperationRequest{
		BindingID: "arb_1", TargetMode: "AGENT_AUTH", Reason: "back", ConfirmationRef: "pmode_1",
		IdempotencyKey: "idem-blocked",
	})
	if err != nil || op.OperationID != "apo_blocked" || op.BindingID != "arb_1" ||
		op.Status != "BLOCKED" || op.ResultReason != "WALLET_UPGRADE_BLOCKED" {
		t.Fatalf("op=%+v err=%v", op, err)
	}
}

func TestCreatePaymentModeOperation409RejectWrongBinding(t *testing.T) {
	t.Parallel()
	assertCreate409Rejected(t, map[string]any{
		"operation_id": "apo_other", "binding_id": "arb_other",
		"target_mode": "AGENT_AUTH", "status": "BLOCKED",
	})
}

func TestCreatePaymentModeOperation409RejectWrongTarget(t *testing.T) {
	t.Parallel()
	assertCreate409Rejected(t, map[string]any{
		"operation_id": "apo_other", "binding_id": "arb_1",
		"target_mode": "LEGACY", "status": "BLOCKED",
	})
}

func TestCreatePaymentModeOperation409RejectInProgress(t *testing.T) {
	t.Parallel()
	assertCreate409Rejected(t, map[string]any{
		"operation_id": "apo_active", "binding_id": "arb_1",
		"target_mode": "AGENT_AUTH", "status": "PAUSING",
	})
}

// v0.2.0 intentionally correlates only BLOCKED on 409 (Demo matrix). Same
// binding+target SUCCEEDED stays a hard conflict until a follow-up widens it.
func TestCreatePaymentModeOperation409RejectSucceeded(t *testing.T) {
	t.Parallel()
	assertCreate409Rejected(t, map[string]any{
		"operation_id": "apo_done", "binding_id": "arb_1",
		"target_mode": "AGENT_AUTH", "status": "SUCCEEDED",
	})
}

func assertCreate409Rejected(t *testing.T, body map[string]any) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(body)
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.CreatePaymentModeOperation(context.Background(), CreatePaymentModeOperationRequest{
		BindingID: "arb_1", TargetMode: "AGENT_AUTH", ConfirmationRef: "pmode_1",
		IdempotencyKey: "idem-reject",
	})
	if err == nil {
		t.Fatal("expected error")
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		if apiErr.StatusCode != http.StatusConflict {
			t.Fatalf("StatusCode=%d err=%v", apiErr.StatusCode, err)
		}
		return
	}
	if !strings.Contains(err.Error(), "409") {
		t.Fatalf("want 409-related error, got %v", err)
	}
}

func TestGetPaymentModeOperation(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/auth-payment-mode-operations/apo_1" {
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"operation_id":            "apo_1",
			"binding_id":              "arb_1",
			"target_mode":             "LEGACY",
			"status":                  "SUCCEEDED",
			"step":                    "VERIFYING",
			"available_payment_modes": []string{"LEGACY"},
		})
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := client.GetPaymentModeOperation(context.Background(), "apo_1")
	if err != nil || op.Status != "SUCCEEDED" || op.AvailablePaymentModes[0] != "LEGACY" {
		t.Fatalf("op=%+v err=%v", op, err)
	}
}
