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
			"source":                  PaymentModeSourceModeOperation,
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
	if op.Source != PaymentModeSourceModeOperation {
		t.Fatalf("source=%q", op.Source)
	}
}

func TestCreatePaymentModeOperationZeroBindingOmitsBindingID(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if _, ok := body["binding_id"]; ok {
			t.Fatalf("binding_id must be omitted, body=%v", body)
		}
		if body["wallet_id"] != "wal_zb" || body["wallet_project_id"] != "prj_zb" {
			t.Fatalf("body=%v", body)
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"target_mode": "LEGACY",
			"status":      "SUCCEEDED",
			"step":        "done",
			"source":      PaymentModeSourceWalletDirect,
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
		TargetMode: "LEGACY", ConfirmationRef: "pmode_zb",
		WalletID: "wal_zb", WalletProjectID: "prj_zb", IdempotencyKey: "idem-zb-create",
	})
	if err != nil || op.Source != PaymentModeSourceWalletDirect || op.Status != "SUCCEEDED" {
		t.Fatalf("op=%+v err=%v", op, err)
	}
	if op.OperationID != "" {
		t.Fatalf("WALLET_DIRECT may omit operation_id, got %q", op.OperationID)
	}
}

func TestCreatePaymentModeOperationEmptyBindingRejectsAgentAuth(t *testing.T) {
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
	_, err = client.CreatePaymentModeOperation(context.Background(), CreatePaymentModeOperationRequest{
		TargetMode: "AGENT_AUTH", ConfirmationRef: "pmode_1",
		WalletID: "wal_1", WalletProjectID: "prj_1", IdempotencyKey: "idem-aa",
	})
	if err == nil || called {
		t.Fatalf("err=%v called=%v", err, called)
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

func TestWalletScopedBlockedConflictRequiresWalletPair(t *testing.T) {
	in := CreatePaymentModeOperationRequest{TargetMode: "LEGACY", WalletID: "wal_a", WalletProjectID: "prj_a"}
	for _, tc := range []struct {
		wallet, project string
		want            bool
	}{
		{"wal_a", "prj_a", true}, {"wal_b", "prj_a", false}, {"wal_a", "prj_b", false}, {"", "prj_a", false}, {"wal_a", "", false},
	} {
		raw, err := json.Marshal(map[string]any{"data": map[string]string{"operation_id": "apo_a", "target_mode": "LEGACY", "status": "BLOCKED", "wallet_id": tc.wallet, "wallet_project_id": tc.project}})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := acceptConflictModeOperation(raw, in); ok != tc.want {
			t.Errorf("wallet=%q project=%q accepted=%v", tc.wallet, tc.project, ok)
		}
	}
}
