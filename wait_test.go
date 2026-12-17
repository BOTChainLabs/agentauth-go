package agentauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestWaitPaymentModeOperationTerminal(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth-payment-mode-operations/apo_wait" {
			t.Fatalf("path=%s", r.URL.Path)
		}
		n := calls.Add(1)
		status := "PAUSING"
		if n >= 2 {
			status = "SUCCEEDED"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"operation_id": "apo_wait",
			"binding_id":   "arb_1",
			"target_mode":  "LEGACY",
			"status":       status,
			"step":         "verify",
		})
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := client.WaitPaymentModeOperation(context.Background(), "apo_wait", WaitOption{
		Timeout: 2 * time.Second, PollInterval: 10 * time.Millisecond,
	})
	if err != nil || op.Status != "SUCCEEDED" || op.OperationID != "apo_wait" {
		t.Fatalf("op=%+v err=%v", op, err)
	}
	if calls.Load() < 2 {
		t.Fatalf("calls=%d", calls.Load())
	}
}

func TestWaitPaymentModeOperationEmptyIDFailsFast(t *testing.T) {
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
	_, err = client.WaitPaymentModeOperation(context.Background(), "", WaitOption{
		Timeout: time.Second, PollInterval: 10 * time.Millisecond,
	})
	if err == nil || called {
		t.Fatalf("err=%v called=%v", err, called)
	}
}

func TestWaitModeOpPreservingCreateWalletDirectShortCircuit(t *testing.T) {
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
	created := PaymentModeOperation{
		OperationID: "apo_direct",
		TargetMode:  "LEGACY",
		Status:      "SUCCEEDED",
		Source:      PaymentModeSourceWalletDirect,
	}
	op, err := waitModeOpPreservingCreate(context.Background(), client, created, WaitOption{
		Timeout: time.Second, PollInterval: 10 * time.Millisecond,
	})
	if err != nil || op.Source != PaymentModeSourceWalletDirect || called {
		t.Fatalf("op=%+v err=%v called=%v", op, err, called)
	}
}

func TestWaitModeOpPollsNonTerminalWalletDirect(t *testing.T) {
	t.Parallel()
	var gets int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
		gets++
		status := "PAUSING"
		if gets >= 2 {
			status = "SUCCEEDED"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"operation_id": "apo_wd_inflight",
			"target_mode":  "LEGACY",
			"status":       status,
			"step":         "wallet_direct_writing",
			"source":       PaymentModeSourceWalletDirect,
		})
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	created := PaymentModeOperation{
		OperationID: "apo_wd_inflight",
		TargetMode:  "LEGACY",
		Status:      "PAUSING",
		Source:      PaymentModeSourceWalletDirect,
	}
	op, err := waitModeOpPreservingCreate(context.Background(), client, created, WaitOption{
		Timeout: time.Second, PollInterval: 5 * time.Millisecond,
	})
	if err != nil || op.Status != "SUCCEEDED" || gets < 2 {
		t.Fatalf("op=%+v err=%v gets=%d", op, err, gets)
	}
}

func TestWaitPaymentModeOperationTimeout(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"operation_id": "apo_slow",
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
	op, err := client.WaitPaymentModeOperation(context.Background(), "apo_slow", WaitOption{
		Timeout: 40 * time.Millisecond, PollInterval: 10 * time.Millisecond,
	})
	if !errors.Is(err, ErrWaitTimeout) {
		t.Fatalf("err=%v", err)
	}
	if op.OperationID != "apo_slow" || op.Status != "PAUSING" {
		t.Fatalf("last op=%+v", op)
	}
}

func TestWaitPaymentModeOperationBoundsSlowGET(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(500 * time.Millisecond):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"operation_id": "apo_late",
				"binding_id":   "arb_1",
				"target_mode":  "LEGACY",
				"status":       "SUCCEEDED",
				"step":         "done",
			})
		}
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
		HTTPClient: &http.Client{Timeout: 2 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	op, err := client.WaitPaymentModeOperation(context.Background(), "apo_late", WaitOption{
		Timeout: 80 * time.Millisecond, PollInterval: 10 * time.Millisecond,
	})
	elapsed := time.Since(started)
	if !errors.Is(err, ErrWaitTimeout) {
		t.Fatalf("err=%v op=%+v", err, op)
	}
	if op.Status == "SUCCEEDED" {
		t.Fatal("must not treat a late READY/SUCCEEDED as success after wait timeout")
	}
	if elapsed > 300*time.Millisecond {
		t.Fatalf("wait ignored Timeout for slow GET: elapsed=%s", elapsed)
	}
}

func TestWaitPaymentModeOperationPreservesHTTPClientTimeout(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(300 * time.Millisecond):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"operation_id": "apo_http_timeout",
				"binding_id":   "arb_1",
				"target_mode":  "LEGACY",
				"status":       "SUCCEEDED",
				"step":         "done",
			})
		}
	}))
	defer server.Close()

	client, err := NewControllerClient(ControllerConfig{
		BaseURL: server.URL, ControllerKey: "ck_demo", ProjectID: "project-a",
		HTTPClient: &http.Client{Timeout: 50 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := client.WaitPaymentModeOperation(context.Background(), "apo_http_timeout", WaitOption{
		Timeout: 2 * time.Second, PollInterval: 10 * time.Millisecond,
	})
	if err == nil || errors.Is(err, ErrWaitTimeout) {
		t.Fatalf("want raw HTTP client timeout, got err=%v op=%+v", err, op)
	}
}
