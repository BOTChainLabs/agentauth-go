package agentauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGetPaymentProtectionEnabled(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"binding_id":              "arb_1",
			"available_payment_modes": []string{"AGENT_AUTH"},
			"gaps":                    []string{},
			"wallet":                  map[string]any{"wallet_id": "wal_1", "auth_mode": "AGENT_AUTH"},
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
	view, err := client.GetPaymentProtection(context.Background(), "arb_1", PaymentModesOptions{})
	if err != nil || view.Status != "ENABLED" || !view.CanPayAuth || view.CanPayLegacy || view.WalletAuthMode != "AGENT_AUTH" {
		t.Fatalf("view=%+v err=%v", view, err)
	}
}

func TestGetPaymentProtectionSwitching(t *testing.T) {
	t.Parallel()
	opID := "apo_1"
	view := mapPaymentProtection(PaymentModesView{
		AvailablePaymentModes: []string{"SWITCHING"},
		ActiveOperationID:     &opID,
	})
	if view.Status != "SWITCHING" || view.CanPayAuth || view.CanPayLegacy || view.ActiveOpID == nil || *view.ActiveOpID != opID {
		t.Fatalf("view=%+v", view)
	}
}

func TestGetPaymentProtectionDisabled(t *testing.T) {
	t.Parallel()
	view := mapPaymentProtection(PaymentModesView{
		AvailablePaymentModes: []string{"LEGACY"},
	})
	if view.Status != "DISABLED" || view.CanPayAuth || !view.CanPayLegacy {
		t.Fatalf("view=%+v", view)
	}
}
