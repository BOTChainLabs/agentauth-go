package agentauth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuthorizePrepareAndSignWalletValidatesWalletBeforePrepare(t *testing.T) {
	t.Parallel()
	authorizeCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		authorizeCalls++
	}))
	defer server.Close()

	client, err := NewRuntimeClient(RuntimeConfig{
		AuthURL: server.URL, AgentPayURL: server.URL, Signer: testRuntimeSigner(t), RetryAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.AuthorizePrepareAndSignWallet(context.Background(), AuthorizePrepareAndSignWalletRequest{
		AuthorizeAndPrepareRequest: AuthorizeAndPrepareRequest{
			PaymentContextToken: "ctx", BusinessKey: "biz-no-wallet",
		},
		WalletID: "wal_1",
	})
	if err == nil || authorizeCalls != 0 {
		t.Fatalf("err=%v authorizeCalls=%d", err, authorizeCalls)
	}

	_, err = client.AuthorizePrepareAndSignWallet(context.Background(), AuthorizePrepareAndSignWalletRequest{
		AuthorizeAndPrepareRequest: AuthorizeAndPrepareRequest{
			PaymentContextToken: "ctx", BusinessKey: "biz-bad-id",
		},
		WalletBaseURL: server.URL,
		WalletID:      "wal/bad",
	})
	if err == nil || authorizeCalls != 0 {
		t.Fatalf("bad id err=%v authorizeCalls=%d", err, authorizeCalls)
	}
}

func TestAuthorizePrepareAndSignWalletOnlySignsWhenPrepared(t *testing.T) {
	t.Parallel()
	walletCalls := 0
	authServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/authorizations:authorize":
			fmt.Fprint(w, `{"decision":"DENY","reason_code":"LIMIT","replayed":false}`)
		default:
			t.Fatalf("unexpected auth path %s", r.URL.Path)
		}
	}))
	defer authServer.Close()
	walletServer := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		walletCalls++
	}))
	defer walletServer.Close()

	client, err := NewRuntimeClient(RuntimeConfig{
		AuthURL: authServer.URL, AgentPayURL: authServer.URL, WalletURL: walletServer.URL,
		Signer: testRuntimeSigner(t), RetryAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.AuthorizePrepareAndSignWallet(context.Background(), AuthorizePrepareAndSignWalletRequest{
		AuthorizeAndPrepareRequest: AuthorizeAndPrepareRequest{
			PaymentContextToken: "ctx", BusinessKey: "biz-deny-sign",
		},
		WalletID: "wal_1",
	})
	if err != nil || result.Outcome != "DENIED" || result.Sign != nil || walletCalls != 0 {
		t.Fatalf("result=%+v err=%v walletCalls=%d", result, err, walletCalls)
	}
}

func TestAuthorizePrepareAndSignWalletSignsOnAllow(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/authorizations:authorize", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"decision":"ALLOW","authorization_id":"aat_1","session_id":"ses_test","authorization_proof":"proof","replayed":false}`)
	})
	mux.HandleFunc("/v1/auth-payment-executions", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"payment_execution_id":"ape_1","authorization_id":"aat_1","status":"CLAIMED","claim_receipt":"receipt"}`)
	})
	mux.HandleFunc("/v1/wallets/wal_1/x402-authorizations", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "SIGNED", "payment_payload": map[string]any{"x": 1},
		})
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := NewRuntimeClient(RuntimeConfig{
		AuthURL: server.URL, AgentPayURL: server.URL, WalletURL: server.URL,
		Signer: testRuntimeSigner(t), RetryAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.AuthorizePrepareAndSignWallet(context.Background(), AuthorizePrepareAndSignWalletRequest{
		AuthorizeAndPrepareRequest: AuthorizeAndPrepareRequest{
			PaymentContextToken: "ctx", BusinessKey: "biz-sign-ok",
		},
		WalletID: "wal_1",
	})
	if err != nil || result.Outcome != "ALLOW_PREPARED" || result.Sign == nil || result.Sign.Status != "SIGNED" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}
