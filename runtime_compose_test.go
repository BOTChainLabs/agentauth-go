package agentauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testRuntimeSigner(t *testing.T) *RuntimeSigner {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	signer, err := NewRuntimeSigner("ses_test", key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func TestAuthorizeAndPrepareAllowed(t *testing.T) {
	t.Parallel()
	var contextCalls, authorizeCalls, prepareCalls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth-payment-contexts":
			contextCalls++
			fmt.Fprint(w, `{"data":{"payment_context_token":"ctx_1","context_expires_at":"2026-11-10T10:00:00Z","canonical_payment":{"resource_binding_id":"arb_1"}}}`)
		case "/v1/authorizations:authorize":
			authorizeCalls++
			if r.Header.Get("Idempotency-Key") != "biz-1" {
				t.Fatalf("business key=%q", r.Header.Get("Idempotency-Key"))
			}
			fmt.Fprint(w, `{"decision":"ALLOW","authorization_id":"aat_1","session_id":"ses_test","authorization_proof":"proof","replayed":false}`)
		case "/v1/auth-payment-executions":
			prepareCalls++
			if r.Header.Get("Idempotency-Key") != "biz-1" {
				t.Fatalf("prepare key=%q", r.Header.Get("Idempotency-Key"))
			}
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{"payment_execution_id":"ape_1","authorization_id":"aat_1","status":"CLAIMED","claim_receipt":"receipt"}`)
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	client, err := NewRuntimeClient(RuntimeConfig{
		AuthURL: server.URL, AgentPayURL: server.URL, Signer: testRuntimeSigner(t), RetryAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	reqBody := PaymentContextRequest{
		ResourceBindingID: "arb_1", ServiceID: "svc", ConfigVersion: 1,
		PaymentRequired: json.RawMessage(`{}`),
		RequestBinding:  RequestBinding{Method: "GET", ResourceURL: "https://example.com", RequestHash: strings.Repeat("a", 64), RequestHashVersion: "agentpay-request-v1"},
	}
	result, err := client.AuthorizeAndPreparePayment(context.Background(), AuthorizeAndPrepareRequest{
		PaymentContextRequest: &reqBody,
		BusinessKey:           "biz-1",
	})
	if err != nil || result.Outcome != "ALLOW_PREPARED" || result.Execution == nil || result.Execution.ClaimReceipt != "receipt" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if contextCalls != 1 || authorizeCalls != 1 || prepareCalls != 1 {
		t.Fatalf("calls context=%d authorize=%d prepare=%d", contextCalls, authorizeCalls, prepareCalls)
	}
}

func TestAuthorizeAndPrepareDeniedSkipsPrepare(t *testing.T) {
	t.Parallel()
	prepareCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/authorizations:authorize":
			fmt.Fprint(w, `{"decision":"DENY","reason_code":"BUDGET_EXCEEDED","replayed":false}`)
		case "/v1/auth-payment-executions":
			prepareCalls++
			w.WriteHeader(500)
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	client, err := NewRuntimeClient(RuntimeConfig{
		AuthURL: server.URL, AgentPayURL: server.URL, Signer: testRuntimeSigner(t), RetryAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.AuthorizeAndPrepareWithContext(context.Background(), "ctx_1", "biz-deny")
	if err != nil || result.Outcome != "DENIED" || result.Execution != nil || prepareCalls != 0 {
		t.Fatalf("result=%+v err=%v prepare=%d", result, err, prepareCalls)
	}
}

func TestAuthorizeAndPrepareStatusReplaySkipsPrepare(t *testing.T) {
	t.Parallel()
	prepareCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/authorizations:authorize":
			fmt.Fprint(w, `{"authorization_id":"aat_1","status":"CLAIMED","execution_id":"ape_1","replayed":true}`)
		case "/v1/auth-payment-executions":
			prepareCalls++
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	client, err := NewRuntimeClient(RuntimeConfig{
		AuthURL: server.URL, AgentPayURL: server.URL, Signer: testRuntimeSigner(t), RetryAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.AuthorizeAndPrepareWithContext(context.Background(), "ctx_1", "biz-replay")
	if err != nil || result.Outcome != "STATUS_REPLAY" || result.Execution != nil || prepareCalls != 0 {
		t.Fatalf("result=%+v err=%v prepare=%d", result, err, prepareCalls)
	}
}

func TestAuthorizeAndPrepareNeedQuery(t *testing.T) {
	t.Parallel()
	if got := classifyAuthorizeForPrepare(AuthorizeResult{Decision: "CHALLENGE"}); got != "NEED_QUERY" {
		t.Fatalf("classify=%s", got)
	}
	if got := classifyAuthorizeForPrepare(AuthorizeResult{Decision: "ALLOW"}); got != "NEED_QUERY" {
		t.Fatalf("ALLOW without proof should need query, got %s", got)
	}
}

func TestAuthorizeAndPrepareWithContext(t *testing.T) {
	t.Parallel()
	contextCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth-payment-contexts":
			contextCalls++
		case "/v1/authorizations:authorize":
			fmt.Fprint(w, `{"decision":"ALLOW","authorization_id":"aat_1","session_id":"ses_test","authorization_proof":"proof","replayed":false}`)
		case "/v1/auth-payment-executions":
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{"payment_execution_id":"ape_1","authorization_id":"aat_1","status":"CLAIMED","claim_receipt":"receipt"}`)
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	client, err := NewRuntimeClient(RuntimeConfig{
		AuthURL: server.URL, AgentPayURL: server.URL, Signer: testRuntimeSigner(t), RetryAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.AuthorizeAndPrepareWithContext(context.Background(), "existing-ctx", "biz-ctx")
	if err != nil || result.Outcome != "ALLOW_PREPARED" || contextCalls != 0 {
		t.Fatalf("result=%+v err=%v contextCalls=%d", result, err, contextCalls)
	}
	if result.Context.PaymentContextToken != "existing-ctx" {
		t.Fatalf("context token=%q", result.Context.PaymentContextToken)
	}
}
