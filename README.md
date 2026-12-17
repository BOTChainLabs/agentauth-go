# AgentAuth Go SDK

AgentAuth client for trusted integration backends and Agent Runtimes. This module is independent of the private `agent-auth-service` Go module. The backend and Runtime use separate client types and credentials.

Install with `go get github.com/BOTChainLabs/agentauth-go@v0.2.0`.

## Register and recover an association

Use this client only in a trusted backend. First verify that the current user may manage the business Agent. Keep the Project Controller Key out of frontends and Agent Runtimes.

```go
client, err := agentauth.NewControllerClient(agentauth.ControllerConfig{
    BaseURL:       "https://auth.example.com",
    ControllerKey: projectControllerKey,
    ProjectID:     "my-project",
})
if err != nil { return err }

association, err := client.RegisterAgent(ctx, agentauth.RegisterAgentRequest{
    ExternalAgentID: existingAgentID,
    Name:            displayName,
    IdempotencyKey:  registrationOperationID,
})
if err != nil { return err }
// Persist association.ProjectID, association.ExternalAgentID, and
// association.AuthAgentID in the caller's own store.
```

If an HTTP outcome is uncertain, retry with the **same body and idempotency key**. If remote registration succeeded but the local association was not saved, use the original Project credential and stable business ID:

```go
association, err := client.RecoverAgent(ctx, existingAgentID, displayName)
```

Recovery may use a newer display name; AgentAuth returns the originally saved name and current status. A paused Agent remains paused. A reused association is not permission to execute: resource binding, Session approval, and payment protection are separate steps. `RecoverAgent` generates a fresh idempotency key; the server's `(project_id, external_agent_id)` uniqueness provides recovery even after the original key is lost or expires.

## Resource and Session control

The trusted backend can call `CreateBindingChallenge`, `CreateBinding`, `GetBinding`, `ListBindings`, and `RevokeBinding`. Pass the challenge's **exact** `Message` to the EOA owner for `personal_sign`, or obtain a Wallet resource-control assertion from Wallet's authorized management API. The SDK does not sign on behalf of an owner. Supply an explicit, stable `IdempotencyKey` on every control-plane write; replay an uncertain outcome with the same request body and key.

Generate the Runtime key on the Runtime and give only `RuntimePublicCredential(key)` to the backend. The backend calls `CreateSession` with that public credential, shows the returned rules and `PolicyDigest` to the authorized person, then calls `ActivateSession` with the approved digest. Only after the backend returns the new Session ID does the Runtime call `NewRuntimeSigner`. Session creation alone leaves it `DRAFT`. `GetIntegrationStatus` is a read-only snapshot; `READY` does not replace execution-time authorization.

After checking the local Agent manager and recording the authorized person's explicit confirmation, the trusted backend may call `EnablePaymentProtection(ctx, sessionID, approvedDigest, confirmationRecordID, stableOperationKey)`. This returns a durable operation; use `GetPaymentProtectionOperation` and its current `IntegrationStatus` to follow progress. A pending or unknown operation is not permission to pay. Repeat an uncertain request with the same key, digest, and confirmation reference. AgentAuth holds the AgentPay Admin credential; the SDK never does. Once the binding, Session and payment service checks pass, the platform enables AgentPay protection without an additional path switch.

To leave Auth so ordinary (non-Auth) Kernel payments can proceed, the trusted backend must record Owner confirmation and then close **wallet-wide** payment protection. `Acknowledged` must be `true` or the SDK returns without calling the network:

```go
op, err := client.DisablePaymentProtection(ctx, agentauth.DisablePaymentProtectionRequest{
    BindingID:       bindingID,
    ConfirmationRef: confirmationRecordID,
    Acknowledged:    true,
    Reason:          "pay-unprotected-service",
    IdempotencyKey:  stableDisableKey,
})
if err != nil { return err }
// Poll GetPaymentModeOperation(op.OperationID) until SUCCEEDED / FAILED / BLOCKED.
// Ordinary Kernel pay is outside this module (agentpay-kernel-payer-go).
```

**Zero-binding / pre-bind exit** (wallet already `AGENT_AUTH_REQUIRED`, this Auth project has **no** binding history): omit `BindingID`, pass both wallet fields, and a Wallet-issued `WalletExitAssertion` (from `agent-wallet` `CreateWalletExitAssertion` with the project API key — binds `auth_project_id` + wallet). Auth returns `Source=WALLET_DIRECT` (often already terminal); with `Wait` set the SDK does not poll:

```go
exit, err := walletClient.CreateWalletExitAssertion(ctx, wallet.CreateWalletExitAssertionInput{
    WalletID: walletID, AuthProjectID: authProjectID, IdempotencyKey: stableExitAssertKey,
})
// ...
op, err := client.DisablePaymentProtection(ctx, agentauth.DisablePaymentProtectionRequest{
    WalletID:            walletID,
    WalletProjectID:     walletProjectID,
    WalletExitAssertion: exit.WalletExitAssertion,
    ConfirmationRef:     confirmationRecordID,
    Acknowledged:        true,
    Reason:              "exit-auth-before-binding",
    IdempotencyKey:      stableDisableKey,
    Wait:                &agentauth.WaitOption{},
})
// op.Source == agentauth.PaymentModeSourceWalletDirect
```

**Multi-binding / whole-wallet exit** (this Auth project already has binding history, including `REVOKED`): pass `WalletID` + `WalletProjectID` (optional `BindingID` as anchor). Exit assertion is **not** required. With wallet fields present the SDK forces `FORCE_WALLET_LEGACY` and Auth/AgentPay run **wallet-scoped** disable. Do not use `SAFE_SKIP` on the wallet path — that remains EOA / single-binding **without** wallet fields only.

```go
op, err := client.DisablePaymentProtection(ctx, agentauth.DisablePaymentProtectionRequest{
    // BindingID: optional anchor — still whole-wallet when Wallet* are set
    WalletID:        walletID,
    WalletProjectID: walletProjectID,
    ConfirmationRef: confirmationRecordID,
    Acknowledged:    true,
    DowngradePolicy: "FORCE_WALLET_LEGACY", // default when empty; SAFE_SKIP coerced
    IdempotencyKey:  stableDisableKey,
    Wait:            &agentauth.WaitOption{},
})
```

There is **no** zero-binding `SwitchToAuthPaymentMode` — re-entering Auth still requires binding first. If the wallet previously left Auth and already has a READY Session, switch back with `SwitchToAuthPaymentMode`. Read the current modes snapshot with `GetPaymentModes`.

## Runtime payment calls

```go
key, err := agentauth.GenerateRuntimeKey() // store securely before creating the Session
if err != nil { return err }
signer, err := agentauth.NewRuntimeSigner(sessionID, key)
if err != nil { return err }
runtime, err := agentauth.NewRuntimeClient(agentauth.RuntimeConfig{
    AuthURL: "https://auth.example.com", AgentPayURL: "https://agentpay.example.com",
    WalletURL: "https://wallet.example.com", // optional default for Kernel Auth signing
    Signer: signer,
})
if err != nil { return err }

// Preferred Kernel Auth path after a Provider 402:
prepared, err := runtime.AuthorizePrepareAndSignWallet(ctx, agentauth.AuthorizePrepareAndSignWalletRequest{
    AuthorizeAndPrepareRequest: agentauth.AuthorizeAndPrepareRequest{
        PaymentContextRequest: &contextRequest,
        BusinessKey:           stableBusinessKey,
    },
    WalletID: walletID,
})
if err != nil { return err }
switch prepared.Outcome {
case "DENIED":
    // handle prepared.Decision.ReasonCode
case "STATUS_REPLAY", "NEED_QUERY":
    // recover with GetAuthorization / GetPaymentExecution; do not open a new key
case "ALLOW_PREPARED":
    resp, err := runtime.RetryProviderWithAuthPayment(ctx, agentauth.RetryProviderWithAuthPaymentRequest{
        Request:        frozenBusinessRequest, // same method/URL/body as the 402 challenge
        PaymentPayload: prepared.Sign.PaymentPayload,
        ExecutionID:    prepared.Execution.PaymentExecutionID,
        ClaimReceipt:   prepared.Execution.ClaimReceipt,
    })
    if err != nil { return err }
    defer resp.Body.Close()
    // Caller inspects business status and PAYMENT-RESPONSE; SDK does not.
}
```

`RetryProviderWithAuthPayment` only adds the Auth triad from《付款接入指南》§5.3 — `PAYMENT-SIGNATURE` (standard Base64 of `payment_payload`), `X-AgentAuth-Payment-Execution`, `X-AgentAuth-Claim-Receipt` — then `Do`s the frozen request. It does not interpret Provider semantics.

EOA payers can stop after `AuthorizeAndPreparePayment` / `AuthorizeAndPrepareWithContext` and sign `SigningPayload` in the frontend, then call the same retry helper with their assembled payload. The lower-level `CreatePaymentContext` → `AuthorizePayment` → `PreparePaymentExecution` steps remain available. `AuthorizePayment` and `PreparePaymentExecution` retry transient failures once by default. Each attempt uses the same business key and body with a fresh Runtime signature. Set `RetryAttempts: 1` to disable automatic retries. A changed payment Context, Session, or business action needs a new business key; a 409 conflict is returned to the caller. The SDK never treats a timeout as proof that a payment did not execute. `GetAuthorization` and `GetPaymentExecution` query original outcomes. `SignAuthWalletPayment` uses only the Runtime signature (audience `wallet`); it never sends a Wallet project API key.

AgentPay currently wraps `POST /v1/auth-payment-contexts` success in `{ "data": ... }`. The SDK handles that response specifically; its execution API uses direct JSON. The AgentPay server response is not changed by this SDK.

## Module boundaries

| Need | Use |
|---|---|
| Auth payment-mode switch / disable protection | this SDK (`DisablePaymentProtection` / `SwitchToAuthPaymentMode`) |
| Kernel Auth signing `x402-authorizations` | this SDK (`SignAuthWalletPayment` / `AuthorizePrepareAndSignWallet`) |
| Retry Provider with Auth payment headers | this SDK (`RetryProviderWithAuthPayment`) |
| Wallet create / Permit2 Approve / whitelist | `agent-wallet-go` |
| Ordinary (non-Auth) Kernel pay | `agentpay-kernel-payer-go` |
| AgentPay `/internal` Admin Token | never from an integration SDK |

If the business system has no Agent ID yet, generate one **and persist it before registration**. Generating a fresh ID on each retry would create separate associations. The SDK does not store business records or decide who may manage an Agent.

For a compilable trusted-backend composition example, see [`examples/controller/flow.go`](examples/controller/flow.go). It calls the SDK methods in enrollment order and exposes callbacks for local Agent ownership checks, association persistence, resource-owner proof, and human policy confirmation. The integrating service must implement these callbacks; the example is not a one-call authorization API. Wallet management calls are outside this module.

The SDK requires the response Project to match `ControllerConfig.ProjectID`. An incorrect Controller Key therefore fails instead of silently associating the Agent under another Project. Inspect API failures with `errors.As(err, &apiErr)` where `apiErr` is `*agentauth.APIError`.

## Development

```bash
go test ./...
go vet ./...
```

API compatibility: AgentAuth `/v1` control and Runtime payment endpoints as specified in `AgentAuth_技术实施说明.md` v1.5 §§2–4, plus the corresponding AgentPay Auth Context and execution `/v1` endpoints. See [CHANGELOG.md](CHANGELOG.md) for release scope and acceptance status.
