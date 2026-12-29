# Changelog

## v0.2.0 (Unreleased)

- Controller L1 payment modes: `GetPaymentModes`, `CreatePaymentModeOperation`, `GetPaymentModeOperation` (bare JSON and `{data}` envelopes; 409 with same binding/target `BLOCKED` is correlatable).
- Controller L2 intent helpers: `DisablePaymentProtection` (requires `Acknowledged=true`, default `FORCE_WALLET_LEGACY`) and `SwitchToAuthPaymentMode` (distinct from `EnablePaymentProtection`).
- **P4/P5**: `DisablePaymentProtection` `BindingID` optional — empty + `WalletID`/`WalletProjectID` for zero-binding / whole-wallet exit; wallet path forces `FORCE_WALLET_LEGACY` (coerces `SAFE_SKIP`).
- **P4 pre-bind**: optional `WalletExitAssertion` (Wallet-issued `DISABLE_AGENT_AUTH`); Auth requires it when the Controller project has no binding history for that wallet.
- `PaymentModeOperation.Source`: `MODE_OPERATION` | `WALLET_DIRECT` (`PaymentModeSource*` constants); Create L1 omits empty `binding_id` (`omitempty`); `WALLET_DIRECT` may omit `operation_id`.
- Wait: `WALLET_DIRECT` short-circuits (no poll); empty `operation_id` on `WaitPaymentModeOperation` fails fast.
- Product view: `GetPaymentProtection` maps modes to ENABLED / DISABLED / SWITCHING / UNKNOWN.
- Wait helpers: `WaitPaymentModeOperation`, `WaitProtectionEnable`, `WaitIntegrationReady`, `ErrWaitTimeout` (timeout returns last value; never treated as success).
- Runtime compose: `AuthorizeAndPreparePayment` / `AuthorizeAndPrepareWithContext` (DENY / status replay never Prepare).
- Kernel Auth signing: `SignAuthWalletPayment` and `AuthorizePrepareAndSignWallet` (Runtime signature only; no Wallet API Key).
- Provider retry helper: `RetryProviderWithAuthPayment` sets `PAYMENT-SIGNATURE` (standard Base64 of payload), `X-AgentAuth-Payment-Execution`, and `X-AgentAuth-Claim-Receipt`; does not parse business responses.
- `Budget.HasInflightCount()` reports whether JSON decoding saw `inflight_count`, so a missing field is not treated as a real 0.

## v0.1.1

- `GetPaymentExecution` accepts AgentPay `ape_` payment execution IDs. The previous `pex_` client check rejected live IDs and blocked settlement status queries.

## v0.1.0

Initial public release of the AgentAuth Go SDK.

- Trusted-backend client for Agent association recovery, resource bindings, Sessions, integration status, and payment protection enablement.
- Runtime Ed25519 request signing and clients for AgentAuth authorization and AgentPay payment Context and execution APIs.
- Safe retry and status-query helpers for uncertain Runtime outcomes.

Compatibility: AgentAuth `/v1` control and Runtime payment APIs described in `AgentAuth_技术实施说明.md` v1.5, and the corresponding AgentPay Auth Context and payment execution `/v1` APIs. The SDK supports the `X402_PAYMENT` flow. Live cross-service acceptance with a non-Raise project is tracked separately under T1.4.
