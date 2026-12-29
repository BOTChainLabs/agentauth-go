package agentauth

import (
	"context"
	"errors"
)

// AuthorizeAndPrepareRequest runs Context (optional) → Authorize → Prepare.
// Supply either PaymentContextRequest or an existing PaymentContextToken.
type AuthorizeAndPrepareRequest struct {
	PaymentContextRequest *PaymentContextRequest
	PaymentContextToken   string
	BusinessKey           string
}

// AuthorizeAndPrepareResult is the branched outcome of a preoccupy attempt.
// Execution is set only when Outcome is ALLOW_PREPARED.
type AuthorizeAndPrepareResult struct {
	Outcome   string // ALLOW_PREPARED | DENIED | STATUS_REPLAY | NEED_QUERY
	Context   PaymentContext
	Decision  AuthorizeResult
	Execution *PaymentExecution
}

// AuthorizeAndPreparePayment creates a Context when needed, authorizes with the
// stable BusinessKey, and prepares execution only on ALLOW with a valid proof.
func (c *RuntimeClient) AuthorizeAndPreparePayment(ctx context.Context, in AuthorizeAndPrepareRequest) (AuthorizeAndPrepareResult, error) {
	var out AuthorizeAndPrepareResult
	if err := validateKey(in.BusinessKey); err != nil {
		return out, err
	}
	token := in.PaymentContextToken
	if in.PaymentContextRequest != nil {
		if token != "" {
			return out, errors.New("agentauth: provide either PaymentContextRequest or PaymentContextToken, not both")
		}
		pc, err := c.CreatePaymentContext(ctx, *in.PaymentContextRequest)
		if err != nil {
			return out, err
		}
		out.Context = pc
		token = pc.PaymentContextToken
	} else if token == "" {
		return out, errors.New("agentauth: payment context token or PaymentContextRequest required")
	} else {
		out.Context = PaymentContext{PaymentContextToken: token}
	}
	return c.authorizeAndPrepareWithToken(ctx, token, in.BusinessKey, out.Context)
}

// AuthorizeAndPrepareWithContext authorizes and prepares using an existing Context token.
func (c *RuntimeClient) AuthorizeAndPrepareWithContext(ctx context.Context, contextToken, businessKey string) (AuthorizeAndPrepareResult, error) {
	return c.AuthorizeAndPreparePayment(ctx, AuthorizeAndPrepareRequest{
		PaymentContextToken: contextToken,
		BusinessKey:         businessKey,
	})
}

func (c *RuntimeClient) authorizeAndPrepareWithToken(ctx context.Context, token, businessKey string, paymentContext PaymentContext) (AuthorizeAndPrepareResult, error) {
	out := AuthorizeAndPrepareResult{Context: paymentContext}
	decision, err := c.AuthorizePayment(ctx, token, businessKey)
	if err != nil {
		return out, err
	}
	out.Decision = decision
	switch {
	case decision.IsDenied():
		out.Outcome = "DENIED"
		return out, nil
	case decision.IsStatusReplay():
		out.Outcome = "STATUS_REPLAY"
		return out, nil
	case !decision.IsAllowed():
		out.Outcome = "NEED_QUERY"
		return out, nil
	}
	execution, err := c.PreparePaymentExecution(ctx, decision.AuthorizationProof, token, businessKey)
	if err != nil {
		return out, err
	}
	out.Execution = &execution
	out.Outcome = "ALLOW_PREPARED"
	return out, nil
}

// classifyAuthorizeForPrepare maps an AuthorizeResult to a compose outcome
// before Prepare. Exported via tests only through package tests.
func classifyAuthorizeForPrepare(decision AuthorizeResult) string {
	switch {
	case decision.IsDenied():
		return "DENIED"
	case decision.IsStatusReplay():
		return "STATUS_REPLAY"
	case decision.IsAllowed():
		return "ALLOW"
	default:
		return "NEED_QUERY"
	}
}
