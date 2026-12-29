package agentauth

import (
	"context"
	"errors"
)

// AuthorizePrepareAndSignWalletRequest combines Auth preoccupy with Kernel Auth signing.
type AuthorizePrepareAndSignWalletRequest struct {
	AuthorizeAndPrepareRequest
	WalletBaseURL string
	WalletID      string
}

// AuthorizePrepareAndSignWalletResult includes Sign only when Outcome is ALLOW_PREPARED.
type AuthorizePrepareAndSignWalletResult struct {
	AuthorizeAndPrepareResult
	Sign *SignAuthWalletPaymentResult
}

// AuthorizePrepareAndSignWallet runs AuthorizeAndPreparePayment, then signs with
// the Wallet Auth path only when preparation succeeded.
// Wallet ID and the effective Wallet URL are validated before any preoccupy call
// so a bad local argument cannot leave a prepared execution without a sign attempt.
func (c *RuntimeClient) AuthorizePrepareAndSignWallet(ctx context.Context, in AuthorizePrepareAndSignWalletRequest) (AuthorizePrepareAndSignWalletResult, error) {
	var out AuthorizePrepareAndSignWalletResult
	if c == nil {
		return out, errors.New("agentauth: nil RuntimeClient")
	}
	if !validWalletPathID(in.WalletID) {
		return out, errors.New("agentauth: invalid wallet ID")
	}
	if _, err := resolveWalletBaseURL(c.walletURL, in.WalletBaseURL); err != nil {
		return out, err
	}

	prepared, err := c.AuthorizeAndPreparePayment(ctx, in.AuthorizeAndPrepareRequest)
	out.AuthorizeAndPrepareResult = prepared
	if err != nil {
		return out, err
	}
	if prepared.Outcome != "ALLOW_PREPARED" || prepared.Execution == nil {
		return out, nil
	}
	if prepared.Execution.ClaimReceipt == "" {
		return out, errors.New("agentauth: claim receipt missing from prepared execution")
	}
	token := prepared.Context.PaymentContextToken
	if token == "" {
		token = in.PaymentContextToken
	}
	signed, err := c.SignAuthWalletPayment(ctx, SignAuthWalletPaymentRequest{
		WalletBaseURL:       in.WalletBaseURL,
		WalletID:            in.WalletID,
		PaymentContextToken: token,
		ClaimReceipt:        prepared.Execution.ClaimReceipt,
		BusinessKey:         in.BusinessKey,
	})
	if err != nil {
		return out, err
	}
	out.Sign = &signed
	return out, nil
}

// resolveWalletBaseURL picks the request URL when set, otherwise the client default.
func resolveWalletBaseURL(cfgURL, requestURL string) (string, error) {
	base := requestURL
	if base == "" {
		base = cfgURL
	}
	if base == "" {
		return "", errors.New("agentauth: WalletURL required")
	}
	return validateBaseURL(base)
}
