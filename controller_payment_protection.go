package agentauth

import (
	"context"
)

// PaymentProtectionView is the product-facing projection of GetPaymentModes
// (Raise §5.6 paymentProtection fields).
type PaymentProtectionView struct {
	Status         string // ENABLED | DISABLED | SWITCHING | UNKNOWN
	WalletAuthMode string
	CanPayAuth     bool
	CanPayLegacy   bool
	Gaps           []string
	ActiveOpID     *string
}

// GetPaymentProtection maps Auth payment modes into a product protection view.
func (c *ControllerClient) GetPaymentProtection(ctx context.Context, bindingID string, opts PaymentModesOptions) (PaymentProtectionView, error) {
	view, err := c.GetPaymentModes(ctx, bindingID, opts)
	if err != nil {
		return PaymentProtectionView{}, err
	}
	return mapPaymentProtection(view), nil
}

func mapPaymentProtection(view PaymentModesView) PaymentProtectionView {
	out := PaymentProtectionView{
		Gaps:       append([]string(nil), view.Gaps...),
		ActiveOpID: view.ActiveOperationID,
		Status:     "UNKNOWN",
	}
	if view.Wallet != nil {
		out.WalletAuthMode = view.Wallet.AuthMode
	}
	hasSwitching, hasAuth, hasLegacy, hasUnknown := false, false, false, false
	for _, mode := range view.AvailablePaymentModes {
		switch mode {
		case "SWITCHING":
			hasSwitching = true
		case "AGENT_AUTH":
			hasAuth = true
		case "LEGACY":
			hasLegacy = true
		case "UNKNOWN":
			hasUnknown = true
		}
	}
	out.CanPayAuth = hasAuth
	out.CanPayLegacy = hasLegacy
	switch {
	case hasSwitching || view.ActiveOperationID != nil:
		out.Status = "SWITCHING"
	case hasAuth:
		out.Status = "ENABLED"
	case hasLegacy:
		out.Status = "DISABLED"
	case hasUnknown:
		out.Status = "UNKNOWN"
	default:
		out.Status = "UNKNOWN"
	}
	return out
}
