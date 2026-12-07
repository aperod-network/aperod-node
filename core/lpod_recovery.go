package core

import (
	"encoding/json"
	"fmt"

	"github.com/aperod/aperod/crypto"
)

// TxVersionLPoDRecovery authorizes a full exit to another view key belonging to
// the same spend-key owner. It never changes historical version-9 actions.
const TxVersionLPoDRecovery TxVersion = 15

// LPoDRecoveryAuthorization binds both the original withdrawal and the new
// recipient to one owner signature. Withdrawal amounts remain checkpoint-derived.
type LPoDRecoveryAuthorization struct {
	Withdrawal  LPoDPositionAction `json:"withdrawal"`
	Beneficiary crypto.Address     `json:"beneficiary"`
}

// Message returns the domain-separated digest signed by the position owner.
func (a LPoDRecoveryAuthorization) Message() crypto.Hash32 {
	raw, _ := json.Marshal(a)
	return crypto.HashBytes([]byte("aperod/lpod/position-recovery/v1"), raw)
}

// ValidateLPoDRecoveryRecipient checks identity and network, not a signature.
// In particular, a valid address for a different spend key is not recovery.
func ValidateLPoDRecoveryRecipient(original LPoDPositionAction, beneficiary crypto.Address) error {
	originalNetwork, originalSpend, _, err := crypto.DecodeAddress(original.Beneficiary)
	if err != nil || originalSpend != original.Owner {
		return fmt.Errorf("lpod recovery: invalid original owner")
	}
	network, spend, _, err := crypto.DecodeWalletAddress(beneficiary)
	if err != nil || network != originalNetwork || spend != original.Owner {
		return fmt.Errorf("lpod recovery: recipient must preserve the original network and spend owner")
	}
	return nil
}

// DecodeLPoDRecoveryExtra validates canonical framing and recipient identity.
// It does not authenticate the owner; LPoDPositionAction verifies that proof.
func DecodeLPoDRecoveryExtra(raw []byte) (*LPoDRecoveryAuthorization, error) {
	if len(raw) == 0 || len(raw) > 4096 {
		return nil, fmt.Errorf("lpod recovery: invalid payload size")
	}
	var a LPoDRecoveryAuthorization
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(a)
	if err != nil || string(canonical) != string(raw) {
		return nil, fmt.Errorf("lpod recovery: noncanonical encoding")
	}
	if a.Withdrawal.Action != LPoDWithdraw || a.Withdrawal.WithdrawAmount != 0 {
		return nil, fmt.Errorf("lpod recovery: only a full withdrawal is permitted")
	}
	if err := ValidateLPoDRecoveryRecipient(a.Withdrawal, a.Beneficiary); err != nil {
		return nil, err
	}
	return &a, nil
}

// BuildLPoDRecoveryTx signs locally without reconstructing or transmitting an
// owner's private key. The node must separately enforce the activation height.
func BuildLPoDRecoveryTx(withdrawal LPoDPositionAction, beneficiary crypto.Address, owner crypto.Scalar32) (*Transaction, error) {
	a := LPoDRecoveryAuthorization{Withdrawal: withdrawal, Beneficiary: beneficiary}
	raw, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	if _, err := DecodeLPoDRecoveryExtra(raw); err != nil {
		return nil, err
	}
	signature, err := crypto.MLSAGSignV4(a.Message(), LPoDOwnershipRing(withdrawal.Owner),
		0, owner, crypto.BlindFactor(owner), 0)
	if err != nil {
		return nil, err
	}
	tx := &Transaction{Version: TxVersionLPoDRecovery, Extra: raw, Signatures: []*crypto.MLSAGSignature{signature}}
	if _, err := tx.LPoDPositionAction(); err != nil {
		return nil, err
	}
	return tx, nil
}
