// SPDX-License-Identifier: Apache-2.0
// Copyright (c) web3 Aperod APRO team

package core

import (
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"reflect"

	"filippo.io/edwards25519"

	"github.com/aperod/aperod/crypto"
)

// BuildLPoDPayoutOutput creates standard wallet-scannable stealth outputs, with public,
// deterministic ephemeral scalars bound to the unpredictable canonical parent.
// This avoids pre-creating a future height-only mint key to poison its key image.
// Amounts and recipients remain public protocol information, not private sends.
func BuildLPoDPayoutOutput(address crypto.Address, amount, height uint64, parent, digest crypto.Hash32) (Output, error) {
	if amount == 0 {
		return Output{}, fmt.Errorf("lpod: zero payout")
	}
	_, spend, view, err := crypto.DecodeAddress(address)
	if err != nil {
		return Output{}, err
	}
	h := sha512.New()
	h.Write([]byte("aperod/lpod/payout-ephemeral/v1"))
	h.Write(parent[:])
	h.Write(digest[:])
	var hb [8]byte
	binary.LittleEndian.PutUint64(hb[:], height)
	h.Write(hb[:])
	h.Write([]byte(address))
	scalar, err := new(edwards25519.Scalar).SetUniformBytes(h.Sum(nil))
	if err != nil {
		return Output{}, err
	}
	var r [32]byte
	copy(r[:], scalar.Bytes())
	if r == ([32]byte{}) {
		r[0] = 1
	}
	stealth, err := crypto.CreateStealthOutputFromEphemeralBytes(spend, view, r)
	if err != nil {
		return Output{}, err
	}
	blind, err := crypto.DeterministicPaymentBlind(stealth.HsScalar, amount)
	if err != nil {
		return Output{}, err
	}
	commit, err := crypto.Commit(amount, blind)
	if err != nil {
		return Output{}, err
	}
	return Output{OneTimePub: stealth.OneTimePub, TxPubKey: stealth.TxPubKey, AmountCommit: commit,
		EncAmount: EncryptAmount(amount, &stealth.HsScalar)}, nil
}

// TxVersionLPoDPosition identifies deposit and withdrawal transactions.
const TxVersionLPoDPosition TxVersion = 9

// TxVersionLPoDPayout identifies a protocol payout transaction.
const TxVersionLPoDPayout TxVersion = 10

// TxVersionLPoDTopUp is an independently signed source-output addition to an
// existing position. Version 9 deposit and withdrawal bytes remain unchanged.
const TxVersionLPoDTopUp TxVersion = 12

// LPoDDeposit selects a new position deposit.
const LPoDDeposit uint8 = 1

// LPoDWithdraw selects a position withdrawal.
const LPoDWithdraw uint8 = 2

// LPoDTopUp is the action code for adding an independently signed output to an existing position.
const LPoDTopUp uint8 = 3

// LPoDPositionAction keeps position ownership independent of validator keys.
// OwnerProof proves knowledge
// of the beneficiary's wallet spend scalar; DepositProof proves knowledge of the
// source one-time scalar, amount opening AND its correctly linked key image.
type LPoDPositionAction struct {
	Action      uint8
	Genesis     crypto.Hash32
	PositionID  crypto.Hash32
	Vault       crypto.Point32
	Nonce       uint64
	Beneficiary crypto.Address
	Owner       crypto.Point32
	SourceTx    crypto.Hash32
	SourceIndex uint32
	SourcePub   crypto.Point32
	Amount      uint64
	Blind       crypto.BlindFactor
	// Zero requests all remaining principal; a positive value requests a
	// partial return. Amount remains the immutable source/deposit opening.
	WithdrawAmount uint64 `json:"withdraw_amount_napro,string,omitempty"`
}

// Message hashes the action with its protocol-specific signing domain.
func (a LPoDPositionAction) Message() crypto.Hash32 {
	b, _ := json.Marshal(a)
	if a.Action == LPoDTopUp {
		return crypto.HashBytes([]byte("aperod/lpod/position-topup/v1"), b)
	}
	return crypto.HashBytes([]byte("aperod/lpod/position/v1"), b)
}

// LPoDPositionID binds a position identifier to genesis and its source output.
func LPoDPositionID(genesis, source crypto.Hash32, index uint32) crypto.Hash32 {
	b, _ := json.Marshal(struct {
		Genesis, Source crypto.Hash32
		Index           uint32
	}{genesis, source, index})
	return crypto.HashBytes([]byte("aperod/lpod/position-id/v1"), b)
}

// LPoDOwnershipRing constructs the deterministic ring for a direct ownership proof.
func LPoDOwnershipRing(pub crypto.Point32) []crypto.RingMember {
	r := make([]crypto.RingMember, crypto.RingSize)
	r[0] = pub
	for i := 1; i < len(r); i++ {
		data := append([]byte("aperod/lpod/direct-proof-decoy/v1"), pub[:]...)
		data = append(data, byte(i))
		copy(r[i][:], crypto.HashToCurvePoint(data).Bytes())
	}
	return r
}

// IsLPoDPosition reports whether tx is an LPoD position or top-up transaction.
func (tx *Transaction) IsLPoDPosition() bool {
	return tx != nil && (tx.Version == TxVersionLPoDPosition || tx.Version == TxVersionLPoDTopUp || tx.Version == TxVersionLPoDRecovery)
}

// IsLPoDPayout reports whether tx is an LPoD payout transaction.
func (tx *Transaction) IsLPoDPayout() bool { return tx != nil && tx.Version == TxVersionLPoDPayout }

// LPoDPositionAction decodes and verifies the action and its ownership proofs.
func (tx *Transaction) LPoDPositionAction() (*LPoDPositionAction, error) {
	if !tx.IsLPoDPosition() || len(tx.Extra) > 4096 || len(tx.Extra) == 0 {
		return nil, fmt.Errorf("lpod: invalid position payload")
	}
	var a LPoDPositionAction
	var message crypto.Hash32
	if tx.Version == TxVersionLPoDRecovery {
		recovery, err := DecodeLPoDRecoveryExtra(tx.Extra)
		if err != nil {
			return nil, err
		}
		a, message = recovery.Withdrawal, recovery.Message()
	} else {
		if err := json.Unmarshal(tx.Extra, &a); err != nil {
			return nil, err
		}
		canonical, _ := json.Marshal(a)
		if string(canonical) != string(tx.Extra) {
			return nil, fmt.Errorf("lpod: noncanonical position encoding")
		}
		message = a.Message()
	}
	validIdentity := a.Genesis != (crypto.Hash32{}) && a.PositionID != (crypto.Hash32{}) && a.Amount != 0
	if a.Action != LPoDTopUp {
		validIdentity = validIdentity && a.PositionID == LPoDPositionID(a.Genesis, a.SourceTx, a.SourceIndex)
	} else {
		validIdentity = validIdentity && a.SourceTx != (crypto.Hash32{}) && a.SourcePub != (crypto.Point32{})
	}
	validVersion := (tx.Version == TxVersionLPoDPosition && (a.Action == LPoDDeposit || a.Action == LPoDWithdraw)) ||
		(tx.Version == TxVersionLPoDTopUp && a.Action == LPoDTopUp) ||
		(tx.Version == TxVersionLPoDRecovery && a.Action == LPoDWithdraw)
	if !validIdentity || !validVersion {
		return nil, fmt.Errorf("lpod: invalid action or position identity")
	}
	_, spend, _, err := crypto.DecodeAddress(a.Beneficiary)
	if err != nil || spend != a.Owner {
		return nil, fmt.Errorf("lpod: beneficiary does not belong to signing owner")
	}
	if len(tx.Outputs) != 0 || tx.Fee != 0 || tx.FeeCommit != (crypto.Commitment{}) || len(tx.RangeProofs) != 0 ||
		len(tx.CLSAGSignatures) != 0 || tx.AVM != nil {
		return nil, fmt.Errorf("lpod: positions cannot mint or contain unaccounted fields")
	}
	expectedSignatures := 1
	if a.Action == LPoDDeposit || a.Action == LPoDTopUp {
		expectedSignatures = 2
	}
	if len(tx.Signatures) != expectedSignatures {
		return nil, fmt.Errorf("lpod: missing ownership proof")
	}
	ok, err := crypto.MLSAGVerifyV4(message, LPoDOwnershipRing(a.Owner), crypto.Commitment(a.Owner), 0, tx.Signatures[0])
	if err != nil || !ok {
		return nil, fmt.Errorf("lpod: owner signature rejected")
	}
	if a.Action == LPoDWithdraw {
		if len(tx.Inputs) != 0 || a.Nonce == 0 {
			return nil, fmt.Errorf("lpod: invalid withdrawal")
		}
		return &a, nil
	}
	if (a.Action == LPoDDeposit && a.Nonce != 0) ||
		(a.Action == LPoDTopUp && a.Nonce == 0) ||
		a.WithdrawAmount != 0 || len(tx.Inputs) != 1 || tx.Signatures[1] == nil {
		return nil, fmt.Errorf("lpod: invalid source-backed position operation")
	}
	commit, err := crypto.Commit(a.Amount, a.Blind)
	if err != nil {
		return nil, err
	}
	expected := RingInput{Ring: LPoDOwnershipRing(a.SourcePub), AmountCommit: commit, KeyImage: tx.Signatures[1].KeyImage}
	if !reflect.DeepEqual(expected, tx.Inputs[0]) {
		return nil, fmt.Errorf("lpod: input differs from ownership opening")
	}
	ok, err = crypto.MLSAGVerifyV4(a.Message(), expected.Ring, commit, 0, tx.Signatures[1])
	if err != nil || !ok {
		return nil, fmt.Errorf("lpod: source ownership/key-image/opening proof rejected")
	}
	return &a, nil
}

// BuildLPoDPositionTx constructs a signed action with owner and source proofs.
// Local beneficiary admission policy is not retrospective consensus validation.
func BuildLPoDPositionTx(a LPoDPositionAction, owner crypto.Scalar32, source crypto.Scalar32) (*Transaction, error) {
	// New deposits/top-ups must be wallet-scannable. Keep historical withdrawal
	// construction available for recovery; this is local construction policy,
	// not a retrospective change to LPoDPositionAction's consensus parser.
	if a.Action != LPoDWithdraw {
		if err := validateLPoDBeneficiaryWallet(a, ""); err != nil {
			return nil, err
		}
	}
	body, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	sig, err := crypto.MLSAGSignV4(a.Message(), LPoDOwnershipRing(a.Owner), 0, owner, crypto.BlindFactor(owner), 0)
	if err != nil {
		return nil, err
	}
	version := TxVersionLPoDPosition
	if a.Action == LPoDTopUp {
		version = TxVersionLPoDTopUp
	}
	tx := &Transaction{Version: version, Extra: body, Signatures: []*crypto.MLSAGSignature{sig}}
	if a.Action == LPoDDeposit || a.Action == LPoDTopUp {
		proof, err := crypto.MLSAGSignV4(a.Message(), LPoDOwnershipRing(a.SourcePub), 0, source, a.Blind, a.Amount)
		if err != nil {
			return nil, err
		}
		commit, err := crypto.Commit(a.Amount, a.Blind)
		if err != nil {
			return nil, err
		}
		tx.Signatures = append(tx.Signatures, proof)
		tx.Inputs = []RingInput{{Ring: LPoDOwnershipRing(a.SourcePub), AmountCommit: commit, KeyImage: proof.KeyImage}}
	}
	if _, err := tx.LPoDPositionAction(); err != nil {
		return nil, err
	}
	return tx, nil
}

// validateLPoDBeneficiaryWallet is wallet-key/network policy shared by local
// admission and an independently gated future block rule. The historical
// LPoDPositionAction parser must not call it retrospectively.
func validateLPoDBeneficiaryWallet(a LPoDPositionAction, network string) error {
	if a.Action == LPoDWithdraw {
		return nil // Do not prevent recovery of already-canonical legacy positions.
	}
	net, spend, _, err := crypto.DecodeWalletAddress(a.Beneficiary)
	if err != nil {
		return fmt.Errorf("lpod: invalid beneficiary wallet keys: %w", err)
	}
	if spend != a.Owner {
		return fmt.Errorf("lpod: beneficiary does not belong to signing owner")
	}
	var expected crypto.NetworkByte
	switch network {
	case "":
		return nil // Standalone builders do not know the chain's configured network.
	case "mainnet":
		expected = crypto.MainnetByte
	case "testnet":
		expected = crypto.TestnetByte
	case "devnet":
		expected = crypto.DevnetByte
	default:
		return fmt.Errorf("lpod: unknown admission network")
	}
	if net != expected {
		return fmt.Errorf("lpod: beneficiary network differs from node network")
	}
	return nil
}

// LPoDPayoutAuthorization identifies the leader and checkpoint for a payout.
type LPoDPayoutAuthorization struct {
	Leader crypto.Address `json:"leader"`
	Digest crypto.Hash32  `json:"digest"`
}

// LPoDPayoutAuthorization validates the payout encoding and extracts its authorization.
func (tx *Transaction) LPoDPayoutAuthorization() (*LPoDPayoutAuthorization, error) {
	if !tx.IsLPoDPayout() || len(tx.Inputs) != 0 || len(tx.Outputs) > 4097 || tx.Fee != 0 ||
		tx.FeeCommit != (crypto.Commitment{}) || len(tx.Signatures) != 0 || len(tx.CLSAGSignatures) != 0 ||
		len(tx.RangeProofs) != 0 || tx.AVM != nil || len(tx.Extra) > 512 {
		return nil, fmt.Errorf("lpod: malformed payout")
	}
	var a LPoDPayoutAuthorization
	if err := json.Unmarshal(tx.Extra, &a); err != nil {
		return nil, err
	}
	canonical, _ := json.Marshal(a)
	if string(canonical) != string(tx.Extra) {
		return nil, fmt.Errorf("lpod: noncanonical payout authorization")
	}
	if _, _, _, err := crypto.DecodeAddress(a.Leader); err != nil {
		return nil, err
	}
	return &a, nil
}
