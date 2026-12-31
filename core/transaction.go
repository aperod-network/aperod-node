package core

import (
	"encoding/binary"
	"fmt"

	"github.com/aperod/aperod/crypto"
)

var intentionalBurnPrefix = []byte("APRO-BURN\x01")

// IntentionalBurnExtra encodes the consensus marker for a canonical-address
// burn. Extra is covered by Transaction.Hash and therefore by every MLSAG
// signature; the amount cannot be altered after signing.
func IntentionalBurnExtra(amount uint64) []byte {
	extra := make([]byte, len(intentionalBurnPrefix)+8)
	copy(extra, intentionalBurnPrefix)
	binary.LittleEndian.PutUint64(extra[len(intentionalBurnPrefix):], amount)
	return extra
}

func parseIntentionalBurnExtra(extra []byte) (uint64, bool, error) {
	if len(extra) < len(intentionalBurnPrefix) ||
		string(extra[:len(intentionalBurnPrefix)]) != string(intentionalBurnPrefix) {
		return 0, false, nil
	}
	if len(extra) != len(intentionalBurnPrefix)+8 {
		return 0, true, fmt.Errorf("malformed intentional burn marker")
	}
	amount := binary.LittleEndian.Uint64(extra[len(intentionalBurnPrefix):])
	if amount == 0 {
		return 0, true, fmt.Errorf("intentional burn amount must be positive")
	}
	return amount, true, nil
}

// BurnAmount extracts a well-formed burn marker, without verifying the transaction.
func BurnAmount(tx *Transaction) (uint64, bool) {
	if tx == nil {
		return 0, false
	}
	amount, marked, err := parseIntentionalBurnExtra(tx.Extra)
	return amount, marked && err == nil
}

// IsBurnTx reports whether the transaction contains a well-formed burn marker.
func IsBurnTx(tx *Transaction) bool {
	_, ok := BurnAmount(tx)
	return ok
}

// BurnAmount extracts a well-formed burn marker, without verifying the transaction.
func (tx *Transaction) BurnAmount() (uint64, bool) { return BurnAmount(tx) }

// IsBurnTx reports whether the transaction contains a well-formed burn marker.
func (tx *Transaction) IsBurnTx() bool { return IsBurnTx(tx) }

// TxVersion identifies the transaction format version.
type TxVersion uint8

// Transaction version identifiers select protocol wire formats.
const (
	TxVersionBase      TxVersion = 1 // Standard RingCT transaction
	TxVersionGameAsset TxVersion = 2 // Transaction with game asset data in Extra
	TxVersionStake     TxVersion = 3 // Validator stake deposit / withdrawal
	// TxVersionCommitmentBinding adds a linked Pedersen-opening proof to every
	// MLSAG signature. Legacy versions remain valid for historical replay.
	TxVersionCommitmentBinding TxVersion = 4
	// TxVersionCLSAG replaces the v4 disclosed-real-member proof with a
	// commitment-aware CLSAG.  The real ring position is never serialized.
	TxVersionCLSAG TxVersion = 5
	// TxVersionAVM carries a signed native Wasm contract payload while using
	// the v5 CLSAG spend proof for fee payment and change.
	TxVersionAVM TxVersion = 6
	// TxVersionGuardianFund is the one-off, consensus-synthesized Guardian
	// allocation. It is not a coinbase and can never be admitted to the pool.
	TxVersionGuardianFund TxVersion = 7
	// TxVersionAmountBinding (wire version 13) adds privacy-preserving, publicly
	// verifiable encrypted-amount proofs to CLSAG transfers.
	TxVersionAmountBinding TxVersion = 13
	// TxVersionAVMAmountBinding (wire version 14) carries AVM in the same format.
	TxVersionAVMAmountBinding TxVersion = 14
	// TxVersionSlashEvidenceChunk carries one fee-bearing, amount-bound branch
	// body chunk. Consensus activation is deliberately not configured yet.
	TxVersionSlashEvidenceChunk TxVersion = 16
	// TxVersionStakeSlashSettlement settles one canonical batch of a 10%
	// validator collateral slash, burning the penalty and returning the
	// owner-spendable remainder. Consensus activation is disabled by default.
	TxVersionStakeSlashSettlement TxVersion = 17
	// TxVersionFinalityParticipation commits signed votes for the preceding
	// canonical block into the following block. It is consensus-only.
	TxVersionFinalityParticipation TxVersion = 18
	// TxVersionStakeSlashSettlementV2 uses stage-specific 1/4096 and delayed
	// correlation formulas. It is distinct from the retired fixed-10% V1 format.
	TxVersionStakeSlashSettlementV2 TxVersion = 19
	// TxVersionValidatorInactivitySettlement commits an inactivity-leak debit
	// derived from canonical participation receipts.
	TxVersionValidatorInactivitySettlement TxVersion = 20
)

// Transaction is the core unit of value transfer in Aperod.
// All amounts are hidden via Pedersen commitments; senders are hidden via MLSAG ring signatures.
type Transaction struct {
	// Version identifies the tx format.
	Version TxVersion
	// Inputs are the ring-signature-covered UTXOs being spent.
	Inputs []RingInput
	// Outputs are the new UTXOs created by this transaction.
	Outputs []Output
	// Fee is the miner fee in base units (APRO × 10^8). NOT hidden (required for block validity).
	Fee uint64
	// FeeCommit is a Pedersen commitment to Fee for the balance equation.
	FeeCommit crypto.Commitment
	// RangeProofs proves each output amount is in [0, 2^64).
	RangeProofs []*crypto.RangeProof
	// Signature is the MLSAG ring signature covering all inputs.
	// One per input (multi-input MLSAG is concatenated here for simplicity).
	Signatures []*crypto.MLSAGSignature
	// CLSAGSignatures is used exclusively by v5.  Keeping it separate makes
	// cross-version signature confusion structurally impossible.
	CLSAGSignatures []*crypto.CLSAGSignature
	// Extra holds optional data: game asset metadata, OP_RETURN-style notes.
	// Max 255 bytes.
	Extra []byte
	// AVM is present only for TxVersionAVM or TxVersionAVMAmountBinding.
	AVM *AVMPayload `json:"avm,omitempty"`
}

// RingInput is one spent UTXO, described by a ring of public keys that hide
// the real spender among RingSize-1 decoys.
type RingInput struct {
	// KeyImage is the unique fingerprint of this UTXO spend (prevents double-spend).
	KeyImage crypto.KeyImage
	// Ring contains RingSize public keys (one-time spend keys of UTXOs).
	Ring []crypto.RingMember // len = crypto.RingSize
	// AmountCommit is the Pedersen commitment of the UTXO being spent (from the original Output).
	AmountCommit crypto.Commitment
	// RingCommitments are ordered exactly like Ring.  They are mandatory in v5
	// and bind every anonymous ring member to an on-chain output commitment.
	RingCommitments []crypto.Commitment
	// PseudoOut is the v5 input pseudo-output commitment.
	PseudoOut crypto.Commitment
	// RealIndex is disclosed by v4 transactions so the state transition can
	// remove the exact UTXO proven by the direct ownership link. It is ignored
	// for legacy versions.
	RealIndex uint8
}

// Output is a newly created UTXO.
type Output struct {
	// OneTimePub is the stealth address public key for this output.
	OneTimePub crypto.Point32
	// TxPubKey is the ephemeral public key used to derive OneTimePub.
	TxPubKey crypto.Point32
	// AmountCommit is the Pedersen commitment C = r·G + v·H hiding the amount.
	AmountCommit crypto.Commitment
	// EncAmount is the legacy view-key-readable amount field. Versions 13/14
	// require it to be zero and derive the amount only from AmountBinding.
	EncAmount [8]byte
	// AmountBinding is present only in versions 13 and 14. It proves that the
	// encrypted amount matches AmountCommit without revealing the amount or
	// the recipient's static view key.
	AmountBinding *crypto.AmountBinding `json:"amount_binding,omitempty"`
}

// Hash returns the SHA-256-based transaction hash (used as transaction ID).
func (tx *Transaction) Hash() crypto.Hash32 {
	// F-4 fix: hash covers ALL fields that determine what the transaction does,
	// so that the MLSAG signing message H(txHash||inputIdx) binds the signature
	// to FeeCommit, per-input AmountCommit, and per-output TxPubKey/EncAmount.
	// A third party cannot swap these fields without invalidating all signatures.
	parts := [][]byte{
		{byte(tx.Version)},
		encodeUint64(tx.Fee),
		tx.FeeCommit[:],
		tx.Extra,
	}
	if tx.AVM != nil {
		parts = append(parts, tx.AVM.canonicalBytes(true))
	}
	for _, inp := range tx.Inputs {
		parts = append(parts, inp.KeyImage[:])
		parts = append(parts, inp.AmountCommit[:]) // F-4: was missing
		for _, rm := range inp.Ring {
			parts = append(parts, rm[:])
		}
		if tx.Version == TxVersionCommitmentBinding {
			parts = append(parts, []byte{inp.RealIndex})
		}
		if tx.UsesCLSAG() {
			for i := range inp.Ring {
				parts = append(parts, inp.Ring[i][:])
				if i < len(inp.RingCommitments) {
					parts = append(parts, inp.RingCommitments[i][:])
				}
			}
			parts = append(parts, inp.PseudoOut[:])
		}
	}
	for _, out := range tx.Outputs {
		parts = append(parts, out.OneTimePub[:])
		parts = append(parts, out.AmountCommit[:])
		parts = append(parts, out.TxPubKey[:])  // F-4: was missing
		parts = append(parts, out.EncAmount[:]) // F-4: was missing
		if out.AmountBinding != nil {
			for i := range out.AmountBinding.Chunks {
				chunk := &out.AmountBinding.Chunks[i]
				parts = append(parts, chunk.Commitment[:], chunk.R[:], chunk.E[:])
			}
		}
	}
	return crypto.HashBytes(parts...)
}

// IsCoinbase preserves the historical zero-input semantics used by legacy
// replay, except for the explicitly distinct Guardian protocol allocation.
// Coinbase transactions skip ring signature and range proof requirements.
func (tx *Transaction) IsCoinbase() bool {
	return tx != nil && len(tx.Inputs) == 0 && !tx.IsGuardianFund() && !tx.IsLPoD() && !tx.IsLPoDPosition() && !tx.IsLPoDPayout() && !tx.IsSale() && !tx.IsStakeSlashSettlement() && !tx.IsStakeSlashSettlementV2() && !tx.IsValidatorInactivitySettlement() && !tx.IsFinalityParticipation()
}

// IsStake returns true if this is a validator stake deposit or withdrawal.
// Stake transactions carry their payload in Extra and skip RingCT validation.
func (tx *Transaction) IsStake() bool {
	return tx.Version == TxVersionStake
}

// IsAVM reports whether the selected wire version carries an AVM payload.
func (tx *Transaction) IsAVM() bool {
	return tx != nil && (tx.Version == TxVersionAVM || tx.Version == TxVersionAVMAmountBinding)
}

// UsesAmountBinding reports whether the selected wire version binds encrypted amounts.
func (tx *Transaction) UsesAmountBinding() bool {
	return tx != nil && (tx.Version == TxVersionAmountBinding ||
		tx.Version == TxVersionAVMAmountBinding || tx.Version == TxVersionSlashEvidenceChunk)
}

// IsSlashEvidenceChunk identifies a normal signed transfer carrying one
// bounded branch-body chunk in Extra. It is not a slash receipt or debit.
func (tx *Transaction) IsSlashEvidenceChunk() bool {
	return tx != nil && tx.Version == TxVersionSlashEvidenceChunk
}

// IsStakeSlashSettlement identifies a canonical collateral slash settlement
// batch transaction.
func (tx *Transaction) IsStakeSlashSettlement() bool {
	return tx != nil && tx.Version == TxVersionStakeSlashSettlement
}

// IsStakeSlashSettlementV2 identifies the stage-based slash settlement format.
func (tx *Transaction) IsStakeSlashSettlementV2() bool {
	return tx != nil && tx.Version == TxVersionStakeSlashSettlementV2
}

// IsValidatorInactivitySettlement identifies the consensus-only inactivity
// leak debit transaction.
func (tx *Transaction) IsValidatorInactivitySettlement() bool {
	return tx != nil && tx.Version == TxVersionValidatorInactivitySettlement
}

// IsFinalityParticipation identifies the consensus-only participation record.
func (tx *Transaction) IsFinalityParticipation() bool {
	return tx != nil && tx.Version == TxVersionFinalityParticipation
}

// SlashBurnAmount returns the exact nAPRO burned by a slash settlement batch.
func (tx *Transaction) SlashBurnAmount() (uint64, bool, error) {
	if tx.IsStakeSlashSettlementV2() {
		payload, err := decodeStakeSlashSettlementTransactionV2(*tx)
		if err != nil {
			return 0, false, err
		}
		return payload.BatchBurnNAPR, true, nil
	}
	if tx.IsValidatorInactivitySettlement() {
		payload, err := decodeValidatorInactivitySettlementTransaction(*tx)
		if err != nil {
			return 0, false, err
		}
		return payload.BatchBurnNAPR, true, nil
	}
	if tx.IsStakeSlashSettlement() {
		payload, err := decodeStakeSlashSettlementTransactionV1(*tx)
		if err != nil {
			return 0, false, err
		}
		return payload.BatchBurnNAPR, true, nil
	}
	return 0, false, nil
}

// IsGuardianFund identifies the dedicated, protocol-locked nominal-supply
// materialization. Its full identity is checked by GuardianFundTxAt.
func (tx *Transaction) IsGuardianFund() bool { return tx != nil && tx.Version == TxVersionGuardianFund }

// UsesCLSAG reports whether the selected wire version uses CLSAG spend proofs.
func (tx *Transaction) UsesCLSAG() bool {
	return tx != nil && (tx.Version == TxVersionCLSAG || tx.Version == TxVersionAVM ||
		tx.Version == TxVersionAmountBinding || tx.Version == TxVersionAVMAmountBinding ||
		tx.Version == TxVersionSlashEvidenceChunk)
}

// Validate checks structural validity of the transaction.
// Cryptographic validity (ring sigs, range proofs) is checked separately in tx_verifier.go.
func (tx *Transaction) Validate() error {
	if tx.Version == 0 {
		return fmt.Errorf("tx version 0 is invalid")
	}
	switch tx.Version {
	case TxVersionBase, TxVersionGameAsset, TxVersionStake, TxVersionCommitmentBinding, TxVersionCLSAG, TxVersionAVM, TxVersionGuardianFund, TxVersionAmountBinding, TxVersionAVMAmountBinding, TxVersionSlashEvidenceChunk, TxVersionStakeSlashSettlement, TxVersionFinalityParticipation, TxVersionLPoD, TxVersionLPoDPosition, TxVersionLPoDPayout, TxVersionSale, TxVersionLPoDTopUp, TxVersionLPoDRecovery, TxVersionStakeSlashSettlementV2, TxVersionValidatorInactivitySettlement:
	default:
		return fmt.Errorf("unsupported tx version %d", tx.Version)
	}

	if tx.IsStakeSlashSettlement() {
		_, err := decodeStakeSlashSettlementTransactionV1(*tx)
		return err
	}
	if tx.IsStakeSlashSettlementV2() {
		_, err := decodeStakeSlashSettlementTransactionV2(*tx)
		return err
	}
	if tx.IsValidatorInactivitySettlement() {
		if _, err := DecodeValidatorInactivitySettlementExtra(tx.Extra); err != nil {
			return fmt.Errorf("inactivity settlement transaction: %w", err)
		}
		return nil
	}
	if tx.IsSlashEvidenceChunk() {
		if len(tx.Inputs) == 0 || len(tx.Outputs) == 0 {
			return fmt.Errorf("slash evidence chunk transaction requires spend inputs and outputs")
		}
		if _, err := DecodeSlashBranchBodyChunk(tx.Extra); err != nil {
			return fmt.Errorf("slash evidence chunk transaction: %w", err)
		}
	}
	if tx.IsFinalityParticipation() {
		if len(tx.Inputs) != 0 || len(tx.Outputs) != 0 || tx.Fee != 0 ||
			tx.FeeCommit != (crypto.Commitment{}) || len(tx.RangeProofs) != 0 ||
			len(tx.Signatures) != 0 || len(tx.CLSAGSignatures) != 0 || tx.AVM != nil {
			return fmt.Errorf("finality participation transaction has non-canonical structure")
		}
		_, err := DecodeFinalityParticipationReceipt(tx.Extra)
		return err
	}

	if tx.IsLPoD() {
		return tx.validateLPoD()
	}
	if tx.IsSale() {
		_, err := tx.SaleAuthorization()
		return err
	}
	if tx.IsLPoDPosition() {
		_, err := tx.LPoDPositionAction()
		return err
	}
	if tx.IsLPoDPayout() {
		_, err := tx.LPoDPayoutAuthorization()
		return err
	}
	if tx.IsAVM() {
		if len(tx.Extra) != 0 {
			return fmt.Errorf("avm transaction must not use Extra")
		}
		if err := tx.AVM.Validate(); err != nil {
			return fmt.Errorf("avm transaction: %w", err)
		}
		if len(tx.Inputs) == 0 || len(tx.Outputs) == 0 {
			return fmt.Errorf("avm transaction requires CLSAG fee inputs and a change output")
		}
	} else if tx.AVM != nil {
		return fmt.Errorf("non-avm transaction must not carry an avm payload")
	}

	if tx.IsGuardianFund() {
		if len(tx.Inputs) != 0 || len(tx.Outputs) != 1 || tx.Fee != 0 ||
			tx.FeeCommit != (crypto.Commitment{}) || len(tx.RangeProofs) != 0 ||
			len(tx.Signatures) != 0 || len(tx.CLSAGSignatures) != 0 {
			return fmt.Errorf("guardian fund transaction has non-canonical structure")
		}
		if len(tx.Extra) != guardianFundExtraSize {
			return fmt.Errorf("guardian fund transaction has malformed extra")
		}
		return nil
	}

	// Stake transactions carry payload in Extra.  Validate the Extra field,
	// then fall through to enforce RangeProof count for any outputs (C-2 fix:
	// the previous early-return let stake txs carry outputs without proofs).
	//
	// v1 payload (105 bytes): StakeWithdraw / StakePartialWithdraw
	// v2 payload (173 bytes): StakeDeposit with UTXO burn proof (C-1 fix)
	// v3 payload (237 bytes): StakeDeposit with one-time-key ownership proof
	// v4 payload (301 bytes): StakeDeposit with a key-image DLEQ proof
	if tx.IsStake() {
		if IsStakeCollateralMigrationExtraV2(tx.Extra) {
			_, err := decodeStakeCollateralMigrationTransactionV2(*tx)
			return err
		}
		if IsStakeCollateralMigrationExtraV1(tx.Extra) {
			_, err := decodeStakeCollateralMigrationTransactionV1(*tx)
			return err
		}
		extraLen := len(tx.Extra)
		if extraLen != StakePayloadSize && extraLen != StakeWithdrawalPayloadSizeV2 && extraLen != StakePayloadSizeV2 && extraLen != StakePayloadSizeV3 && extraLen != StakePayloadSizeV4 {
			return fmt.Errorf("stake tx: extra must be %d bytes (withdraw) or %d, %d, or %d bytes (deposit), got %d",
				StakePayloadSize, StakePayloadSizeV2, StakePayloadSizeV3, StakePayloadSizeV4, extraLen)
		}
		action := StakeAction(tx.Extra[0])
		if action != StakeDeposit && action != StakeWithdraw && action != StakePartialWithdraw {
			return fmt.Errorf("stake tx: unknown action %d", action)
		}
		// Stake txs with no outputs need no further RingCT validation.
		if len(tx.Outputs) == 0 {
			return nil
		}
		// Stake transactions are state/registry operations, not value-transfer
		// transactions.  Allowing outputs here would let VerifyBlock skip the
		// RingCT checks below while ApplyBlock creates unbalanced UTXOs.
		return fmt.Errorf("stake tx must not contain outputs")
	}

	burnAmount, burnMarked, burnErr := parseIntentionalBurnExtra(tx.Extra)
	if burnErr != nil {
		return burnErr
	}
	if burnMarked {
		if tx.Version != TxVersionCommitmentBinding &&
			tx.Version != TxVersionCLSAG &&
			tx.Version != TxVersionAmountBinding {
			return fmt.Errorf("intentional burn requires transaction version %d", TxVersionCommitmentBinding)
		}
		if tx.IsCoinbase() {
			return fmt.Errorf("coinbase must not carry an intentional burn marker")
		}
		if burnAmount == 0 {
			return fmt.Errorf("intentional burn amount must be positive")
		}
		if len(tx.Outputs) > 1 {
			return fmt.Errorf("intentional burn may contain only a change output")
		}
	}

	if len(tx.Outputs) == 0 && !burnMarked {
		return fmt.Errorf("tx has no outputs")
	}
	if len(tx.Outputs) > 16 {
		return fmt.Errorf("tx has too many outputs: %d (max 16)", len(tx.Outputs))
	}
	if tx.IsSlashEvidenceChunk() {
		if len(tx.Extra) > MaxSlashBranchChunkEncodedBytes {
			return fmt.Errorf("slash evidence chunk transaction extra exceeds %d bytes", MaxSlashBranchChunkEncodedBytes)
		}
		if _, err := DecodeSlashBranchBodyChunk(tx.Extra); err != nil {
			return fmt.Errorf("slash evidence chunk transaction: %w", err)
		}
	} else if len(tx.Extra) > 255 {
		return fmt.Errorf("tx extra too large: %d bytes (max 255)", len(tx.Extra))
	}
	for i := range tx.Outputs {
		if tx.UsesAmountBinding() && tx.Outputs[i].AmountBinding == nil {
			return fmt.Errorf("tx: amount-bound output %d is missing amount binding", i)
		}
		if tx.UsesAmountBinding() && tx.Outputs[i].EncAmount != ([8]byte{}) {
			return fmt.Errorf("tx: amount-bound output %d must not carry legacy encrypted amount", i)
		}
		if !tx.UsesAmountBinding() && tx.Outputs[i].AmountBinding != nil {
			return fmt.Errorf("tx: legacy output %d must not carry amount binding", i)
		}
	}

	// Coinbase: no inputs required, no signatures or ring proofs.  Only the
	// legacy mint wire version is a valid coinbase; otherwise a malformed v4
	// zero-input transaction could bypass the activation policy.
	if tx.IsCoinbase() {
		if tx.Version != TxVersionBase {
			return fmt.Errorf("coinbase must use transaction version %d, got %d",
				TxVersionBase, tx.Version)
		}
		return nil
	}

	if len(tx.Inputs) == 0 {
		return fmt.Errorf("tx has no inputs")
	}
	if tx.UsesCLSAG() {
		if len(tx.Signatures) != 0 {
			return fmt.Errorf("tx: v5 must not contain legacy signatures")
		}
		if len(tx.CLSAGSignatures) != len(tx.Inputs) {
			return fmt.Errorf("tx: %d CLSAG signatures for %d inputs", len(tx.CLSAGSignatures), len(tx.Inputs))
		}
	} else {
		if len(tx.CLSAGSignatures) != 0 {
			return fmt.Errorf("tx: legacy transaction must not contain CLSAG signatures")
		}
		if len(tx.Signatures) != len(tx.Inputs) {
			return fmt.Errorf("tx: %d signatures for %d inputs", len(tx.Signatures), len(tx.Inputs))
		}
	}
	if len(tx.RangeProofs) != len(tx.Outputs) {
		return fmt.Errorf("tx: %d range proofs for %d outputs", len(tx.RangeProofs), len(tx.Outputs))
	}
	for i, inp := range tx.Inputs {
		if len(inp.Ring) != crypto.RingSize {
			return fmt.Errorf("input %d: ring size %d != required %d", i, len(inp.Ring), crypto.RingSize)
		}
		if inp.KeyImage == (crypto.KeyImage{}) {
			return fmt.Errorf("input %d: zero key image", i)
		}
		if tx.Version == TxVersionCommitmentBinding {
			if int(inp.RealIndex) >= crypto.RingSize {
				return fmt.Errorf("input %d: real index %d out of range", i, inp.RealIndex)
			}
			if tx.Signatures[i] != nil &&
				(len(tx.Signatures[i].BlindSS) != crypto.RingSize ||
					len(tx.Signatures[i].ValueSS) != crypto.RingSize) {
				return fmt.Errorf("input %d: v4 signature opening response length mismatch", i)
			}
		}
		if tx.UsesCLSAG() {
			if inp.RealIndex != 0 {
				return fmt.Errorf("input %d: v5 must not disclose a real index", i)
			}
			if len(inp.RingCommitments) != crypto.RingSize {
				return fmt.Errorf("input %d: ring commitment count %d != required %d", i, len(inp.RingCommitments), crypto.RingSize)
			}
			if tx.CLSAGSignatures[i] == nil || len(tx.CLSAGSignatures[i].S) != crypto.RingSize {
				return fmt.Errorf("input %d: v5 CLSAG response length mismatch", i)
			}
		}
	}
	return nil
}

// ValidateTxVersionAtHeight applies the height-gated consensus policy for RingCT
// transaction formats without changing historical replay semantics.
//
// Before activation, legacy RingCT versions remain valid so nodes can replay
// the pre-fork chain.  At and after activation, only the commitment-binding
// format is valid for spend transactions.  Coinbase and stake transactions are
// exempt because they are distinct consensus transaction types even though
// coinbase mints currently use the legacy wire version.
func ValidateTxVersionAtHeight(tx *Transaction, height, ringCTV4ActivationHeight uint64, activations ...uint64) error {
	if tx == nil {
		return fmt.Errorf("nil transaction")
	}
	if tx.IsLPoD() {
		return tx.validateLPoD()
	} // Engine enforces activation and exact digest.
	if tx.IsLPoDPosition() || tx.IsLPoDPayout() {
		return tx.Validate()
	}
	if tx.IsFinalityParticipation() {
		// Signature and historical committee validation belong to the Engine.
		return tx.Validate()
	}

	// Stake transactions do not use the legacy spend proof that APD-002
	// replaces.  Keep them valid across the activation boundary.
	if tx.IsStake() {
		return nil
	}
	if tx.IsGuardianFund() {
		// Exact anchor/height validation is an Engine responsibility.
		return nil
	}

	// Only the legacy mint wire version is a valid coinbase.  Do not let an
	// arbitrary zero-input v4 transaction use the coinbase exception.
	if tx.IsCoinbase() {
		if tx.Version != TxVersionBase {
			return fmt.Errorf("coinbase must use transaction version %d, got %d",
				TxVersionBase, tx.Version)
		}
		return nil
	}

	clsagHeight := uint64(0)
	if len(activations) > 0 {
		clsagHeight = activations[0]
	}
	avmHeight := uint64(0)
	if len(activations) > 1 {
		avmHeight = activations[1]
	}
	amountBindingHeight := uint64(0)
	if len(activations) > 2 {
		amountBindingHeight = activations[2]
	}
	slashEvidenceHeight := uint64(0)
	if len(activations) > 3 {
		slashEvidenceHeight = activations[3]
	}
	slashSettlementHeight := uint64(0)
	if len(activations) > 4 {
		slashSettlementHeight = activations[4]
	}
	if tx.IsStakeSlashSettlement() {
		if slashSettlementHeight == 0 || height < slashSettlementHeight {
			return fmt.Errorf("stake slash settlement transaction version %d is not active", tx.Version)
		}
		if amountBindingHeight == 0 || height < amountBindingHeight {
			return fmt.Errorf("stake slash settlement requires active amount binding")
		}
		if slashSettlementHeight < amountBindingHeight || clsagHeight == 0 ||
			slashSettlementHeight < clsagHeight {
			return fmt.Errorf("stake slash settlement activation must follow CLSAG and amount binding")
		}
		return tx.Validate()
	}
	if tx.IsStakeSlashSettlementV2() {
		penaltyHeight := uint64(0)
		if len(activations) > 5 {
			penaltyHeight = activations[5]
		}
		if penaltyHeight == 0 || height < penaltyHeight {
			return fmt.Errorf("stake slash settlement v2 is not active")
		}
		if amountBindingHeight == 0 || height < amountBindingHeight ||
			clsagHeight == 0 || penaltyHeight < amountBindingHeight ||
			penaltyHeight < clsagHeight {
			return fmt.Errorf("stake slash settlement v2 activation must follow CLSAG and amount binding")
		}
		return tx.Validate()
	}
	if tx.IsSlashEvidenceChunk() {
		if slashEvidenceHeight == 0 || height < slashEvidenceHeight {
			return fmt.Errorf("slash evidence chunk transaction version %d is not active", tx.Version)
		}
		if amountBindingHeight == 0 || height < amountBindingHeight {
			return fmt.Errorf("slash evidence chunks require active amount binding")
		}
		if slashEvidenceHeight < amountBindingHeight || clsagHeight == 0 ||
			slashEvidenceHeight < clsagHeight {
			return fmt.Errorf("slash evidence activation must follow CLSAG and amount binding")
		}
	}
	if amountBindingHeight > 0 {
		if height >= amountBindingHeight {
			if tx.IsAVM() {
				if tx.Version != TxVersionAVMAmountBinding {
					return fmt.Errorf("amount-bound AVM transaction version %d is required at height %d",
						TxVersionAVMAmountBinding, height)
				}
			} else if tx.Version != TxVersionAmountBinding && !tx.IsSlashEvidenceChunk() {
				return fmt.Errorf("amount-bound transaction version %d is required at height %d",
					TxVersionAmountBinding, height)
			}
		} else if tx.UsesAmountBinding() {
			return fmt.Errorf("transaction version %d is not active until height %d",
				tx.Version, amountBindingHeight)
		}
	}
	if tx.UsesAmountBinding() && (clsagHeight == 0 || height < clsagHeight) {
		return fmt.Errorf("amount-binding transaction requires active CLSAG at height %d", height)
	}
	if tx.IsAVM() {
		if avmHeight == 0 || height < avmHeight {
			return fmt.Errorf("AVM transaction version %d is not active", tx.Version)
		}
		if clsagHeight == 0 || height < clsagHeight {
			return fmt.Errorf("AVM requires active CLSAG at height %d", height)
		}
		if tx.Version == TxVersionAVM && amountBindingHeight > 0 && height >= amountBindingHeight {
			return fmt.Errorf("AVM transaction version %d is disabled at amount-binding activation", tx.Version)
		}
		return nil
	}
	if tx.Version == TxVersionAmountBinding && (amountBindingHeight == 0 || height < amountBindingHeight) {
		return fmt.Errorf("transaction version %d is not active", tx.Version)
	}
	if tx.Version == TxVersionAVMAmountBinding &&
		(amountBindingHeight == 0 || height < amountBindingHeight) {
		return fmt.Errorf("transaction version %d is not active", tx.Version)
	}
	if tx.Version == TxVersionCLSAG && (clsagHeight == 0 || height < clsagHeight) {
		return fmt.Errorf("transaction version %d is not active", tx.Version)
	}
	if tx.Version == TxVersionCommitmentBinding &&
		ringCTV4ActivationHeight > 0 &&
		height < ringCTV4ActivationHeight {
		return fmt.Errorf("transaction version %d is not active until height %d",
			tx.Version, ringCTV4ActivationHeight)
	}

	if clsagHeight > 0 && height >= clsagHeight && !tx.UsesCLSAG() {
		return fmt.Errorf("RingCT v5 is required at height %d", height)
	}
	if (ringCTV4ActivationHeight == 0 || height >= ringCTV4ActivationHeight) &&
		(tx.Version == TxVersionBase || tx.Version == TxVersionGameAsset) {
		return fmt.Errorf("legacy RingCT transaction version %d is disabled at height %d; "+
			"use commitment-binding version %d",
			tx.Version, height, TxVersionCommitmentBinding)
	}

	return nil
}

// Size returns an approximate byte size for fee estimation.
func (tx *Transaction) Size() int {
	// Header: version(1) + fee(8) + feeCommit(32)
	size := 1 + 8 + 32
	// Each input: keyImage(32) + ring(16×32) + amountCommit(32)
	size += len(tx.Inputs) * (32 + crypto.RingSize*32 + 32)
	if tx.Version == TxVersionCommitmentBinding {
		size += len(tx.Inputs) // disclosed real index
	}
	// Each output: oneTimePub(32) + txPubKey(32) + amountCommit(32) + encAmount(8)
	size += len(tx.Outputs) * (32 + 32 + 32 + 8)
	// MLSAG: c0(32) + ss(16×32) + keyImage(32) per input. v4 adds
	// blind/value opening responses, one scalar per ring member each.
	sigBytes := 32 + crypto.RingSize*32 + 32
	if tx.Version == TxVersionCommitmentBinding {
		sigBytes += 2*crypto.RingSize*32 + 64 // opening responses + link R/S
	}
	if tx.UsesCLSAG() {
		// v5 additionally serializes 16 ring commitments and one pseudo-output;
		// compact CLSAG is C1 + 16 S + KI + D = 608 bytes.
		size += len(tx.Inputs) * (crypto.RingSize*32 + 32 + 608)
	} else {
		size += len(tx.Signatures) * sigBytes
	}
	if tx.UsesAmountBinding() {
		// The linked ciphertext proofs are substantial; the estimate accounts
		// for four 16-bit range proofs and four equality proofs per output.
		size += len(tx.Outputs) * AmountBindingExtraBytesPerOutput
	}
	if tx.AVM != nil {
		size += len(tx.AVM.canonicalBytes(true))
	}
	// Range proofs: simplified (real bulletproofs ~675 bytes each)
	size += len(tx.RangeProofs) * 675
	// Extra
	size += len(tx.Extra)
	return size
}

// InitialBaseFeePerByte is the starting base fee per byte at genesis: 200 nAPRO/byte.
// A typical P2P transfer (~2 000 bytes) costs 400 000 nAPRO = 0.004 APRO at genesis.
// The base fee adjusts dynamically each block based on block fill ratio (EIP-1559).
const InitialBaseFeePerByte uint64 = 200

// MinBaseFeePerByte is the floor below which the base fee never drops: 50 nAPRO/byte.
// A 2 000-byte tx therefore costs at least 100 000 nAPRO = 0.001 APRO.
const MinBaseFeePerByte uint64 = 50

// AmountBindingExtraBytesPerOutput covers four 16-bit Bulletproofs, four
// equality proofs, four chunk commitments, and four ElGamal ciphertexts.
const AmountBindingExtraBytesPerOutput = 4 * (675 + 3*32 + 3*32)

// MinFeeAt returns the minimum acceptable fee for this transaction at the given
// base fee rate.  Any excess paid above this minimum is a priority tip to the validator.
func (tx *Transaction) MinFeeAt(baseFeePerByte uint64) uint64 {
	if baseFeePerByte == 0 {
		baseFeePerByte = InitialBaseFeePerByte
	}
	signedSize := tx.Size()
	if signedSize < 0 {
		return ^uint64(0)
	}
	size := uint64(signedSize)
	if size != 0 && baseFeePerByte > ^uint64(0)/size {
		// Saturate rather than wrap.  Callers compare Fee against this
		// value, so overflow becomes fail-closed.
		return ^uint64(0)
	}
	return size * baseFeePerByte
}

// KeyImages returns all key images from inputs (for double-spend checking).
func (tx *Transaction) KeyImages() []crypto.KeyImage {
	kis := make([]crypto.KeyImage, len(tx.Inputs))
	for i, inp := range tx.Inputs {
		kis[i] = inp.KeyImage
	}
	return kis
}

// CoinbaseTx creates a special coinbase transaction that mints block rewards.
// In Aperod, block rewards go to the validator; privacy is not applied to coinbase.
func CoinbaseTx(validatorPub crypto.Point32, reward uint64) Transaction {
	blind, _ := crypto.NewBlindFactor()
	commit, _ := crypto.Commit(reward, blind)
	return Transaction{
		Version: TxVersionBase,
		Inputs:  nil, // coinbase has no inputs
		Outputs: []Output{{
			OneTimePub:   validatorPub,
			AmountCommit: commit,
		}},
		Fee: 0,
	}
}

// encodeUint64Tx is a local helper (block.go also has one; shared in a util pkg ideally).
func init() {
	// Ensure binary package is used
	_ = binary.LittleEndian
}
