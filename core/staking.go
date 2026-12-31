// Package core — ValidatorRegistry implements stake-based permissionless validator
// selection for the Aperod PoA network.
//
// Design:
//   - Validators deposit MinStakeNAPR to enter the activation queue.
//   - Every EpochLength blocks the top-staked pending nodes are activated
//     (up to ChurnLimit per epoch) until the MaxValidators cap is reached.
//   - Withdrawing validators enter an UnbondingBlocks cooldown before their
//     stake is released.
//   - Genesis validators are pre-seeded as Active with a genesis stake amount.
//   - No admin approval: selection is fully deterministic from stake data.
package core

import (
	"encoding/binary"
	"fmt"
	"math"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/aperod/aperod/crypto"
)

// ─── Stake payload v2 (UTXO-backed deposit) ──────────────────────────────────
//
// StakeDeposit transactions must use the v2 payload which includes a reference
// to a real UTXO and its Pedersen blinding factor.  The verifier recomputes
// Commit(amount, burnBlind) and requires it to equal the UTXO's AmountCommit,
// proving the sender actually owns the committed funds.  The UTXO is then
// removed from the active set (burned) so it cannot be double-spent.
//
// Withdraw/PartialWithdraw continue to use the 105-byte v1 format.

// ─── Staking constants ────────────────────────────────────────────────────────

const (
	// MaxValidators is the hard cap on simultaneously active validators.
	// Matches BNB Chain's model: deterministic, manageable committee size.
	MaxValidators = 21

	// MinStakeNAPR is the minimum stake to enter the activation queue.
	// 100 000 APRO × 10^8 = 10 000 000 000 000 nAPRO.
	MinStakeNAPR uint64 = 10_000_000_000_000

	// EpochLength is the number of blocks per epoch.
	// Validator-set changes only happen at epoch boundaries.
	EpochLength uint64 = 100

	// ChurnLimit is the maximum number of new validators that can be
	// activated per epoch (ETH-style entry rate limit).
	ChurnLimit = 3

	// MaxStakeNAPR is the per-validator hard cap (100 M APRO × 10^8).
	// Prevents C-3 uint64-overflow: Extra.amount cannot wrap StakeNAPR to MaxUint64.
	MaxStakeNAPR uint64 = 10_000_000_000_000_000

	// UnbondingBlocks is how long stake is locked after a full withdrawal request.
	// 10 days × 86,400 s/day ÷ 6 s/block = 144,000 blocks.
	UnbondingBlocks uint64 = 144_000

	// SlashPercent is retained for legacy config compatibility only. It does
	// not define the planned V2 penalty schedule or activate Mainnet settlement.
	SlashPercent = 10
)

// ─── Stake payload encoding ───────────────────────────────────────────────────

// StakeAction is the type of stake operation encoded in a StakeTx.
type StakeAction uint8

// Stake action identifiers select the validator registry operation.
const (
	StakeDeposit             StakeAction = 1 // Lock APRO to enter validator queue
	StakeWithdraw            StakeAction = 2 // Initiate full unbonding period
	StakePartialWithdraw     StakeAction = 3 // Partially withdraw excess stake (3-day unbonding)
	StakeCollateralMigration StakeAction = StakeCollateralMigrationActionV1
)

// PartialUnbondingBlocks is the unbonding period for partial stake withdrawals.
// 3 days × 86,400 s/day ÷ 6 s/block = 43,200 blocks.
const PartialUnbondingBlocks uint64 = 43_200

// StakeWithdrawalMaxExpiryBlocks prevents an operator authorization from
// becoming an evergreen withdrawal signature.
const StakeWithdrawalMaxExpiryBlocks uint64 = 100

// StakePayloadSize is the fixed byte length of tx.Extra for v1 stake txs.
// Layout: action(1) + pubkey(32) + amount_nAPR(8) + ed25519_sig(64) = 105
// Used for StakeWithdraw and StakePartialWithdraw only.
const StakePayloadSize = 105

// StakePayloadSizeV2 is the byte length of tx.Extra for v2 stake deposits.
// Layout: action(1) + pubkey(32) + amount(8) + sig(64) +
//
//	burnTxHash(32) + burnOutIdx(4) + burnBlind(32) = 173
//
// The burn fields prove the depositor owns a real on-chain UTXO whose
// Pedersen commitment opens to (amount, burnBlind).  The verifier recomputes
// Commit(amount, burnBlind) and requires it to equal the UTXO's AmountCommit.
// NOTE: V2 rejects transparent/mint UTXOs (TxPubKey==zero) — use V3 instead.
const StakePayloadSizeV2 = 173

// StakePayloadSizeV3 is the byte length of tx.Extra for v3 stake deposits.
// Layout: (all of V2) action(1) + pubkey(32) + amount(8) + sig(64) +
//
//	burnTxHash(32) + burnOutIdx(4) + burnBlind(32) +
//	oneTimeSig(64) = 237
//
// The extra oneTimeSig field is an Ed25519 signature from the UTXO's one-time
// private key over StakeOwnershipSignMsg(burnTxHash, burnOutIdx).  This proves
// the depositor holds the spend private key for the UTXO — closing the F-049
// attack where an observer could compute DeterministicMintBlind(spendPub, amount)
// from public data and claim any validator's block-reward UTXO as their own
// stake deposit.  V3 also permits transparent/mint outputs (TxPubKey==zero) as
// long as the ownership proof verifies.
const StakePayloadSizeV3 = 237

// StakePayloadSizeV4 is the byte length of a deposit payload carrying a
// key-image link proof. It binds the collateral outpoint to the same nullifier
// used by ordinary ring spends, preventing already-spent outputs from backing
// stake a second time.
const StakePayloadSizeV4 = 301

// StakeWithdrawalPayloadSizeV2 is the fixed encoding for chain-bound,
// state-bound validator withdrawal authorization.
// Layout: action(1) + pubkey(32) + amount(8) + genesis(32) + nonce(8) +
// generation(8) + expiry_height(8) + stake_ref(32) + ed25519_sig(64).
const StakeWithdrawalPayloadSizeV2 = 193

// StakeWithdrawalAuthorizationV2 binds a withdrawal to chain, stake and nonce.
type StakeWithdrawalAuthorizationV2 struct {
	Action       StakeAction
	PubKey       crypto.ValidatorPubKey
	Amount       uint64
	Genesis      crypto.Hash32
	Nonce        uint64
	Generation   uint64
	ExpiryHeight uint64
	StakeRef     crypto.Hash32
	Signature    []byte
}

// StakeReferenceV2 commits to the chain, validator, generation and stake amount.
func StakeReferenceV2(genesis crypto.Hash32, pub crypto.ValidatorPubKey, generation, stake uint64) crypto.Hash32 {
	var g, s [8]byte
	binary.BigEndian.PutUint64(g[:], generation)
	binary.BigEndian.PutUint64(s[:], stake)
	return crypto.HashBytes([]byte("aperod/stake-withdrawal/reference/v2"), genesis[:], pub, g[:], s[:])
}

// StakeWithdrawalSignMsgV2 hashes the canonical withdrawal authorization fields.
func StakeWithdrawalSignMsgV2(a StakeWithdrawalAuthorizationV2) crypto.Hash32 {
	var amount, nonce, generation, expiry [8]byte
	binary.BigEndian.PutUint64(amount[:], a.Amount)
	binary.BigEndian.PutUint64(nonce[:], a.Nonce)
	binary.BigEndian.PutUint64(generation[:], a.Generation)
	binary.BigEndian.PutUint64(expiry[:], a.ExpiryHeight)
	return crypto.HashBytes([]byte("aperod/stake-withdrawal/authorization/v2"),
		[]byte{byte(a.Action)}, a.PubKey, amount[:], a.Genesis[:], nonce[:],
		generation[:], expiry[:], a.StakeRef[:])
}

// EncodeStakeWithdrawalExtraV2 encodes a withdrawal after checking action and lengths.
func EncodeStakeWithdrawalExtraV2(a StakeWithdrawalAuthorizationV2) ([]byte, error) {
	if len(a.PubKey) != 32 || len(a.Signature) != 64 {
		return nil, fmt.Errorf("stake withdrawal v2: invalid public key or signature length")
	}
	if a.Action != StakeWithdraw && a.Action != StakePartialWithdraw {
		return nil, fmt.Errorf("stake withdrawal v2: invalid action %d", a.Action)
	}
	b := make([]byte, StakeWithdrawalPayloadSizeV2)
	b[0] = byte(a.Action)
	copy(b[1:33], a.PubKey)
	binary.BigEndian.PutUint64(b[33:41], a.Amount)
	copy(b[41:73], a.Genesis[:])
	binary.BigEndian.PutUint64(b[73:81], a.Nonce)
	binary.BigEndian.PutUint64(b[81:89], a.Generation)
	binary.BigEndian.PutUint64(b[89:97], a.ExpiryHeight)
	copy(b[97:129], a.StakeRef[:])
	copy(b[129:193], a.Signature)
	return b, nil
}

// DecodeStakeWithdrawalExtraV2 parses the fixed-size withdrawal authorization.
// Cryptographic authorization is checked by the registry transition.
func DecodeStakeWithdrawalExtraV2(extra []byte) (StakeWithdrawalAuthorizationV2, error) {
	var a StakeWithdrawalAuthorizationV2
	if len(extra) != StakeWithdrawalPayloadSizeV2 {
		return a, fmt.Errorf("stake withdrawal v2: expected %d bytes, got %d", StakeWithdrawalPayloadSizeV2, len(extra))
	}
	a.Action = StakeAction(extra[0])
	a.PubKey = append(crypto.ValidatorPubKey(nil), extra[1:33]...)
	a.Amount = binary.BigEndian.Uint64(extra[33:41])
	copy(a.Genesis[:], extra[41:73])
	a.Nonce = binary.BigEndian.Uint64(extra[73:81])
	a.Generation = binary.BigEndian.Uint64(extra[81:89])
	a.ExpiryHeight = binary.BigEndian.Uint64(extra[89:97])
	copy(a.StakeRef[:], extra[97:129])
	a.Signature = append([]byte(nil), extra[129:193]...)
	if a.Action != StakeWithdraw && a.Action != StakePartialWithdraw {
		return StakeWithdrawalAuthorizationV2{}, fmt.Errorf("stake withdrawal v2: invalid action %d", a.Action)
	}
	return a, nil
}

// EncodeStakeExtra packs a withdraw/partial-withdraw operation into 105 bytes.
// sig must be an ED25519 signature of StakeSignMsg(action, pub, amount).
func EncodeStakeExtra(action StakeAction, pub crypto.ValidatorPubKey, amount uint64, sig []byte) ([]byte, error) {
	if len(pub) != 32 {
		return nil, fmt.Errorf("stake extra: pubkey must be 32 bytes, got %d", len(pub))
	}
	if len(sig) != 64 {
		return nil, fmt.Errorf("stake extra: signature must be 64 bytes, got %d", len(sig))
	}
	b := make([]byte, StakePayloadSize)
	b[0] = byte(action)
	copy(b[1:33], pub)
	binary.BigEndian.PutUint64(b[33:41], amount)
	copy(b[41:105], sig)
	return b, nil
}

// DecodeStakeExtra unpacks the 105-byte v1 Extra field (withdraw/partial-withdraw).
func DecodeStakeExtra(extra []byte) (action StakeAction, pub crypto.ValidatorPubKey, amount uint64, sig []byte, err error) {
	if len(extra) != StakePayloadSize {
		err = fmt.Errorf("stake extra: expected %d bytes, got %d", StakePayloadSize, len(extra))
		return
	}
	action = StakeAction(extra[0])
	pub = crypto.ValidatorPubKey(extra[1:33])
	amount = binary.BigEndian.Uint64(extra[33:41])
	sig = extra[41:105]
	return
}

// StakeSignMsg returns the canonical signing message for v1 withdraw/partial-withdraw.
func StakeSignMsg(action StakeAction, pub crypto.ValidatorPubKey, amount uint64) crypto.Hash32 {
	ab := make([]byte, 8)
	binary.BigEndian.PutUint64(ab, amount)
	return crypto.HashBytes(
		[]byte("aperod/stake/v1"),
		[]byte{byte(action)},
		[]byte(pub),
		ab,
	)
}

// EncodeStakeExtraV2 packs a UTXO-backed deposit into 173 bytes.
// sig must be an ED25519 signature of StakeSignMsgV2(action, pub, amount, burnTxHash, burnOutIdx).
// burnBlind is the Pedersen blinding factor of the burn UTXO — revealed here
// because stake amounts are public in the validator registry.
func EncodeStakeExtraV2(
	action StakeAction,
	pub crypto.ValidatorPubKey,
	amount uint64,
	sig []byte,
	burnTxHash crypto.Hash32,
	burnOutIdx uint32,
	burnBlind crypto.BlindFactor,
) ([]byte, error) {
	if len(pub) != 32 {
		return nil, fmt.Errorf("stake extra v2: pubkey must be 32 bytes, got %d", len(pub))
	}
	if len(sig) != 64 {
		return nil, fmt.Errorf("stake extra v2: signature must be 64 bytes, got %d", len(sig))
	}
	b := make([]byte, StakePayloadSizeV2)
	b[0] = byte(action)
	copy(b[1:33], pub)
	binary.BigEndian.PutUint64(b[33:41], amount)
	copy(b[41:105], sig)
	copy(b[105:137], burnTxHash[:])
	binary.BigEndian.PutUint32(b[137:141], burnOutIdx)
	copy(b[141:173], burnBlind[:])
	return b, nil
}

// DecodeStakeExtraV2 unpacks the 173-byte v2 Extra field from a deposit tx.
func DecodeStakeExtraV2(extra []byte) (
	action StakeAction,
	pub crypto.ValidatorPubKey,
	amount uint64,
	sig []byte,
	burnTxHash crypto.Hash32,
	burnOutIdx uint32,
	burnBlind crypto.BlindFactor,
	err error,
) {
	if len(extra) != StakePayloadSizeV2 {
		err = fmt.Errorf("stake extra v2: expected %d bytes, got %d", StakePayloadSizeV2, len(extra))
		return
	}
	action = StakeAction(extra[0])
	pub = crypto.ValidatorPubKey(extra[1:33])
	amount = binary.BigEndian.Uint64(extra[33:41])
	sig = extra[41:105]
	copy(burnTxHash[:], extra[105:137])
	burnOutIdx = binary.BigEndian.Uint32(extra[137:141])
	copy(burnBlind[:], extra[141:173])
	return
}

// EncodeStakeExtraV3 packs a UTXO-backed deposit with ownership proof into 237 bytes.
// sig must be an ED25519 signature of StakeSignMsgV2(action, pub, amount, burnTxHash, burnOutIdx).
// burnBlind is the Pedersen blinding factor of the burn UTXO.
// oneTimeSig must be an ED25519 signature of StakeOwnershipSignMsg(burnTxHash, burnOutIdx)
// produced by the one-time private key of the burn UTXO (proves ownership of the UTXO).
func EncodeStakeExtraV3(
	action StakeAction,
	pub crypto.ValidatorPubKey,
	amount uint64,
	sig []byte,
	burnTxHash crypto.Hash32,
	burnOutIdx uint32,
	burnBlind crypto.BlindFactor,
	oneTimeSig []byte,
) ([]byte, error) {
	if len(pub) != 32 {
		return nil, fmt.Errorf("stake extra v3: pubkey must be 32 bytes, got %d", len(pub))
	}
	if len(sig) != 64 {
		return nil, fmt.Errorf("stake extra v3: signature must be 64 bytes, got %d", len(sig))
	}
	if len(oneTimeSig) != 64 {
		return nil, fmt.Errorf("stake extra v3: oneTimeSig must be 64 bytes, got %d", len(oneTimeSig))
	}
	b := make([]byte, StakePayloadSizeV3)
	b[0] = byte(action)
	copy(b[1:33], pub)
	binary.BigEndian.PutUint64(b[33:41], amount)
	copy(b[41:105], sig)
	copy(b[105:137], burnTxHash[:])
	binary.BigEndian.PutUint32(b[137:141], burnOutIdx)
	copy(b[141:173], burnBlind[:])
	copy(b[173:237], oneTimeSig)
	return b, nil
}

// DecodeStakeExtraV3 unpacks the 237-byte v3 Extra field from a deposit tx.
func DecodeStakeExtraV3(extra []byte) (
	action StakeAction,
	pub crypto.ValidatorPubKey,
	amount uint64,
	sig []byte,
	burnTxHash crypto.Hash32,
	burnOutIdx uint32,
	burnBlind crypto.BlindFactor,
	oneTimeSig []byte,
	err error,
) {
	if len(extra) != StakePayloadSizeV3 {
		err = fmt.Errorf("stake extra v3: expected %d bytes, got %d", StakePayloadSizeV3, len(extra))
		return
	}
	action = StakeAction(extra[0])
	pub = crypto.ValidatorPubKey(extra[1:33])
	amount = binary.BigEndian.Uint64(extra[33:41])
	sig = extra[41:105]
	copy(burnTxHash[:], extra[105:137])
	burnOutIdx = binary.BigEndian.Uint32(extra[137:141])
	copy(burnBlind[:], extra[141:173])
	oneTimeSig = extra[173:237]
	return
}

// StakeKeyImageProofContext binds a DLEQ proof to one stake deposit. The proof
// itself also commits to the UTXO one-time public key and key image.
func StakeKeyImageProofContext(
	action StakeAction,
	pub crypto.ValidatorPubKey,
	amount uint64,
	burnTxHash crypto.Hash32,
	burnOutIdx uint32,
	burnBlind crypto.BlindFactor,
) []byte {
	context := make([]byte, 1+32+8+32+4+32)
	context[0] = byte(action)
	copy(context[1:33], pub)
	binary.BigEndian.PutUint64(context[33:41], amount)
	copy(context[41:73], burnTxHash[:])
	binary.BigEndian.PutUint32(context[73:77], burnOutIdx)
	copy(context[77:109], burnBlind[:])
	return context
}

func (r *ValidatorRegistry) validateStakeDepositV4(
	height, activation uint64,
	action StakeAction,
	pub crypto.ValidatorPubKey,
	amount uint64,
	sig []byte,
	burnTxHash crypto.Hash32,
	burnOutIdx uint32,
	burnBlind crypto.BlindFactor,
	keyImage crypto.KeyImage,
	proof crypto.KeyImageDLEQProof,
	checkSpent bool,
) (*UTXO, error) {
	if activation == 0 || height < activation {
		return nil, fmt.Errorf("stake key-image proof v4 is not active at height %d", height)
	}
	if action != StakeDeposit {
		return nil, fmt.Errorf("v4 payload is only valid for StakeDeposit, got action=%d", action)
	}
	msg := StakeSignMsgV2(action, pub, amount, burnTxHash, burnOutIdx)
	if !r.verifyValidatorSignature(pub, height, msg, sig) {
		return nil, fmt.Errorf("invalid v4 stake signature from %s", pub.ID())
	}
	if r.utxos == nil {
		return nil, fmt.Errorf("UTXO set not wired; cannot verify v4 stake collateral")
	}
	burnUTXO := r.utxos.Get(burnTxHash, burnOutIdx)
	if burnUTXO == nil {
		return nil, fmt.Errorf("burn UTXO %x:%d not found in active set",
			burnTxHash[:8], burnOutIdx)
	}
	expectedCommit, err := crypto.Commit(amount, burnBlind)
	if err != nil {
		return nil, fmt.Errorf("burn commitment computation failed: %w", err)
	}
	if expectedCommit != burnUTXO.AmountCommit {
		return nil, fmt.Errorf("burn UTXO %x:%d AmountCommit mismatch",
			burnTxHash[:8], burnOutIdx)
	}
	context := StakeKeyImageProofContext(action, pub, amount, burnTxHash, burnOutIdx, burnBlind)
	if err := crypto.VerifyKeyImageProof(burnUTXO.OneTimePub, keyImage, context, proof); err != nil {
		return nil, fmt.Errorf("stake collateral key-image proof invalid: %w", err)
	}
	if checkSpent {
		spent, err := r.utxos.HasSpentKeyImage(keyImage)
		if err != nil {
			return nil, fmt.Errorf("check collateral key-image spentness: %w", err)
		}
		if spent {
			return nil, fmt.Errorf("stake collateral key image %x was already spent", keyImage[:8])
		}
	}
	return burnUTXO, nil
}

// EncodeStakeExtraV4 packs a deposit with a key-image/DLEQ proof into 301
// bytes. The DLEQ proof proves that the key image is derived from the
// referenced UTXO's one-time private key.
func EncodeStakeExtraV4(
	action StakeAction,
	pub crypto.ValidatorPubKey,
	amount uint64,
	sig []byte,
	burnTxHash crypto.Hash32,
	burnOutIdx uint32,
	burnBlind crypto.BlindFactor,
	keyImage crypto.KeyImage,
	proof crypto.KeyImageDLEQProof,
) ([]byte, error) {
	if len(pub) != 32 {
		return nil, fmt.Errorf("stake extra v4: pubkey must be 32 bytes, got %d", len(pub))
	}
	if len(sig) != 64 {
		return nil, fmt.Errorf("stake extra v4: signature must be 64 bytes, got %d", len(sig))
	}
	b := make([]byte, StakePayloadSizeV4)
	b[0] = byte(action)
	copy(b[1:33], pub)
	binary.BigEndian.PutUint64(b[33:41], amount)
	copy(b[41:105], sig)
	copy(b[105:137], burnTxHash[:])
	binary.BigEndian.PutUint32(b[137:141], burnOutIdx)
	copy(b[141:173], burnBlind[:])
	copy(b[173:205], keyImage[:])
	copy(b[205:237], proof.CommitmentG[:])
	copy(b[237:269], proof.CommitmentHp[:])
	copy(b[269:301], proof.Response[:])
	return b, nil
}

// DecodeStakeExtraV4 unpacks a 301-byte key-image-protected deposit payload.
func DecodeStakeExtraV4(extra []byte) (
	action StakeAction,
	pub crypto.ValidatorPubKey,
	amount uint64,
	sig []byte,
	burnTxHash crypto.Hash32,
	burnOutIdx uint32,
	burnBlind crypto.BlindFactor,
	keyImage crypto.KeyImage,
	proof crypto.KeyImageDLEQProof,
	err error,
) {
	if len(extra) != StakePayloadSizeV4 {
		err = fmt.Errorf("stake extra v4: expected %d bytes, got %d", StakePayloadSizeV4, len(extra))
		return
	}
	action = StakeAction(extra[0])
	pub = crypto.ValidatorPubKey(extra[1:33])
	amount = binary.BigEndian.Uint64(extra[33:41])
	sig = extra[41:105]
	copy(burnTxHash[:], extra[105:137])
	burnOutIdx = binary.BigEndian.Uint32(extra[137:141])
	copy(burnBlind[:], extra[141:173])
	copy(keyImage[:], extra[173:205])
	copy(proof.CommitmentG[:], extra[205:237])
	copy(proof.CommitmentHp[:], extra[237:269])
	copy(proof.Response[:], extra[269:301])
	return
}

// StakeOwnershipSignMsg returns the canonical signing message for the F-049
// one-time-key ownership proof included in v3 stake deposits.
// The depositor signs this message with the one-time private key of the burn UTXO
// (oneTimePriv = spendPriv + height for mint outputs), proving they hold the spend
// private key and therefore legitimately own the UTXO.
func StakeOwnershipSignMsg(burnTxHash crypto.Hash32, burnOutIdx uint32) crypto.Hash32 {
	oidxb := make([]byte, 4)
	binary.BigEndian.PutUint32(oidxb, burnOutIdx)
	return crypto.HashBytes(
		[]byte("aperod/stake/ownership/v1"),
		burnTxHash[:],
		oidxb,
	)
}

// StakeSignMsgV2 returns the canonical signing message for a v2 deposit.
// Binds the signature to a specific burn UTXO (prevents replay with a different UTXO).
func StakeSignMsgV2(action StakeAction, pub crypto.ValidatorPubKey, amount uint64, burnTxHash crypto.Hash32, burnOutIdx uint32) crypto.Hash32 {
	ab := make([]byte, 8)
	binary.BigEndian.PutUint64(ab, amount)
	oidxb := make([]byte, 4)
	binary.BigEndian.PutUint32(oidxb, burnOutIdx)
	return crypto.HashBytes(
		[]byte("aperod/stake/v2"),
		[]byte{byte(action)},
		[]byte(pub),
		ab,
		burnTxHash[:],
		oidxb,
	)
}

// ─── Validator lifecycle ──────────────────────────────────────────────────────

// ValidatorStatus is the lifecycle state of a registered validator.
type ValidatorStatus uint8

// Validator registry states do not independently establish network liveness.
const (
	ValidatorPending   ValidatorStatus = iota + 1 // staked, waiting for activation
	ValidatorActive                               // producing / voting in consensus
	ValidatorUnbonding                            // withdrawal requested, stake locked
	ValidatorExited                               // stake fully released
)

// String returns a human-readable status name.
func (s ValidatorStatus) String() string {
	switch s {
	case ValidatorPending:
		return "pending"
	case ValidatorActive:
		return "active"
	case ValidatorUnbonding:
		return "unbonding"
	case ValidatorExited:
		return "exited"
	default:
		return "unknown"
	}
}

// UnbondingEntry records one partial stake withdrawal in progress.
// The amount is locked for PartialUnbondingBlocks to prevent slashing evasion.
type UnbondingEntry struct {
	Amount   uint64 // nAPRO being unbonded
	EndBlock uint64 // block height after which this legacy queue entry matures
}

// StakeCollateralLot preserves the exact UTXO backing one validator deposit.
// The blind is already part of the public staking payload and is retained so a
// future versioned slash/withdrawal transition can deterministically update the
// commitment without guessing which outputs make up aggregate stake.
type StakeCollateralLot struct {
	TxHash        crypto.Hash32      `json:"tx_hash"`
	OutputIndex   uint32             `json:"output_index"`
	Amount        uint64             `json:"amount_napr"`
	Blind         crypto.BlindFactor `json:"blind"`
	DepositHeight uint64             `json:"deposit_height"`
	// StakeKeyImage is the v4 deposit's consumed image. A later owner
	// migration may reuse only this expected reservation, never an unrelated
	// spend recorded against the same source key.
	StakeKeyImage      crypto.KeyImage          `json:"stake_key_image,omitempty"`
	MigrationVersion   uint8                    `json:"migration_version,omitempty"`
	RecoveryOneTimePub crypto.Point32           `json:"recovery_one_time_pub,omitempty"`
	OwnerKeyImage      crypto.KeyImage          `json:"owner_key_image,omitempty"`
	OwnerProof         crypto.KeyImageDLEQProof `json:"owner_proof,omitempty"`
	MigrationHeight    uint64                   `json:"migration_height,omitempty"`
}

// ValidatorEntry is one validator's record in the registry.
type ValidatorEntry struct {
	PubKey          crypto.ValidatorPubKey
	StakeNAPR       uint64
	Status          ValidatorStatus
	ActivationEpoch uint64           // epoch when the validator first becomes eligible
	UnbondEndBlock  uint64           // block height after which stake is released (full Unbonding only)
	UnbondingQueue  []UnbondingEntry // legacy amount/time queue; contains no backing-UTXO references
	// MaturedUnbondingQueue retains partial-withdrawal claims after their delay.
	// It is historical accounting only: without exact outpoint references these
	// entries do not authorize releasing any backing UTXO.
	MaturedUnbondingQueue []UnbondingEntry     `json:"matured_unbonding_queue,omitempty"`
	CollateralLots        []StakeCollateralLot `json:"collateral_lots,omitempty"`
	// StakeDepositIndexComplete is false for old snapshots and legacy deposits.
	// It attests only that replayed real deposits have an outpoint record; it
	// does not prove that aggregate/genesis stake is backed by collateral lots.
	StakeDepositIndexComplete bool `json:"stake_deposit_index_complete,omitempty"`
	// Seeded marks entries that were synthetically inserted by SeedFromObservedProducers
	// during startup when the registry was empty.  Such entries carry exactly
	// MinStakeNAPR so that epoch-churn ordering is not skewed.  The first real
	// stake deposit for ANY pubkey demotes all remaining seeded entries to
	// ValidatorExited; a deposit for the same pubkey replaces the sentinel entirely.
	Seeded bool `json:"seeded,omitempty"`
	// StakeGeneration changes whenever collateral is deposited/top-upped.
	// StakeAuthNonce changes only after a canonical v2 withdrawal.
	StakeGeneration            uint64 `json:"stake_generation"`
	StakeAuthNonce             uint64 `json:"stake_auth_nonce"`
	StakeMigrationNonce        uint64 `json:"stake_migration_nonce,omitempty"`
	InactivityScore            uint64 `json:"inactivity_score,omitempty"`
	InactivityScoreEpoch       uint64 `json:"inactivity_score_epoch,omitempty"`
	InactivityPenaltyDueEpoch  uint64 `json:"inactivity_penalty_due_epoch,omitempty"`
	LastInactivityPenaltyEpoch uint64 `json:"last_inactivity_penalty_epoch,omitempty"`
	LastParticipationEpoch     uint64 `json:"last_participation_epoch,omitempty"`
	HasParticipationRecord     bool   `json:"has_participation_record,omitempty"`
	LastFinalizedHeight        uint64 `json:"last_finalized_height,omitempty"`
	HasFinalizedHeight         bool   `json:"has_finalized_height,omitempty"`
	// PenaltyCollateralUnlockHeight is the canonical height at which retained
	// owner-recoverable collateral from a forced penalty exit becomes spendable.
	// Zero means no penalty-exit hold is scheduled.
	PenaltyCollateralUnlockHeight uint64 `json:"penalty_collateral_unlock_height,omitempty"`
}

// APRStake returns the stake in whole APRO (for display).
func (e *ValidatorEntry) APRStake() float64 {
	return float64(e.StakeNAPR) / float64(BaseUnitsPerAPR)
}

// PendingUnbondingNAPR returns the total nAPRO currently in the partial unbonding queue.
func (e *ValidatorEntry) PendingUnbondingNAPR() uint64 {
	var total uint64
	for _, ub := range e.UnbondingQueue {
		total += ub.Amount
	}
	return total
}

// ─── Dynamic Stake Threshold ──────────────────────────────────────────────────

// DSTTargetUSD is the USD value a validator must stake after Phase 2 begins.
// Formula: minStakeNAPR = DSTTargetUSD / currentAPROPriceUSD * BaseUnitsPerAPR
// Before Phase 2 the static MinStakeNAPR constant takes precedence.
const DSTTargetUSD float64 = 10_000 // $10,000 per validator seat

// Phase2StartYear is the calendar year when DST becomes active (post-devfund).
const Phase2StartYear = 2031

// ─── ValidatorRegistry ────────────────────────────────────────────────────────

// ValidatorRegistry tracks all validator stakes and drives automatic set
// selection.  It is thread-safe and is updated as blocks are processed.
type ValidatorRegistry struct {
	mu                                 sync.RWMutex
	validators                         map[string]*ValidatorEntry // hex(pubkey) → entry
	dynamicMinNAPR                     uint64                     // 0 = use static MinStakeNAPR constant
	securityHardeningActivationHeight  uint64
	utxos                              *UTXOSet // required for C-1 UTXO-backed deposit check
	stakeWithdrawalGenesis             crypto.Hash32
	stakeWithdrawalActivation          uint64
	stakeCollateralMigrationGenesis    crypto.Hash32
	stakeCollateralMigrationActivation uint64
	stakeSlashSettlementGenesis        crypto.Hash32
	stakeSlashSettlementActivation     uint64
	validatorPenaltyV2ActivationHeight uint64
	stakeSlashSettlementV2Activation   uint64
	validatorPenaltyV2Genesis          crypto.Hash32
	slashProofVerifier                 func(proof SlashBlockProof, inclusionHeight uint64) (VerifiedSlashBlockProof, error)
	slashedEvents                      map[crypto.Hash32]*SlashedEventRecord
	insertedCollateralImages           []crypto.KeyImage // current block only
	stakeKeyImageActivation            uint64
	signatureFork                      atomic.Pointer[ValidatorAuthorityFork]
	signatureAdmissionHeight           atomic.Uint64
}

// ConfigureValidatorPenaltyV2 enables canonical participation accounting at a
// coordinated epoch boundary. Zero keeps the feature disabled.
func (r *ValidatorRegistry) ConfigureValidatorPenaltyV2(activation uint64) error {
	if r == nil {
		return fmt.Errorf("validator penalty v2: registry required")
	}
	if activation != 0 && activation%EpochLength != 0 {
		return fmt.Errorf("validator penalty v2: activation must be an epoch boundary")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.validatorPenaltyV2ActivationHeight != 0 && r.validatorPenaltyV2ActivationHeight != activation {
		return fmt.Errorf("validator penalty v2: activation already configured")
	}
	r.validatorPenaltyV2ActivationHeight = activation
	return nil
}

// ConfigureStakeSlashSettlementV2 gates monetary double-block penalties
// independently from participation accounting. It remains disabled at zero.
func (r *ValidatorRegistry) ConfigureStakeSlashSettlementV2(activation uint64) error {
	if activation == 0 || activation%EpochLength != 0 {
		return fmt.Errorf("stake slash settlement v2: activation must be a nonzero epoch boundary")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stakeCollateralMigrationActivation == 0 ||
		activation < r.stakeCollateralMigrationActivation {
		return fmt.Errorf("stake slash settlement v2: prior owner-authorized collateral migration required")
	}
	if r.stakeSlashSettlementV2Activation != 0 &&
		r.stakeSlashSettlementV2Activation != activation {
		return fmt.Errorf("stake slash settlement v2: conflicting activation height")
	}
	r.stakeSlashSettlementV2Activation = activation
	return nil
}

// ConfigureValidatorPenaltyV2Genesis binds monetary V2 settlement to the
// chain whose owner-authorized collateral migration is being tracked.
func (r *ValidatorRegistry) ConfigureValidatorPenaltyV2Genesis(genesis crypto.Hash32) error {
	if r == nil || genesis == (crypto.Hash32{}) {
		return fmt.Errorf("validator penalty v2: registry and genesis required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stakeCollateralMigrationGenesis != genesis {
		return fmt.Errorf("validator penalty v2: collateral migration genesis mismatch")
	}
	if r.validatorPenaltyV2Genesis != (crypto.Hash32{}) &&
		r.validatorPenaltyV2Genesis != genesis {
		return fmt.Errorf("validator penalty v2: conflicting genesis binding")
	}
	r.validatorPenaltyV2Genesis = genesis
	return nil
}

// ConfigureStakeWithdrawalV2 binds the registry to the quorum-attested LPoD
// lifecycle fork. Reconfiguration is forbidden after the first binding.
func (r *ValidatorRegistry) ConfigureStakeWithdrawalV2(genesis crypto.Hash32, activation uint64) error {
	if genesis == (crypto.Hash32{}) || activation == 0 {
		return fmt.Errorf("stake withdrawal v2: genesis and activation height required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stakeWithdrawalActivation != 0 &&
		(r.stakeWithdrawalActivation != activation || r.stakeWithdrawalGenesis != genesis) {
		return fmt.Errorf("stake withdrawal v2: conflicting activation binding")
	}
	r.stakeWithdrawalGenesis = genesis
	r.stakeWithdrawalActivation = activation
	return nil
}

// StakeWithdrawalV2Config returns the configured chain, activation height and enabled flag.
func (r *ValidatorRegistry) StakeWithdrawalV2Config() (crypto.Hash32, uint64, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.stakeWithdrawalGenesis, r.stakeWithdrawalActivation, r.stakeWithdrawalActivation != 0
}

// ConfigureStakeCollateralMigrationV1 binds owner-authorized collateral
// migration V1/V2 proofs to one chain and an explicit, disabled-by-default height.
func (r *ValidatorRegistry) ConfigureStakeCollateralMigrationV1(genesis crypto.Hash32, activation uint64) error {
	if genesis == (crypto.Hash32{}) || activation == 0 {
		return fmt.Errorf("stake collateral migration v1: genesis and activation height required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stakeWithdrawalActivation == 0 || r.stakeWithdrawalGenesis != genesis ||
		activation < r.stakeWithdrawalActivation {
		return fmt.Errorf("stake collateral migration v1: matching LPoD withdrawal binding and non-earlier activation required")
	}
	if r.stakeCollateralMigrationActivation != 0 &&
		(r.stakeCollateralMigrationActivation != activation || r.stakeCollateralMigrationGenesis != genesis) {
		return fmt.Errorf("stake collateral migration v1: conflicting activation binding")
	}
	r.stakeCollateralMigrationGenesis = genesis
	r.stakeCollateralMigrationActivation = activation
	return nil
}

// StakeCollateralMigrationV1Activation returns the local configured activation
// height for migration V1/V2; zero means migration authorizations remain disabled.
func (r *ValidatorRegistry) StakeCollateralMigrationV1Activation() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.stakeCollateralMigrationActivation
}

// ConfigureStakeKeyImageV4 binds the spent-collateral proof to an explicit
// consensus activation height. The same height must be configured on every
// validator before the fork.
func (r *ValidatorRegistry) ConfigureStakeKeyImageV4(activation uint64) error {
	if activation == 0 {
		return fmt.Errorf("stake key-image v4: activation height is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stakeKeyImageActivation != 0 && r.stakeKeyImageActivation != activation {
		return fmt.Errorf("stake key-image v4: conflicting activation height")
	}
	r.stakeKeyImageActivation = activation
	return nil
}

// StakeKeyImageV4Activation returns the configured activation height for v4 stake key images.
func (r *ValidatorRegistry) StakeKeyImageV4Activation() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.stakeKeyImageActivation
}

// NewValidatorRegistry creates an empty registry.
func NewValidatorRegistry() *ValidatorRegistry {
	return &ValidatorRegistry{
		validators:     make(map[string]*ValidatorEntry),
		dynamicMinNAPR: 0,
	}
}

// CollateralIndexComplete reports whether every replayed real stake deposit
// has an exact backing-outpoint record. Old snapshots and legacy deposits fail
// closed. This is not proof that aggregate/genesis stake has collateral or that
// any collateral can already be released.
func (r *ValidatorRegistry) CollateralIndexComplete() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, entry := range r.validators {
		if !entry.Seeded && !entry.StakeDepositIndexComplete {
			return false
		}
	}
	return true
}

// SetUTXOSet wires the UTXO set into the registry so ProcessStakeTx can verify
// and burn the depositor's UTXO.  Must be called before any blocks are processed.
func (r *ValidatorRegistry) SetUTXOSet(utxos *UTXOSet) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.utxos = utxos
}

// SetSecurityHardeningActivationHeight coordinates deterministic stake-tie
// breaking with the network's consensus hardening fork.
func (r *ValidatorRegistry) SetSecurityHardeningActivationHeight(height uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.securityHardeningActivationHeight = height
}

// UpdateMinStake recalculates the minimum stake from the current APRO market
// price (in USD).  Called by the oracle price-update path on each new price.
//
//	minStakeNAPR = ⌈DSTTargetUSD / priceUSD × BaseUnitsPerAPR⌉
//
// If priceUSD ≤ 0 the dynamic threshold is cleared and the static constant
// MinStakeNAPR is used instead (prevents division-by-zero and protects
// Phase 1 where price is not yet reliable).
//
// Thread-safe; can be called concurrently with block processing.
func (r *ValidatorRegistry) UpdateMinStake(priceUSD float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if priceUSD <= 0 {
		r.dynamicMinNAPR = 0
		return
	}
	napro := (DSTTargetUSD / priceUSD) * float64(BaseUnitsPerAPR)
	// Never go below 1 APRO (sanity floor for extremely high prices)
	if napro < float64(BaseUnitsPerAPR) {
		napro = float64(BaseUnitsPerAPR)
	}
	r.dynamicMinNAPR = uint64(napro + 0.5) // round to nearest nAPRO
}

// CurrentMinStake returns the effective minimum stake in nAPRO.
// Returns the static constant when no oracle price has been set yet.
func (r *ValidatorRegistry) CurrentMinStake() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.dynamicMinNAPR > 0 {
		return r.dynamicMinNAPR
	}
	return MinStakeNAPR
}

// InitFromGenesis pre-seeds genesis validators as Active, bypassing the queue.
// Called once when the node starts from genesis or after a full resync.
func (r *ValidatorRegistry) InitFromGenesis(pubs []crypto.ValidatorPubKey, genesisStake uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, pub := range pubs {
		key := pub.Hex()
		if _, exists := r.validators[key]; !exists {
			r.validators[key] = &ValidatorEntry{
				PubKey:                    pub,
				StakeNAPR:                 genesisStake,
				Status:                    ValidatorActive,
				ActivationEpoch:           0,
				StakeGeneration:           1,
				StakeDepositIndexComplete: true,
			}
		}
	}
}

// SeedFromObservedProducers inserts sentinel Active entries for block producers
// observed during a startup scan when the registry was otherwise empty.
//
// Each entry is tagged with Seeded=true and carries exactly MinStakeNAPR (not
// a multiple) so that epoch-churn ordering is not artificially skewed if real
// validators join later.  The sentinel entries are cleaned up automatically the
// first time applyDeposit processes any real stake deposit:
//   - A deposit for the same pubkey replaces the sentinel with real stake data.
//   - A deposit for any pubkey demotes all remaining seeded entries to
//     ValidatorExited so they no longer influence consensus selection.
//
// Idempotent: existing entries (seeded or real) are never overwritten.
func (r *ValidatorRegistry) SeedFromObservedProducers(pubs []crypto.ValidatorPubKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, pub := range pubs {
		key := pub.Hex()
		if _, exists := r.validators[key]; !exists {
			r.validators[key] = &ValidatorEntry{
				PubKey:                    pub,
				StakeNAPR:                 MinStakeNAPR,
				Status:                    ValidatorActive,
				ActivationEpoch:           0,
				Seeded:                    true,
				StakeGeneration:           1,
				StakeDepositIndexComplete: true,
			}
		}
	}
}

func (r *ValidatorRegistry) validateWithdrawalV2Locked(a StakeWithdrawalAuthorizationV2, height uint64) (*ValidatorEntry, error) {
	if r.stakeWithdrawalActivation == 0 || height < r.stakeWithdrawalActivation {
		return nil, fmt.Errorf("stake withdrawal v2: transaction before attested activation")
	}
	if a.Genesis != r.stakeWithdrawalGenesis {
		return nil, fmt.Errorf("stake withdrawal v2: wrong chain genesis")
	}
	if a.ExpiryHeight < height {
		return nil, fmt.Errorf("stake withdrawal v2: authorization expired at height %d", a.ExpiryHeight)
	}
	if a.ExpiryHeight-height > StakeWithdrawalMaxExpiryBlocks {
		return nil, fmt.Errorf("stake withdrawal v2: expiry exceeds %d-block authorization window", StakeWithdrawalMaxExpiryBlocks)
	}
	entry, ok := r.validators[a.PubKey.Hex()]
	if !ok || entry.Seeded {
		return nil, fmt.Errorf("stake withdrawal v2: validator is not authentically registered")
	}
	if entry.StakeAuthNonce == ^uint64(0) || a.Nonce != entry.StakeAuthNonce+1 || a.Generation != entry.StakeGeneration {
		return nil, fmt.Errorf("stake withdrawal v2: stale nonce or collateral generation")
	}
	wantRef := StakeReferenceV2(a.Genesis, a.PubKey, entry.StakeGeneration, entry.StakeNAPR)
	if a.StakeRef != wantRef {
		return nil, fmt.Errorf("stake withdrawal v2: current stake reference mismatch")
	}
	if !r.verifyValidatorSignature(a.PubKey, height, StakeWithdrawalSignMsgV2(a), a.Signature) {
		return nil, fmt.Errorf("stake withdrawal v2: invalid validator signature")
	}
	return entry, nil
}

func (r *ValidatorRegistry) applyWithdrawalV2Locked(a StakeWithdrawalAuthorizationV2, height uint64) error {
	entry, err := r.validateWithdrawalV2Locked(a, height)
	if err != nil {
		return err
	}
	switch a.Action {
	case StakeWithdraw:
		if a.Amount != 0 {
			return fmt.Errorf("stake withdrawal v2: full exit amount must be zero")
		}
		if err := r.applyWithdraw(a.PubKey.Hex(), height); err != nil {
			return err
		}
	case StakePartialWithdraw:
		if err := r.applyPartialWithdraw(a.PubKey.Hex(), a.Amount, height); err != nil {
			return err
		}
	default:
		return fmt.Errorf("stake withdrawal v2: invalid action")
	}
	entry.StakeAuthNonce = a.Nonce
	return nil
}

// ProcessStakeTx validates and applies a stake transaction to the registry.
// Called by the consensus engine for every StakeTx included in a block.
//
// Extra payload routing:
//   - 105 bytes (v1): StakeWithdraw / StakePartialWithdraw only.
//   - 173 bytes (v2): StakeDeposit with stealth (non-zero TxPubKey) UTXOs.
//     Rejects transparent/mint outputs (TxPubKey==zero) — use v3 instead.
//   - 237 bytes (v3): StakeDeposit with one-time-key ownership proof (F-049 fix).
//     Allows transparent/mint outputs; verifies depositor knows the spend key.
func (r *ValidatorRegistry) ProcessStakeTx(tx Transaction, height uint64) error {
	if tx.Version != TxVersionStake {
		return fmt.Errorf("registry: not a stake tx (version=%d)", tx.Version)
	}
	if IsStakeCollateralMigrationExtraV1(tx.Extra) {
		a, err := decodeStakeCollateralMigrationTransactionV1(tx)
		if err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.applyStakeCollateralMigrationV1Locked(a, height, false)
	}
	if IsStakeCollateralMigrationExtraV2(tx.Extra) {
		a, err := decodeStakeCollateralMigrationTransactionV2(tx)
		if err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.applyStakeCollateralMigrationV2Locked(a, height, false)
	}
	r.mu.RLock()
	keyImageActivation := r.stakeKeyImageActivation
	r.mu.RUnlock()

	switch len(tx.Extra) {

	// ── v1: withdraw / partial-withdraw ──────────────────────────────────────
	case StakePayloadSize:
		action, pub, amount, sig, err := DecodeStakeExtra(tx.Extra)
		if err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		if action == StakeDeposit {
			return fmt.Errorf("registry: StakeDeposit requires v2 payload (173 bytes) with UTXO burn proof — v1 deposits no longer accepted (C-1 fix)")
		}
		r.mu.RLock()
		legacyDisabled := r.stakeWithdrawalActivation != 0 && height >= r.stakeWithdrawalActivation
		r.mu.RUnlock()
		if legacyDisabled {
			return fmt.Errorf("registry: legacy stake withdrawal disabled after attested v2 activation")
		}
		msg := StakeSignMsg(action, pub, amount)
		if !r.verifyValidatorSignature(pub, height, msg, sig) {
			return fmt.Errorf("registry: invalid stake signature from %s", pub.ID())
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		key := pub.Hex()
		switch action {
		case StakeWithdraw:
			return r.applyWithdraw(key, height)
		case StakePartialWithdraw:
			return r.applyPartialWithdraw(key, amount, height)
		default:
			return fmt.Errorf("registry: unknown stake action %d in v1 payload", action)
		}

	case StakeWithdrawalPayloadSizeV2:
		a, err := DecodeStakeWithdrawalExtraV2(tx.Extra)
		if err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.applyWithdrawalV2Locked(a, height)

	// ── v2: UTXO-backed deposit (stealth outputs only) ────────────────────────
	case StakePayloadSizeV2:
		action, pub, amount, sig, burnTxHash, burnOutIdx, burnBlind, err := DecodeStakeExtraV2(tx.Extra)
		if err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		if keyImageActivation != 0 && height >= keyImageActivation {
			return fmt.Errorf("registry: v2 stake deposits disabled after key-image proof activation")
		}
		if action != StakeDeposit {
			return fmt.Errorf("registry: v2 payload (173 bytes) is only valid for StakeDeposit, got action=%d", action)
		}

		// Verify self-signature — binds the deposit to a specific burn UTXO,
		// preventing replay attacks with a different UTXO at the same amount.
		msg := StakeSignMsgV2(action, pub, amount, burnTxHash, burnOutIdx)
		if !r.verifyValidatorSignature(pub, height, msg, sig) {
			return fmt.Errorf("registry: invalid stake signature (v2) from %s", pub.ID())
		}

		// ── C-1 full fix: verify and burn the referenced UTXO ────────────────
		if r.utxos == nil {
			return fmt.Errorf("registry: UTXO set not wired — cannot verify deposit (C-1 check)")
		}
		burnUTXO := r.utxos.Get(burnTxHash, burnOutIdx)
		if burnUTXO == nil {
			return fmt.Errorf("registry: burn UTXO %x:%d not found in active set (C-1 check)",
				burnTxHash[:8], burnOutIdx)
		}
		// F-008 / F-049: transparent/mint outputs (TxPubKey==zero) have a
		// publicly-derivable blinding factor — any observer can pass the Commit
		// check below.  V2 therefore rejects such outputs.  Use V3 (237-byte
		// payload) which adds a one-time-key ownership proof.
		var zeroPoint crypto.Point32
		if burnUTXO.TxPubKey == zeroPoint {
			return fmt.Errorf("registry: transparent/mint outputs (TxPubKey==zero) require " +
				"v3 payload (237 bytes) with one-time-key ownership proof (F-049); " +
				"use EncodeStakeExtraV3 with StakeOwnershipSignMsg")
		}
		// Recompute Commit(amount, burnBlind) and require it to match the UTXO's
		// on-chain AmountCommit.  If it doesn't, the depositor does not own the
		// UTXO or has fabricated the amount (C-1 full check).
		expectedCommit, commitErr := crypto.Commit(amount, burnBlind)
		if commitErr != nil {
			return fmt.Errorf("registry: burn commitment computation failed: %w", commitErr)
		}
		if expectedCommit != burnUTXO.AmountCommit {
			return fmt.Errorf("registry: burn UTXO %x:%d AmountCommit mismatch — "+
				"claimed amount/blind does not open to the on-chain commitment (C-1 check)",
				burnTxHash[:8], burnOutIdx)
		}
		// Burn the UTXO: remove from active set and prevent re-use as ring decoy.
		if err := r.utxos.MarkStaked(burnTxHash, burnOutIdx); err != nil {
			return fmt.Errorf("registry: failed to burn stake UTXO: %w", err)
		}

		r.mu.Lock()
		defer r.mu.Unlock()
		return r.applyDepositWithCollateralLocked(pub.Hex(), pub, amount, height, StakeCollateralLot{
			TxHash: burnTxHash, OutputIndex: burnOutIdx, Amount: amount, Blind: burnBlind, DepositHeight: height,
		})

	// ── v3: UTXO-backed deposit with one-time-key ownership proof (F-049) ────
	case StakePayloadSizeV3:
		action, pub, amount, sig, burnTxHash, burnOutIdx, burnBlind, oneTimeSig, err := DecodeStakeExtraV3(tx.Extra)
		if err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		if keyImageActivation != 0 && height >= keyImageActivation {
			return fmt.Errorf("registry: v3 stake deposits disabled after key-image proof activation")
		}
		if action != StakeDeposit {
			return fmt.Errorf("registry: v3 payload (237 bytes) is only valid for StakeDeposit, got action=%d", action)
		}

		// Verify validator self-signature (same signing msg as v2).
		msg := StakeSignMsgV2(action, pub, amount, burnTxHash, burnOutIdx)
		if !r.verifyValidatorSignature(pub, height, msg, sig) {
			return fmt.Errorf("registry: invalid stake signature (v3) from %s", pub.ID())
		}

		// ── C-1: verify and burn the referenced UTXO ──────────────────────────
		if r.utxos == nil {
			return fmt.Errorf("registry: UTXO set not wired — cannot verify deposit (C-1 check)")
		}
		burnUTXO := r.utxos.Get(burnTxHash, burnOutIdx)
		if burnUTXO == nil {
			return fmt.Errorf("registry: burn UTXO %x:%d not found in active set (C-1 check)",
				burnTxHash[:8], burnOutIdx)
		}
		expectedCommit, commitErr := crypto.Commit(amount, burnBlind)
		if commitErr != nil {
			return fmt.Errorf("registry: burn commitment computation failed: %w", commitErr)
		}
		if expectedCommit != burnUTXO.AmountCommit {
			return fmt.Errorf("registry: burn UTXO %x:%d AmountCommit mismatch (C-1 check)",
				burnTxHash[:8], burnOutIdx)
		}

		// ── F-049: one-time-key ownership proof ───────────────────────────────
		// Verify that the depositor holds the spend private key for the UTXO.
		// They sign StakeOwnershipSignMsg(burnTxHash, burnOutIdx) with the
		// one-time private key (oneTimePriv = spendPriv + height for mints).
		// This proves ownership even when the blind is publicly derivable.
		ownershipMsg := StakeOwnershipSignMsg(burnTxHash, burnOutIdx)
		oneTimePub, oneTimeErr := crypto.ValidatorPubKeyFromBytes(burnUTXO.OneTimePub[:])
		if oneTimeErr != nil {
			return fmt.Errorf("registry: invalid burn UTXO one-time pub: %w", oneTimeErr)
		}
		if !oneTimePub.Verify(ownershipMsg, oneTimeSig) {
			return fmt.Errorf("registry: UTXO ownership proof failed (F-049): " +
				"one-time-key signature does not verify against burn UTXO OneTimePub — " +
				"depositor does not hold the spend private key for this UTXO")
		}

		// Burn the UTXO.
		if err := r.utxos.MarkStaked(burnTxHash, burnOutIdx); err != nil {
			return fmt.Errorf("registry: failed to burn stake UTXO: %w", err)
		}

		r.mu.Lock()
		defer r.mu.Unlock()
		return r.applyDepositWithCollateralLocked(pub.Hex(), pub, amount, height, StakeCollateralLot{
			TxHash: burnTxHash, OutputIndex: burnOutIdx, Amount: amount, Blind: burnBlind, DepositHeight: height,
		})

	case StakePayloadSizeV4:
		action, pub, amount, sig, burnTxHash, burnOutIdx, burnBlind, keyImage, proof, err := DecodeStakeExtraV4(tx.Extra)
		if err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		source, err := r.validateStakeDepositV4(height, keyImageActivation, action, pub, amount, sig,
			burnTxHash, burnOutIdx, burnBlind, keyImage, proof, true)
		if err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		if err := r.utxos.MarkStaked(burnTxHash, burnOutIdx); err != nil {
			return fmt.Errorf("registry: failed to burn stake UTXO: %w", err)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		lot, err := r.penaltyRecoverableLotLocked(StakeCollateralLot{
			TxHash: burnTxHash, OutputIndex: burnOutIdx, Amount: amount, Blind: burnBlind, DepositHeight: height,
			StakeKeyImage: keyImage,
		}, pub, source.OneTimePub, proof)
		if err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		return r.applyDepositWithCollateralLocked(pub.Hex(), pub, amount, height, lot)

	default:
		return fmt.Errorf("registry: invalid stake extra length %d", len(tx.Extra))
	}
}

// deepCopyValidators returns a deep copy of the validators map, including
// nested queue and collateral slices, for transactional rollback.
// Caller must hold r.mu.
func deepCopyValidators(src map[string]*ValidatorEntry) map[string]*ValidatorEntry {
	dst := make(map[string]*ValidatorEntry, len(src))
	for k, v := range src {
		dst[k] = cloneValidatorEntry(v)
	}
	return dst
}

func cloneValidatorEntry(entry *ValidatorEntry) *ValidatorEntry {
	if entry == nil {
		return nil
	}
	clone := *entry
	if entry.PubKey != nil {
		clone.PubKey = make(crypto.ValidatorPubKey, len(entry.PubKey))
		copy(clone.PubKey, entry.PubKey)
	}
	if entry.UnbondingQueue != nil {
		clone.UnbondingQueue = make([]UnbondingEntry, len(entry.UnbondingQueue))
		copy(clone.UnbondingQueue, entry.UnbondingQueue)
	}
	if entry.MaturedUnbondingQueue != nil {
		clone.MaturedUnbondingQueue = make([]UnbondingEntry, len(entry.MaturedUnbondingQueue))
		copy(clone.MaturedUnbondingQueue, entry.MaturedUnbondingQueue)
	}
	if entry.CollateralLots != nil {
		clone.CollateralLots = make([]StakeCollateralLot, len(entry.CollateralLots))
		copy(clone.CollateralLots, entry.CollateralLots)
	}
	return &clone
}

// applyOneTxLocked applies a single stake transaction to the registry and UTXO
// set.  It assumes r.mu is already held by the caller (Write lock).
// Returns the UTXOKey that was staked (v2 deposits only) or nil, plus any error.
// On error, the caller must rollback all previously applied changes.
func (r *ValidatorRegistry) applyOneTxLocked(tx Transaction, height uint64) (*UTXOKey, error) {
	if tx.Version != TxVersionStake {
		return nil, fmt.Errorf("not a stake tx (version=%d)", tx.Version)
	}
	if IsStakeCollateralMigrationExtraV1(tx.Extra) {
		a, err := decodeStakeCollateralMigrationTransactionV1(tx)
		if err != nil {
			return nil, err
		}
		return nil, r.applyStakeCollateralMigrationV1Locked(a, height, false)
	}
	if IsStakeCollateralMigrationExtraV2(tx.Extra) {
		a, err := decodeStakeCollateralMigrationTransactionV2(tx)
		if err != nil {
			return nil, err
		}
		return nil, r.applyStakeCollateralMigrationV2Locked(a, height, false)
	}
	switch len(tx.Extra) {

	case StakePayloadSize:
		action, pub, amount, sig, err := DecodeStakeExtra(tx.Extra)
		if err != nil {
			return nil, err
		}
		if action == StakeDeposit {
			return nil, fmt.Errorf("StakeDeposit requires v2 payload (C-1 fix)")
		}
		if r.stakeWithdrawalActivation != 0 && height >= r.stakeWithdrawalActivation {
			return nil, fmt.Errorf("legacy stake withdrawal disabled after attested v2 activation")
		}
		msg := StakeSignMsg(action, pub, amount)
		if !r.verifyValidatorSignature(pub, height, msg, sig) {
			return nil, fmt.Errorf("invalid stake signature from %s", pub.ID())
		}
		key := pub.Hex()
		switch action {
		case StakeWithdraw:
			return nil, r.applyWithdraw(key, height) // modifies r.validators (r.mu held)
		case StakePartialWithdraw:
			return nil, r.applyPartialWithdraw(key, amount, height) // ditto
		default:
			return nil, fmt.Errorf("unknown stake action %d", action)
		}

	case StakeWithdrawalPayloadSizeV2:
		a, err := DecodeStakeWithdrawalExtraV2(tx.Extra)
		if err != nil {
			return nil, err
		}
		return nil, r.applyWithdrawalV2Locked(a, height)

	case StakePayloadSizeV2:
		action, pub, amount, sig, burnTxHash, burnOutIdx, burnBlind, err := DecodeStakeExtraV2(tx.Extra)
		if err != nil {
			return nil, err
		}
		if r.stakeKeyImageActivation != 0 && height >= r.stakeKeyImageActivation {
			return nil, fmt.Errorf("v2 stake deposits disabled after key-image proof activation")
		}
		if action != StakeDeposit {
			return nil, fmt.Errorf("v2 payload only valid for StakeDeposit, got action=%d", action)
		}
		msg := StakeSignMsgV2(action, pub, amount, burnTxHash, burnOutIdx)
		if !r.verifyValidatorSignature(pub, height, msg, sig) {
			return nil, fmt.Errorf("invalid v2 stake signature from %s", pub.ID())
		}
		if r.utxos == nil {
			return nil, fmt.Errorf("UTXO set not wired (C-1 check)")
		}
		// UTXO access: r.utxos.Get acquires utxos.mu (RLock) independently.
		// Safe to call while r.mu (Write) is held — no inverse lock ordering exists.
		burnUTXO := r.utxos.Get(burnTxHash, burnOutIdx)
		if burnUTXO == nil {
			return nil, fmt.Errorf("burn UTXO %x:%d not found in active set", burnTxHash[:8], burnOutIdx)
		}
		// F-008/F-049: transparent/mint outputs require v3 with ownership proof.
		var zeroPoint crypto.Point32
		if burnUTXO.TxPubKey == zeroPoint {
			return nil, fmt.Errorf("transparent/mint outputs require v3 payload with ownership proof (F-049)")
		}
		expectedCommit, commitErr := crypto.Commit(amount, burnBlind)
		if commitErr != nil {
			return nil, fmt.Errorf("commitment computation failed: %w", commitErr)
		}
		if expectedCommit != burnUTXO.AmountCommit {
			return nil, fmt.Errorf("burn UTXO %x:%d AmountCommit mismatch (C-1)", burnTxHash[:8], burnOutIdx)
		}
		// Stake the UTXO (utxos.mu briefly acquired internally — safe).
		if err := r.utxos.MarkStaked(burnTxHash, burnOutIdx); err != nil {
			return nil, fmt.Errorf("MarkStaked: %w", err)
		}
		// Apply registry deposit (r.mu already held — use internal helper directly).
		key := pub.Hex()
		if applyErr := r.applyDepositWithCollateralLocked(key, pub, amount, height, StakeCollateralLot{
			TxHash: burnTxHash, OutputIndex: burnOutIdx, Amount: amount, Blind: burnBlind, DepositHeight: height,
		}); applyErr != nil {
			// MarkStaked succeeded but registry update failed — unmark the UTXO.
			r.utxos.UnmarkStaked(burnTxHash, burnOutIdx)
			return nil, applyErr
		}
		k := UTXOKey{TxHash: burnTxHash, OutputIndex: burnOutIdx}
		return &k, nil

	case StakePayloadSizeV3:
		action, pub, amount, sig, burnTxHash, burnOutIdx, burnBlind, oneTimeSig, err := DecodeStakeExtraV3(tx.Extra)
		if err != nil {
			return nil, err
		}
		if r.stakeKeyImageActivation != 0 && height >= r.stakeKeyImageActivation {
			return nil, fmt.Errorf("v3 stake deposits disabled after key-image proof activation")
		}
		if action != StakeDeposit {
			return nil, fmt.Errorf("v3 payload only valid for StakeDeposit, got action=%d", action)
		}
		msg := StakeSignMsgV2(action, pub, amount, burnTxHash, burnOutIdx)
		if !r.verifyValidatorSignature(pub, height, msg, sig) {
			return nil, fmt.Errorf("invalid v3 stake signature from %s", pub.ID())
		}
		if r.utxos == nil {
			return nil, fmt.Errorf("UTXO set not wired (C-1 check)")
		}
		burnUTXO := r.utxos.Get(burnTxHash, burnOutIdx)
		if burnUTXO == nil {
			return nil, fmt.Errorf("burn UTXO %x:%d not found in active set (C-1)", burnTxHash[:8], burnOutIdx)
		}
		expectedCommit, commitErr := crypto.Commit(amount, burnBlind)
		if commitErr != nil {
			return nil, fmt.Errorf("commitment computation failed: %w", commitErr)
		}
		if expectedCommit != burnUTXO.AmountCommit {
			return nil, fmt.Errorf("burn UTXO %x:%d AmountCommit mismatch (C-1)", burnTxHash[:8], burnOutIdx)
		}
		// F-049 ownership proof: one-time key signature.
		ownershipMsg := StakeOwnershipSignMsg(burnTxHash, burnOutIdx)
		oneTimePub, otErr := crypto.ValidatorPubKeyFromBytes(burnUTXO.OneTimePub[:])
		if otErr != nil {
			return nil, fmt.Errorf("invalid burn UTXO one-time pub: %w", otErr)
		}
		if !oneTimePub.Verify(ownershipMsg, oneTimeSig) {
			return nil, fmt.Errorf("UTXO ownership proof failed (F-049): one-time-key sig does not verify")
		}
		if err := r.utxos.MarkStaked(burnTxHash, burnOutIdx); err != nil {
			return nil, fmt.Errorf("MarkStaked: %w", err)
		}
		key := pub.Hex()
		if applyErr := r.applyDepositWithCollateralLocked(key, pub, amount, height, StakeCollateralLot{
			TxHash: burnTxHash, OutputIndex: burnOutIdx, Amount: amount, Blind: burnBlind, DepositHeight: height,
		}); applyErr != nil {
			r.utxos.UnmarkStaked(burnTxHash, burnOutIdx)
			return nil, applyErr
		}
		k := UTXOKey{TxHash: burnTxHash, OutputIndex: burnOutIdx}
		return &k, nil

	case StakePayloadSizeV4:
		action, pub, amount, sig, burnTxHash, burnOutIdx, burnBlind, keyImage, proof, err := DecodeStakeExtraV4(tx.Extra)
		if err != nil {
			return nil, err
		}
		source, err := r.validateStakeDepositV4(height, r.stakeKeyImageActivation, action, pub, amount, sig,
			burnTxHash, burnOutIdx, burnBlind, keyImage, proof, false)
		if err != nil {
			return nil, err
		}
		lot, err := r.penaltyRecoverableLotLocked(StakeCollateralLot{
			TxHash: burnTxHash, OutputIndex: burnOutIdx, Amount: amount, Blind: burnBlind, DepositHeight: height,
			StakeKeyImage: keyImage,
		}, pub, source.OneTimePub, proof)
		if err != nil {
			return nil, err
		}
		if err := r.utxos.MarkStaked(burnTxHash, burnOutIdx); err != nil {
			return nil, fmt.Errorf("MarkStaked: %w", err)
		}
		key := pub.Hex()
		if applyErr := r.applyDepositWithCollateralLocked(key, pub, amount, height, lot); applyErr != nil {
			r.utxos.UnmarkStaked(burnTxHash, burnOutIdx)
			return nil, applyErr
		}
		k := UTXOKey{TxHash: burnTxHash, OutputIndex: burnOutIdx}
		return &k, nil

	default:
		return nil, fmt.Errorf("invalid stake extra length %d", len(tx.Extra))
	}
}

// ApplyBlockStakeTxs atomically applies all stake transactions from a block to
// the registry and UTXO staking state.  It holds r.mu for the entire operation
// so that a concurrent oracle UpdateMinStake cannot alter the effective minimum
// between transactions.
//
// If any stake tx fails to apply, all previously applied changes within the block
// are rolled back (registry snapshot restored, staked UTXOs unmarked) before the
// error is returned.  The block must NOT be inserted into the chain on error.
//
// On success, a rollback function is returned for use if the subsequent
// chain.AddBlock call fails.  The caller MUST invoke rollback() if and only if
// chain insertion fails; invoking it after a successful AddBlock corrupts state.
func (r *ValidatorRegistry) ApplyBlockStakeTxs(txs []Transaction, height uint64) (rollback func(), err error) {
	if err := validateStakeSlashCorrelationBlockIsolation(txs); err != nil {
		return func() {}, err
	}
	if err := validateValidatorInactivityBlockIsolation(txs); err != nil {
		return func() {}, err
	}
	if r == nil {
		for i, tx := range txs {
			if tx.IsStakeSlashSettlementV2() || tx.IsValidatorInactivitySettlement() {
				return func() {}, fmt.Errorf("stake tx[%d]: validator penalty requires a registry", i)
			}
		}
		return func() {}, nil
	}
	hasStateTx := false
	for _, tx := range txs {
		if tx.IsStake() || tx.IsStakeSlashSettlement() ||
			tx.IsStakeSlashSettlementV2() || tx.IsValidatorInactivitySettlement() ||
			tx.IsFinalityParticipation() {
			hasStateTx = true
			break
		}
	}
	if !hasStateTx && !r.hasMaturedPenaltyCollateral(height) {
		return func() {}, nil
	}

	// Acquire registry write lock for entire apply: prevents oracle from changing
	// dynamicMinNAPR between transactions (atomicity with ValidateBlockStakeTxs).
	r.mu.Lock()
	defer r.mu.Unlock()

	// Snapshot registry state for rollback.
	snap := deepCopyValidators(r.validators)
	snapSlashed := deepCopySlashedEvents(r.slashedEvents)
	var stakedKeys []UTXOKey
	var slashConsumed []*UTXO
	r.insertedCollateralImages = nil
	unburn := func(images []crypto.KeyImage) {
		for _, image := range images {
			r.utxos.unmarkCollateralKeyImage(image)
		}
	}

	for _, tx := range txs {
		if tx.IsFinalityParticipation() {
			if txErr := r.applyFinalityParticipationLocked(tx, height); txErr != nil {
				r.validators = snap
				r.slashedEvents = snapSlashed
				for _, sk := range stakedKeys {
					r.utxos.UnmarkStaked(sk.TxHash, sk.OutputIndex)
				}
				for _, u := range slashConsumed {
					r.utxos.RestoreStakedFromSlash(u)
				}
				unburn(r.insertedCollateralImages)
				return func() {}, txErr
			}
			continue
		}
		if tx.IsStakeSlashSettlement() {
			consumed, txErr := r.applyStakeSlashSettlementLocked(tx, height, false)
			if txErr != nil {
				r.validators = snap
				r.slashedEvents = snapSlashed
				for _, sk := range stakedKeys {
					r.utxos.UnmarkStaked(sk.TxHash, sk.OutputIndex)
				}
				for _, u := range slashConsumed {
					r.utxos.RestoreStakedFromSlash(u)
				}
				unburn(r.insertedCollateralImages)
				return func() {}, txErr
			}
			slashConsumed = append(slashConsumed, consumed...)
			continue
		}
		if tx.IsStakeSlashSettlementV2() {
			consumed, replacementKeys, txErr := r.applyStakeSlashSettlementV2Locked(tx, height, false)
			if txErr != nil {
				r.validators = snap
				r.slashedEvents = snapSlashed
				for _, sk := range stakedKeys {
					r.utxos.UnmarkStaked(sk.TxHash, sk.OutputIndex)
				}
				for _, u := range slashConsumed {
					r.utxos.RestoreStakedFromSlash(u)
				}
				unburn(r.insertedCollateralImages)
				return func() {}, txErr
			}
			slashConsumed = append(slashConsumed, consumed...)
			stakedKeys = append(stakedKeys, replacementKeys...)
			continue
		}
		if tx.IsValidatorInactivitySettlement() {
			consumed, replacementKeys, txErr := r.applyValidatorInactivitySettlementLocked(tx, height)
			if txErr != nil {
				r.validators = snap
				r.slashedEvents = snapSlashed
				for _, sk := range stakedKeys {
					r.utxos.UnmarkStaked(sk.TxHash, sk.OutputIndex)
				}
				for _, u := range slashConsumed {
					r.utxos.RestoreStakedFromSlash(u)
				}
				unburn(r.insertedCollateralImages)
				return func() {}, txErr
			}
			slashConsumed = append(slashConsumed, consumed...)
			stakedKeys = append(stakedKeys, replacementKeys...)
			continue
		}
		if !tx.IsStake() {
			continue
		}
		k, txErr := r.applyOneTxLocked(tx, height)
		if txErr != nil {
			// Rollback: restore registry snapshot.
			r.validators = snap
			r.slashedEvents = snapSlashed
			// Rollback: unmark any UTXOs staked by earlier txs in this block.
			for _, sk := range stakedKeys {
				r.utxos.UnmarkStaked(sk.TxHash, sk.OutputIndex)
			}
			for _, u := range slashConsumed {
				r.utxos.RestoreStakedFromSlash(u)
			}
			unburn(r.insertedCollateralImages)
			return func() {}, txErr
		}
		if k != nil {
			stakedKeys = append(stakedKeys, *k)
		}
	}

	if err := completeZeroOrRequireInactivitySettlement(
		r.validators, r.slashedEvents, r.validatorPenaltyV2Genesis,
	); err != nil {
		r.validators = snap
		r.slashedEvents = snapSlashed
		for _, sk := range stakedKeys {
			r.utxos.UnmarkStaked(sk.TxHash, sk.OutputIndex)
		}
		for _, u := range slashConsumed {
			r.utxos.RestoreStakedFromSlash(u)
		}
		unburn(r.insertedCollateralImages)
		return func() {}, err
	}
	releasedPenaltyCollateral, releaseErr := r.releaseMaturedPenaltyCollateralLocked(height)
	if releaseErr != nil {
		r.validators = snap
		r.slashedEvents = snapSlashed
		for _, sk := range stakedKeys {
			r.utxos.UnmarkStaked(sk.TxHash, sk.OutputIndex)
		}
		for _, u := range slashConsumed {
			r.utxos.RestoreStakedFromSlash(u)
		}
		unburn(r.insertedCollateralImages)
		return func() {}, releaseErr
	}

	// Return a rollback closure for use if chain.AddBlock fails.
	// Captured snap and stakedKeys are final at this point.
	snapFinal := snap
	snapSlashedFinal := snapSlashed
	stakedFinal := stakedKeys
	slashConsumedFinal := slashConsumed
	imagesFinal := r.insertedCollateralImages
	releasedPenaltyFinal := releasedPenaltyCollateral
	r.insertedCollateralImages = nil
	rollback = func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.validators = snapFinal
		r.slashedEvents = snapSlashedFinal
		unburn(imagesFinal)
		for _, sk := range stakedFinal {
			r.utxos.UnmarkStaked(sk.TxHash, sk.OutputIndex)
		}
		for _, u := range slashConsumedFinal {
			r.utxos.RestoreStakedFromSlash(u)
		}
		for _, u := range releasedPenaltyFinal {
			r.utxos.MarkStakedKnown(u.TxHash, u.OutputIndex, u)
		}
	}
	return rollback, nil
}

// ValidateBlockStakeTxs performs an ordered, stateful dry-run of every stake
// transaction in the block BEFORE the block is added to the chain.  It:
//
//   - verifies each payload size, decode, and Ed25519 self-signature
//   - enforces the v1-deposit ban (C-1 fix)
//   - for v2 deposits: checks UTXO existence, commitment correctness, and
//     min/max amount against the live registry state + oracle-adjusted minimum
//   - detects duplicate burn UTXOs within the same block (two txs burning the
//     same UTXO would both pass independent checks but only the first is applied)
//   - simulates stateful registry changes in order so that later stake txs in the
//     block see the effect of earlier ones (top-ups, status changes, etc.)
//
// Returns a non-nil error naming the offending tx index if any check fails.
// The function returns an error before any state is mutated; the caller must
// reject the block outright.
func (r *ValidatorRegistry) ValidateBlockStakeTxs(txs []Transaction, height uint64) error {
	if err := validateStakeSlashCorrelationBlockIsolation(txs); err != nil {
		return err
	}
	if err := validateValidatorInactivityBlockIsolation(txs); err != nil {
		return err
	}
	if r == nil {
		for i, tx := range txs {
			if tx.IsStakeSlashSettlementV2() || tx.IsValidatorInactivitySettlement() {
				return fmt.Errorf("stake tx[%d]: validator penalty requires a registry", i)
			}
		}
		return nil
	}

	// Snapshot the effective minimum stake and current validator states under
	// the read lock, then release it before accessing the UTXO set.
	r.mu.RLock()
	effectiveMin := r.dynamicMinNAPR
	if effectiveMin == 0 {
		effectiveMin = MinStakeNAPR
	}
	penaltyActivation := r.stakeSlashSettlementV2Activation
	participationActivation := r.validatorPenaltyV2ActivationHeight
	penaltyGenesis := r.validatorPenaltyV2Genesis
	type shadowEntry struct {
		stakeNAPR      uint64
		status         ValidatorStatus
		generation     uint64
		nonce          uint64
		migrationNonce uint64
		seeded         bool
		indexComplete  bool
		collateralLots []StakeCollateralLot
	}
	snapshot := make(map[string]shadowEntry, len(r.validators))
	fullEntries := make(map[string]*ValidatorEntry, len(r.validators))
	for k, v := range r.validators {
		fullEntries[k] = cloneValidatorEntry(v)
		snapshot[k] = shadowEntry{
			stakeNAPR: v.StakeNAPR, status: v.Status, generation: v.StakeGeneration,
			nonce: v.StakeAuthNonce, migrationNonce: v.StakeMigrationNonce,
			seeded: v.Seeded, indexComplete: v.StakeDepositIndexComplete,
			collateralLots: append([]StakeCollateralLot(nil), v.CollateralLots...),
		}
	}
	withdrawalGenesis, withdrawalActivation := r.stakeWithdrawalGenesis, r.stakeWithdrawalActivation
	migrationGenesis, migrationActivation := r.stakeCollateralMigrationGenesis, r.stakeCollateralMigrationActivation
	slashSettlementGenesis, slashSettlementActivation := r.stakeSlashSettlementGenesis, r.stakeSlashSettlementActivation
	slashVerifier := r.slashProofVerifier
	slashedShadow := deepCopySlashedEvents(r.slashedEvents)
	keyImageActivation := r.stakeKeyImageActivation
	utxos := r.utxos
	r.mu.RUnlock()

	blockDeposits := make(map[string]int)
	checkPenaltyDeposit := func(i int, key string, held int, recoverable bool) error {
		if !r.penaltyDepositRulesActive(height) {
			return nil
		}
		if !recoverable {
			return fmt.Errorf("stake tx[%d]: deposits after penalty activation require the v4 recoverable format", i)
		}
		if held+blockDeposits[key] >= MaxPenaltyCollateralLots {
			return fmt.Errorf("stake tx[%d]: validator already holds %d collateral lots", i, MaxPenaltyCollateralLots)
		}
		blockDeposits[key]++
		return nil
	}

	hasPendingSlash := func(pubHex string) bool {
		for _, rec := range slashedShadow {
			if rec != nil && !rec.Completed && rec.ValidatorPub.Hex() == pubHex {
				return true
			}
		}
		return false
	}

	// Per-block reservation: burn UTXOs claimed by earlier txs in this block.
	type utxoKey struct {
		TxHash crypto.Hash32
		OutIdx uint32
	}
	reserved := make(map[utxoKey]int) // key → first tx index that reserved it
	reservedKeyImages := make(map[crypto.KeyImage]int)
	blockInputKeyImages := make(map[crypto.KeyImage]int)
	for txIdx, tx := range txs {
		if tx.IsStake() {
			continue
		}
		for _, input := range tx.Inputs {
			if canonical, err := crypto.CanonicalKeyImage(input.KeyImage); err == nil {
				blockInputKeyImages[canonical] = txIdx
			}
		}
	}

	for i, tx := range txs {
		if tx.IsFinalityParticipation() {
			receipt, err := DecodeFinalityParticipationReceipt(tx.Extra)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: invalid finality participation receipt: %w", i, err)
			}
			if participationActivation == 0 || height < participationActivation {
				return fmt.Errorf("stake tx[%d]: finality participation is not active", i)
			}
			if height == 0 || receipt.Height != height-1 {
				return fmt.Errorf("stake tx[%d]: participation receipt is not bound to block parent height", i)
			}
			for _, validator := range receipt.Committee {
				if _, known := snapshot[validator.Hex()]; !known {
					return fmt.Errorf("stake tx[%d]: participation committee validator is absent from registry", i)
				}
			}
			previewRegistry := &ValidatorRegistry{
				validators:                         fullEntries,
				validatorPenaltyV2ActivationHeight: participationActivation,
			}
			if err := previewRegistry.applyFinalityParticipationLocked(tx, height); err != nil {
				return fmt.Errorf("stake tx[%d]: participation accounting failed: %w", i, err)
			}
			continue
		}
		if tx.IsStakeSlashSettlement() {
			payload, err := decodeStakeSlashSettlementTransactionV1(tx)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: %w", i, err)
			}
			key := payload.ValidatorPub.Hex()
			se, known := snapshot[key]
			if !known {
				return fmt.Errorf("stake tx[%d]: validator not registered for slash settlement", i)
			}
			entry := &ValidatorEntry{
				PubKey: payload.ValidatorPub, StakeNAPR: se.stakeNAPR, Status: se.status,
				StakeGeneration: se.generation, StakeMigrationNonce: se.migrationNonce,
				Seeded: se.seeded, StakeDepositIndexComplete: se.indexComplete,
				CollateralLots: append([]StakeCollateralLot(nil), se.collateralLots...),
			}
			existing := slashedShadow[payload.EventID]
			if existing == nil && hasPendingSlash(key) {
				return fmt.Errorf("stake tx[%d]: another slash settlement is already pending for validator", i)
			}
			payload, _, err = r.validateStakeSlashSettlement(
				tx, height, entry, existing,
				slashSettlementGenesis, slashSettlementActivation, penaltyActivation,
				utxos, slashVerifier, false,
			)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: %w", i, err)
			}
			rec := existing
			if rec == nil {
				rec = &SlashedEventRecord{
					EventID: payload.EventID, Genesis: payload.Genesis,
					ValidatorPub:    append(crypto.ValidatorPubKey(nil), payload.ValidatorPub...),
					OffenseHeight:   payload.OffenseHeight,
					InclusionHeight: height,
					ExposureNAPR:    payload.ExposureNAPR,
					TotalBurnNAPR:   payload.TotalBurnNAPR,
					TotalBatches:    payload.BatchCount,
				}
				slashedShadow[payload.EventID] = rec
			}
			rec.SettledBurnNAPR += payload.BatchBurnNAPR
			rec.CompletedBatches++
			rec.SettledLots = append(rec.SettledLots, payload.SourceLots...)
			if rec.CompletedBatches == rec.TotalBatches {
				if rec.SettledBurnNAPR != rec.TotalBurnNAPR {
					return fmt.Errorf("stake tx[%d]: final slash burn mismatch", i)
				}
				rec.Completed = true
				settledSet := make(map[UTXOKey]struct{}, len(rec.SettledLots))
				for _, k := range rec.SettledLots {
					settledSet[k] = struct{}{}
				}
				remainingLots := make([]StakeCollateralLot, 0, len(se.collateralLots))
				for _, lot := range se.collateralLots {
					if _, settled := settledSet[UTXOKey{TxHash: lot.TxHash, OutputIndex: lot.OutputIndex}]; !settled {
						remainingLots = append(remainingLots, lot)
					}
				}
				se.collateralLots = remainingLots
				se.stakeNAPR = 0
				se.status = ValidatorExited
				snapshot[key] = se
			}
			continue
		}
		if tx.IsStakeSlashSettlementV2() {
			payload, err := decodeStakeSlashSettlementTransactionV2(tx)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: %w", i, err)
			}
			key := payload.ValidatorPub.Hex()
			se, known := snapshot[key]
			if !known {
				return fmt.Errorf("stake tx[%d]: validator not registered for V2 slash settlement", i)
			}
			existing := slashedShadow[payload.EventID]
			if existing == nil && hasPendingSlash(key) {
				return fmt.Errorf("stake tx[%d]: another slash settlement is already pending for validator", i)
			}
			payload, cuts, err := r.validateStakeSlashSettlementV2(
				tx, height, fullEntries[key], existing,
				penaltyGenesis, penaltyActivation, utxos, slashVerifier,
			)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: %w", i, err)
			}
			if payload.Stage == StakeSlashPenaltyStageCorrelation {
				sourceLots := existing.CorrelationSourceLots
				if len(sourceLots) == 0 {
					sourceLots = existing.ReplacementLots
				}
				replacements, _, err := slashSettlementV2ReplacementLots(
					tx, height, payload, cuts, sourceLots,
				)
				if err != nil {
					return fmt.Errorf("stake tx[%d]: %w", i, err)
				}
				rec := cloneSlashedEventRecord(existing)
				if rec.CorrelationTotalBatches == 0 {
					rec.CorrelationWindowStartHeight = payload.CorrelationWindowStartHeight
					rec.CorrelationWindowEndHeight = payload.CorrelationWindowEndHeight
					rec.TotalSlashedNAPR = payload.TotalSlashedNAPR
					rec.TotalActiveNAPR = payload.TotalActiveNAPR
					rec.CorrelationPenaltyNAPR = payload.CorrelationPenaltyNAPR
					rec.CorrelationTotalBatches = payload.BatchCount
					rec.CorrelationSourceLots = append([]StakeCollateralLot(nil), sourceLots...)
				}
				rec.CorrelationSettledBurnNAPR, err = checkedPenaltyAdd(
					rec.CorrelationSettledBurnNAPR, payload.BatchBurnNAPR,
				)
				if err != nil || rec.CorrelationCompletedBatches == ^uint32(0) {
					return fmt.Errorf("stake tx[%d]: correlation settlement progress overflow", i)
				}
				rec.CorrelationCompletedBatches++
				rec.CorrelationSettledLots = append(rec.CorrelationSettledLots, payload.SourceLots...)
				rec.CorrelationReplacementLots = append(rec.CorrelationReplacementLots, replacements...)
				if rec.CorrelationCompletedBatches == rec.CorrelationTotalBatches {
					if err := finalizeSlashCorrelationV2(fullEntries[key], rec); err != nil {
						return fmt.Errorf("stake tx[%d]: %w", i, err)
					}
					se.stakeNAPR = fullEntries[key].StakeNAPR
					se.collateralLots = append([]StakeCollateralLot(nil), fullEntries[key].CollateralLots...)
					snapshot[key] = se
				}
				slashedShadow[payload.EventID] = rec
				continue
			}
			originalLots := fullEntries[key].CollateralLots
			if existing != nil {
				originalLots = existing.OriginalLots
			}
			replacements, _, err := slashSettlementV2ReplacementLots(
				tx, height, payload, cuts, originalLots,
			)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: %w", i, err)
			}
			rec := existing
			if rec == nil {
				proofHash, hashErr := slashSettlementV2ProofHash(payload.SlashProof)
				if hashErr != nil {
					return fmt.Errorf("stake tx[%d]: %w", i, hashErr)
				}
				rec = &SlashedEventRecord{
					EventID:       payload.EventID,
					Genesis:       payload.Genesis,
					ValidatorPub:  append(crypto.ValidatorPubKey(nil), payload.ValidatorPub...),
					OffenseHeight: payload.OffenseHeight, InclusionHeight: height,
					ExposureNAPR: payload.ExposureNAPR, TotalBurnNAPR: payload.TotalBurnNAPR,
					TotalBatches: payload.BatchCount,
					OriginalLots: append([]StakeCollateralLot(nil), fullEntries[key].CollateralLots...),
					ProofHash:    proofHash,
					SlashProof: SlashBlockProof{
						First:  copySlashHeader(payload.SlashProof.First),
						Second: copySlashHeader(payload.SlashProof.Second),
					},
				}
			}
			rec.SettledBurnNAPR, err = checkedPenaltyAdd(rec.SettledBurnNAPR, payload.BatchBurnNAPR)
			if err != nil || rec.CompletedBatches == ^uint32(0) {
				return fmt.Errorf("stake tx[%d]: slash settlement progress overflow", i)
			}
			rec.CompletedBatches++
			rec.SettledLots = append(rec.SettledLots, payload.SourceLots...)
			rec.ReplacementLots = append(rec.ReplacementLots, replacements...)
			if rec.CompletedBatches == rec.TotalBatches {
				if err := finalizeSlashSettlementV2(fullEntries[key], rec, height); err != nil {
					return fmt.Errorf("stake tx[%d]: %w", i, err)
				}
				se.stakeNAPR = fullEntries[key].StakeNAPR
				se.status = fullEntries[key].Status
				se.collateralLots = append([]StakeCollateralLot(nil), fullEntries[key].CollateralLots...)
				snapshot[key] = se
			}
			slashedShadow[payload.EventID] = rec
			continue
		}
		if tx.IsValidatorInactivitySettlement() {
			payload, err := decodeValidatorInactivitySettlementTransaction(tx)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: %w", i, err)
			}
			key := payload.ValidatorPub.Hex()
			entry := fullEntries[key]
			existing := slashedShadow[payload.EventID]
			if existing == nil && hasPendingSlash(key) {
				return fmt.Errorf("stake tx[%d]: another penalty settlement is already pending", i)
			}
			payload, cuts, originalLots, err := r.validateValidatorInactivitySettlement(
				tx, height, entry, existing, utxos,
			)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: %w", i, err)
			}
			replacements, _, err := inactivityReplacementLots(tx, height, payload, cuts)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: %w", i, err)
			}
			record := cloneSlashedEventRecord(existing)
			if record == nil {
				record = &SlashedEventRecord{
					EventID: payload.EventID, Genesis: payload.Genesis,
					ValidatorPub:  append(crypto.ValidatorPubKey(nil), payload.ValidatorPub...),
					OffenseHeight: payload.EpochEndHeight, InclusionHeight: height,
					ExposureNAPR: payload.ExposureNAPR, TotalBurnNAPR: payload.PenaltyNAPR,
					TotalBatches: payload.BatchCount, InactivityPenalty: true,
					InactivityEpoch: payload.EpochEndHeight, InactivityScore: payload.Score,
					OriginalLots: append([]StakeCollateralLot(nil), originalLots...),
				}
			}
			record.SettledBurnNAPR, err = checkedPenaltyAdd(record.SettledBurnNAPR, payload.BatchBurnNAPR)
			if err != nil || record.CompletedBatches == ^uint32(0) {
				return fmt.Errorf("stake tx[%d]: inactivity settlement progress overflow", i)
			}
			record.CompletedBatches++
			record.SettledLots = append(record.SettledLots, payload.SourceLots...)
			record.ReplacementLots = append(record.ReplacementLots, replacements...)
			if record.CompletedBatches == record.TotalBatches {
				if err := finalizeValidatorInactivitySettlement(entry, record); err != nil {
					return fmt.Errorf("stake tx[%d]: %w", i, err)
				}
				se := snapshot[key]
				se.stakeNAPR = entry.StakeNAPR
				se.collateralLots = append([]StakeCollateralLot(nil), entry.CollateralLots...)
				snapshot[key] = se
			}
			slashedShadow[payload.EventID] = record
			continue
		}
		if !tx.IsStake() {
			continue
		}
		if tx.Version != TxVersionStake {
			return fmt.Errorf("stake tx[%d]: wrong version %d", i, tx.Version)
		}
		if IsStakeCollateralMigrationExtraV1(tx.Extra) {
			a, err := decodeStakeCollateralMigrationTransactionV1(tx)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: %w", i, err)
			}
			key := a.PubKey.Hex()
			if hasPendingSlash(key) {
				return fmt.Errorf("stake tx[%d]: migration blocked while slash settlement is pending", i)
			}
			se, known := snapshot[key]
			if !known || se.migrationNonce == ^uint64(0) {
				return fmt.Errorf("stake tx[%d]: validator missing or migration nonce exhausted", i)
			}
			entry := &ValidatorEntry{
				PubKey: a.PubKey, StakeNAPR: se.stakeNAPR, Status: se.status,
				StakeGeneration: se.generation, StakeMigrationNonce: se.migrationNonce,
				Seeded: se.seeded, StakeDepositIndexComplete: se.indexComplete,
				CollateralLots: append([]StakeCollateralLot(nil), se.collateralLots...),
			}
			indices, err := r.validateStakeCollateralMigrationV1(
				a, height, se.migrationNonce+1, entry, migrationGenesis, migrationActivation, utxos, false,
			)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: %w", i, err)
			}
			for _, lot := range a.Lots {
				canonical, err := crypto.CanonicalKeyImage(lot.OwnerKeyImage)
				if err != nil {
					return fmt.Errorf("stake tx[%d]: invalid owner key image: %w", i, err)
				}
				if _, spentHere := blockInputKeyImages[canonical]; spentHere {
					return fmt.Errorf("stake tx[%d]: collateral source is also spent in this block", i)
				}
			}
			markStakeCollateralMigrationV1(entry, a, indices, height)
			se.migrationNonce = a.Nonce
			se.collateralLots = entry.CollateralLots
			snapshot[key] = se
			continue
		}
		if IsStakeCollateralMigrationExtraV2(tx.Extra) {
			a, err := decodeStakeCollateralMigrationTransactionV2(tx)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: %w", i, err)
			}
			key := a.PubKey.Hex()
			if hasPendingSlash(key) {
				return fmt.Errorf("stake tx[%d]: v2 migration blocked while slash settlement is pending", i)
			}
			se, known := snapshot[key]
			if !known || se.migrationNonce == ^uint64(0) {
				return fmt.Errorf("stake tx[%d]: validator missing or migration nonce exhausted", i)
			}
			entry := &ValidatorEntry{
				PubKey: a.PubKey, StakeNAPR: se.stakeNAPR, Status: se.status,
				StakeGeneration: se.generation, StakeMigrationNonce: se.migrationNonce,
				Seeded: se.seeded, StakeDepositIndexComplete: se.indexComplete,
				CollateralLots: append([]StakeCollateralLot(nil), se.collateralLots...),
			}
			indices, err := r.validateStakeCollateralMigrationV2(
				a, height, se.migrationNonce+1, entry, migrationGenesis, migrationActivation, utxos, false,
			)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: %w", i, err)
			}
			for _, lot := range a.Lots {
				canonical, err := crypto.CanonicalKeyImage(lot.OwnerKeyImage)
				if err != nil {
					return fmt.Errorf("stake tx[%d]: invalid owner key image: %w", i, err)
				}
				if _, spentHere := blockInputKeyImages[canonical]; spentHere {
					return fmt.Errorf("stake tx[%d]: collateral source is also spent in this block", i)
				}
			}
			markStakeCollateralMigrationV2(entry, a, indices, height)
			se.migrationNonce = a.Nonce
			se.collateralLots = entry.CollateralLots
			snapshot[key] = se
			continue
		}

		switch len(tx.Extra) {

		// ── v1: withdraw / partial-withdraw ──────────────────────────────
		case StakePayloadSize:
			action, pub, amount, sig, err := DecodeStakeExtra(tx.Extra)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: decode: %w", i, err)
			}
			if action == StakeDeposit {
				return fmt.Errorf("stake tx[%d]: StakeDeposit requires v2 payload with UTXO proof (C-1 fix)", i)
			}
			if withdrawalActivation != 0 && height >= withdrawalActivation {
				return fmt.Errorf("stake tx[%d]: legacy withdrawal disabled after attested v2 activation", i)
			}
			msg := StakeSignMsg(action, pub, amount)
			if !r.verifyValidatorSignature(pub, height, msg, sig) {
				return fmt.Errorf("stake tx[%d]: invalid signature from %s", i, pub.ID())
			}
			key := pub.Hex()
			if hasPendingSlash(key) {
				return fmt.Errorf("stake tx[%d]: withdrawal blocked while slash settlement is pending", i)
			}
			se, known := snapshot[key]
			switch action {
			case StakeWithdraw:
				if !known {
					return fmt.Errorf("stake tx[%d]: validator %s not registered", i, pub.ID()[:8])
				}
				if se.status == ValidatorUnbonding || se.status == ValidatorExited {
					return fmt.Errorf("stake tx[%d]: validator already unbonding/exited", i)
				}
				se.status = ValidatorUnbonding
				snapshot[key] = se
			case StakePartialWithdraw:
				if !known {
					return fmt.Errorf("stake tx[%d]: validator %s not registered", i, pub.ID()[:8])
				}
				if se.status == ValidatorUnbonding || se.status == ValidatorExited {
					return fmt.Errorf("stake tx[%d]: validator is unbonding/exited; cannot partial withdraw", i)
				}
				if amount == 0 {
					return fmt.Errorf("stake tx[%d]: partial withdraw amount must be > 0", i)
				}
				if amount >= se.stakeNAPR {
					return fmt.Errorf("stake tx[%d]: withdrawal amount %d >= current stake %d", i, amount, se.stakeNAPR)
				}
				remaining := se.stakeNAPR - amount
				if remaining < effectiveMin {
					return fmt.Errorf("stake tx[%d]: remaining stake %.4f APRO < minimum %.4f APRO",
						i, float64(remaining)/float64(BaseUnitsPerAPR), float64(effectiveMin)/float64(BaseUnitsPerAPR))
				}
				se.stakeNAPR = remaining
				snapshot[key] = se
			default:
				return fmt.Errorf("stake tx[%d]: unknown action %d", i, action)
			}

		case StakeWithdrawalPayloadSizeV2:
			a, err := DecodeStakeWithdrawalExtraV2(tx.Extra)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: %w", i, err)
			}
			if withdrawalActivation == 0 || height < withdrawalActivation || a.Genesis != withdrawalGenesis ||
				a.ExpiryHeight < height || a.ExpiryHeight-height > StakeWithdrawalMaxExpiryBlocks ||
				!r.verifyValidatorSignature(a.PubKey, height, StakeWithdrawalSignMsgV2(a), a.Signature) {
				return fmt.Errorf("stake tx[%d]: invalid, expired, cross-chain, or pre-activation v2 withdrawal", i)
			}
			key := a.PubKey.Hex()
			if hasPendingSlash(key) {
				return fmt.Errorf("stake tx[%d]: v2 withdrawal blocked while slash settlement is pending", i)
			}
			se, known := snapshot[key]
			if !known || se.seeded || se.nonce == ^uint64(0) || a.Nonce != se.nonce+1 || a.Generation != se.generation ||
				a.StakeRef != StakeReferenceV2(a.Genesis, a.PubKey, se.generation, se.stakeNAPR) {
				return fmt.Errorf("stake tx[%d]: stale validator nonce, generation, or stake reference", i)
			}
			switch a.Action {
			case StakeWithdraw:
				if a.Amount != 0 || se.status == ValidatorUnbonding || se.status == ValidatorExited {
					return fmt.Errorf("stake tx[%d]: invalid full v2 withdrawal state or amount", i)
				}
				se.status = ValidatorUnbonding
			case StakePartialWithdraw:
				if a.Amount == 0 || a.Amount >= se.stakeNAPR || se.status == ValidatorUnbonding || se.status == ValidatorExited {
					return fmt.Errorf("stake tx[%d]: invalid partial v2 withdrawal", i)
				}
				remaining := se.stakeNAPR - a.Amount
				if remaining < effectiveMin {
					return fmt.Errorf("stake tx[%d]: partial v2 withdrawal leaves stake below minimum", i)
				}
				se.stakeNAPR = remaining
			}
			se.nonce = a.Nonce
			snapshot[key] = se

		// ── v2: UTXO-backed deposit (stealth outputs only) ───────────────
		case StakePayloadSizeV2:
			action, pub, amount, sig, burnTxHash, burnOutIdx, burnBlind, err := DecodeStakeExtraV2(tx.Extra)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: decode v2: %w", i, err)
			}
			if keyImageActivation != 0 && height >= keyImageActivation {
				return fmt.Errorf("stake tx[%d]: v2 deposits disabled after key-image proof activation", i)
			}
			if action != StakeDeposit {
				return fmt.Errorf("stake tx[%d]: v2 payload only valid for StakeDeposit, got action=%d", i, action)
			}
			msg := StakeSignMsgV2(action, pub, amount, burnTxHash, burnOutIdx)
			if !r.verifyValidatorSignature(pub, height, msg, sig) {
				return fmt.Errorf("stake tx[%d]: invalid v2 signature from %s", i, pub.ID())
			}
			// Within-block duplicate burn UTXO.
			uk := utxoKey{TxHash: burnTxHash, OutIdx: burnOutIdx}
			if firstIdx, dup := reserved[uk]; dup {
				return fmt.Errorf("stake tx[%d]: burn UTXO %x:%d already claimed by tx[%d] in this block",
					i, burnTxHash[:8], burnOutIdx, firstIdx)
			}
			// Cross-block UTXO existence and commitment check (C-1).
			if r.utxos == nil {
				return fmt.Errorf("stake tx[%d]: UTXO set not wired (C-1 check)", i)
			}
			burnUTXO := r.utxos.Get(burnTxHash, burnOutIdx)
			if burnUTXO == nil {
				return fmt.Errorf("stake tx[%d]: burn UTXO %x:%d not found in active set (C-1 check)",
					i, burnTxHash[:8], burnOutIdx)
			}
			// F-008/F-049: transparent/mint outputs require v3 with ownership proof.
			var zeroPoint crypto.Point32
			if burnUTXO.TxPubKey == zeroPoint {
				return fmt.Errorf("stake tx[%d]: transparent/mint outputs require v3 payload (237 bytes) "+
					"with one-time-key ownership proof (F-049)", i)
			}
			expectedCommit, commitErr := crypto.Commit(amount, burnBlind)
			if commitErr != nil {
				return fmt.Errorf("stake tx[%d]: commitment computation failed: %w", i, commitErr)
			}
			if expectedCommit != burnUTXO.AmountCommit {
				return fmt.Errorf("stake tx[%d]: burn UTXO %x:%d AmountCommit mismatch (C-1 check)",
					i, burnTxHash[:8], burnOutIdx)
			}
			// Stateful deposit checks — must exactly mirror applyDeposit ordering.
			// Minimum check applies to ALL deposits (new and top-up) before any
			// other stateful check, matching applyDeposit's unconditional gate.
			if amount < effectiveMin {
				return fmt.Errorf("stake tx[%d]: deposit %.4f APRO < minimum %.4f APRO",
					i, float64(amount)/float64(BaseUnitsPerAPR), float64(effectiveMin)/float64(BaseUnitsPerAPR))
			}
			if amount > MaxStakeNAPR {
				return fmt.Errorf("stake tx[%d]: deposit %.4f APRO exceeds cap %.4f APRO",
					i, float64(amount)/float64(BaseUnitsPerAPR), float64(MaxStakeNAPR)/float64(BaseUnitsPerAPR))
			}
			key := pub.Hex()
			if hasPendingSlash(key) {
				return fmt.Errorf("stake tx[%d]: deposit blocked while slash settlement is pending", i)
			}
			se, existing := snapshot[key]
			if err := checkPenaltyDeposit(i, key, len(se.collateralLots), false); err != nil {
				return err
			}
			if existing {
				switch se.status {
				case ValidatorUnbonding, ValidatorExited:
					return fmt.Errorf("stake tx[%d]: validator is unbonding/exited; cannot stake", i)
				default:
					if se.stakeNAPR > math.MaxUint64-amount {
						return fmt.Errorf("stake tx[%d]: stake top-up overflow", i)
					}
					if se.generation == ^uint64(0) {
						return fmt.Errorf("stake tx[%d]: collateral generation exhausted", i)
					}
					se.stakeNAPR += amount
					se.generation++
				}
			} else {
				se = shadowEntry{stakeNAPR: amount, status: ValidatorPending, generation: 1}
			}
			reserved[uk] = i
			snapshot[key] = se

		// ── v3: UTXO-backed deposit with one-time-key ownership proof (F-049) ─
		case StakePayloadSizeV3:
			action, pub, amount, sig, burnTxHash, burnOutIdx, burnBlind, oneTimeSig, err := DecodeStakeExtraV3(tx.Extra)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: decode v3: %w", i, err)
			}
			if keyImageActivation != 0 && height >= keyImageActivation {
				return fmt.Errorf("stake tx[%d]: v3 deposits disabled after key-image proof activation", i)
			}
			if action != StakeDeposit {
				return fmt.Errorf("stake tx[%d]: v3 payload only valid for StakeDeposit, got action=%d", i, action)
			}
			msg := StakeSignMsgV2(action, pub, amount, burnTxHash, burnOutIdx)
			if !r.verifyValidatorSignature(pub, height, msg, sig) {
				return fmt.Errorf("stake tx[%d]: invalid v3 signature from %s", i, pub.ID())
			}
			// Within-block duplicate burn UTXO.
			uk := utxoKey{TxHash: burnTxHash, OutIdx: burnOutIdx}
			if firstIdx, dup := reserved[uk]; dup {
				return fmt.Errorf("stake tx[%d]: burn UTXO %x:%d already claimed by tx[%d] in this block",
					i, burnTxHash[:8], burnOutIdx, firstIdx)
			}
			if r.utxos == nil {
				return fmt.Errorf("stake tx[%d]: UTXO set not wired (C-1 check)", i)
			}
			burnUTXO := r.utxos.Get(burnTxHash, burnOutIdx)
			if burnUTXO == nil {
				return fmt.Errorf("stake tx[%d]: burn UTXO %x:%d not found in active set (C-1 check)",
					i, burnTxHash[:8], burnOutIdx)
			}
			expectedCommit, commitErr := crypto.Commit(amount, burnBlind)
			if commitErr != nil {
				return fmt.Errorf("stake tx[%d]: commitment computation failed: %w", i, commitErr)
			}
			if expectedCommit != burnUTXO.AmountCommit {
				return fmt.Errorf("stake tx[%d]: burn UTXO %x:%d AmountCommit mismatch (C-1 check)",
					i, burnTxHash[:8], burnOutIdx)
			}
			// F-049: verify one-time-key ownership proof.
			ownershipMsg := StakeOwnershipSignMsg(burnTxHash, burnOutIdx)
			oneTimePub, otErr := crypto.ValidatorPubKeyFromBytes(burnUTXO.OneTimePub[:])
			if otErr != nil {
				return fmt.Errorf("stake tx[%d]: invalid burn UTXO one-time pub: %w", i, otErr)
			}
			if !oneTimePub.Verify(ownershipMsg, oneTimeSig) {
				return fmt.Errorf("stake tx[%d]: UTXO ownership proof failed (F-049): "+
					"one-time-key sig does not verify against UTXO OneTimePub", i)
			}
			// Stateful deposit checks.
			if amount < effectiveMin {
				return fmt.Errorf("stake tx[%d]: deposit %.4f APRO < minimum %.4f APRO",
					i, float64(amount)/float64(BaseUnitsPerAPR), float64(effectiveMin)/float64(BaseUnitsPerAPR))
			}
			if amount > MaxStakeNAPR {
				return fmt.Errorf("stake tx[%d]: deposit %.4f APRO exceeds cap %.4f APRO",
					i, float64(amount)/float64(BaseUnitsPerAPR), float64(MaxStakeNAPR)/float64(BaseUnitsPerAPR))
			}
			key := pub.Hex()
			if hasPendingSlash(key) {
				return fmt.Errorf("stake tx[%d]: deposit blocked while slash settlement is pending", i)
			}
			se, existing := snapshot[key]
			if err := checkPenaltyDeposit(i, key, len(se.collateralLots), false); err != nil {
				return err
			}
			if existing {
				switch se.status {
				case ValidatorUnbonding, ValidatorExited:
					return fmt.Errorf("stake tx[%d]: validator is unbonding/exited; cannot stake", i)
				default:
					if se.stakeNAPR > math.MaxUint64-amount {
						return fmt.Errorf("stake tx[%d]: stake top-up overflow", i)
					}
					if se.generation == ^uint64(0) {
						return fmt.Errorf("stake tx[%d]: collateral generation exhausted", i)
					}
					se.stakeNAPR += amount
					se.generation++
				}
			} else {
				se = shadowEntry{stakeNAPR: amount, status: ValidatorPending, generation: 1}
			}
			reserved[uk] = i
			snapshot[key] = se

		case StakePayloadSizeV4:
			action, pub, amount, sig, burnTxHash, burnOutIdx, burnBlind, keyImage, proof, err := DecodeStakeExtraV4(tx.Extra)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: decode v4: %w", i, err)
			}
			burnUTXO, err := r.validateStakeDepositV4(height, keyImageActivation, action, pub, amount, sig,
				burnTxHash, burnOutIdx, burnBlind, keyImage, proof, true)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: %w", i, err)
			}
			uk := utxoKey{TxHash: burnTxHash, OutIdx: burnOutIdx}
			if firstIdx, dup := reserved[uk]; dup {
				return fmt.Errorf("stake tx[%d]: burn UTXO %x:%d already claimed by tx[%d] in this block",
					i, burnTxHash[:8], burnOutIdx, firstIdx)
			}
			canonical, err := crypto.CanonicalKeyImage(keyImage)
			if err != nil {
				return fmt.Errorf("stake tx[%d]: invalid v4 key image: %w", i, err)
			}
			if inputIdx, dup := blockInputKeyImages[canonical]; dup {
				return fmt.Errorf("stake tx[%d]: collateral key image is also spent by tx[%d] in this block", i, inputIdx)
			}
			if firstIdx, dup := reservedKeyImages[canonical]; dup {
				return fmt.Errorf("stake tx[%d]: collateral key image already reserved by stake tx[%d]", i, firstIdx)
			}
			if burnUTXO == nil {
				return fmt.Errorf("stake tx[%d]: v4 collateral UTXO unavailable", i)
			}
			if amount < effectiveMin {
				return fmt.Errorf("stake tx[%d]: deposit %.4f APRO < minimum %.4f APRO",
					i, float64(amount)/float64(BaseUnitsPerAPR), float64(effectiveMin)/float64(BaseUnitsPerAPR))
			}
			if amount > MaxStakeNAPR {
				return fmt.Errorf("stake tx[%d]: deposit %.4f APRO exceeds cap %.4f APRO",
					i, float64(amount)/float64(BaseUnitsPerAPR), float64(MaxStakeNAPR)/float64(BaseUnitsPerAPR))
			}
			key := pub.Hex()
			if hasPendingSlash(key) {
				return fmt.Errorf("stake tx[%d]: deposit blocked while slash settlement is pending", i)
			}
			se, existing := snapshot[key]
			if err := checkPenaltyDeposit(i, key, len(se.collateralLots), true); err != nil {
				return err
			}
			if existing {
				switch se.status {
				case ValidatorUnbonding, ValidatorExited:
					return fmt.Errorf("stake tx[%d]: validator is unbonding/exited; cannot stake", i)
				default:
					if se.stakeNAPR > math.MaxUint64-amount {
						return fmt.Errorf("stake tx[%d]: stake top-up overflow", i)
					}
					if se.generation == ^uint64(0) {
						return fmt.Errorf("stake tx[%d]: collateral generation exhausted", i)
					}
					se.stakeNAPR += amount
					se.generation++
				}
			} else {
				se = shadowEntry{stakeNAPR: amount, status: ValidatorPending, generation: 1}
			}
			reserved[uk] = i
			reservedKeyImages[canonical] = i
			snapshot[key] = se

		default:
			return fmt.Errorf("stake tx[%d]: invalid extra length %d", i, len(tx.Extra))
		}
	}
	if err := completeZeroOrRequireInactivitySettlement(
		fullEntries, slashedShadow, penaltyGenesis,
	); err != nil {
		return fmt.Errorf("inactivity settlement completeness: %w", err)
	}
	return nil
}

func (r *ValidatorRegistry) applyFinalityParticipationLocked(tx Transaction, height uint64) error {
	if r.validatorPenaltyV2ActivationHeight == 0 || height < r.validatorPenaltyV2ActivationHeight {
		return fmt.Errorf("finality participation is not active")
	}
	receipt, err := DecodeFinalityParticipationReceipt(tx.Extra)
	if err != nil {
		return err
	}
	if height == 0 || receipt.Height != height-1 {
		return fmt.Errorf("participation receipt is not bound to block parent height")
	}
	epoch := receipt.Height / EpochLength
	for _, vote := range receipt.Votes {
		entry := r.validators[vote.Validator.Hex()]
		if entry == nil {
			return fmt.Errorf("participation vote validator is absent from registry")
		}
		entry.LastParticipationEpoch = epoch
		entry.HasParticipationRecord = true
	}
	if receipt.Finalized {
		for _, validator := range receipt.Committee {
			entry := r.validators[validator.Hex()]
			if entry == nil {
				return fmt.Errorf("finality committee validator is absent from registry")
			}
			if !entry.HasFinalizedHeight || receipt.Height > entry.LastFinalizedHeight {
				entry.LastFinalizedHeight = receipt.Height
				entry.HasFinalizedHeight = true
			}
		}
	}
	// The first receipt at the activation block describes the previous,
	// pre-activation epoch. Do not score it as a full observed epoch.
	if receipt.Height < r.validatorPenaltyV2ActivationHeight {
		return nil
	}
	if receipt.Height%EpochLength != EpochLength-1 {
		return nil
	}
	for _, validator := range receipt.Committee {
		entry := r.validators[validator.Hex()]
		if entry == nil {
			return fmt.Errorf("participation committee validator is absent from registry")
		}
		participated := entry.HasParticipationRecord && entry.LastParticipationEpoch == epoch
		entry.InactivityScoreEpoch = epoch
		if participated {
			entry.InactivityScore = UpdateValidatorInactivityScore(entry.InactivityScore, true)
			entry.InactivityPenaltyDueEpoch = 0
		} else {
			lastFinalized := r.validatorPenaltyV2ActivationHeight
			if entry.HasFinalizedHeight {
				lastFinalized = entry.LastFinalizedHeight
			}
			// A missed epoch does not raise inactivity while the chain is still
			// within the configured four-epoch finality grace period. Use a
			// subtraction after ordering the heights so this cannot overflow.
			if receipt.Height >= lastFinalized &&
				receipt.Height-lastFinalized > ValidatorInactivityLeakDelayEpochs*EpochLength {
				entry.InactivityScore = UpdateValidatorInactivityScore(entry.InactivityScore, false)
				entry.InactivityPenaltyDueEpoch = epoch
			} else {
				entry.InactivityPenaltyDueEpoch = 0
			}
		}
		entry.HasParticipationRecord = false
	}
	return nil
}

// ValidateStakeTx performs all pre-acceptance checks for a single stake
// transaction without applying any state changes.  Prefer ValidateBlockStakeTxs
// when validating multiple txs in one block (it also handles duplicate UTXOs
// and simulates stateful registry transitions in order).
//
// Checks performed:
//   - payload size and decode correctness
//   - Ed25519 self-signature (binds deposit to a specific UTXO)
//   - v1 StakeDeposit rejected (C-1 fix: v2/v3 required)
//   - UTXO existence in the active set (C-1)
//   - Pedersen commitment match: Commit(amount, blind) == UTXO.AmountCommit (C-1)
//   - For v3: one-time-key ownership proof verified (F-049 fix)
func (r *ValidatorRegistry) ValidateStakeTx(tx Transaction) error {
	height := r.signatureAdmissionHeight.Load()
	if IsStakeCollateralMigrationExtraV1(tx.Extra) {
		return r.ValidateBlockStakeTxs([]Transaction{tx}, height)
	}
	if IsStakeCollateralMigrationExtraV2(tx.Extra) {
		return r.ValidateBlockStakeTxs([]Transaction{tx}, height)
	}
	r.mu.RLock()
	keyImageActivation := r.stakeKeyImageActivation
	r.mu.RUnlock()
	if tx.Version != TxVersionStake {
		return fmt.Errorf("registry: not a stake tx (version=%d)", tx.Version)
	}
	switch len(tx.Extra) {

	case StakePayloadSize:
		action, pub, amount, sig, err := DecodeStakeExtra(tx.Extra)
		if err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		if action == StakeDeposit {
			return fmt.Errorf("registry: StakeDeposit requires v2 payload (173 bytes) with UTXO burn proof — v1 deposits no longer accepted (C-1 fix)")
		}
		msg := StakeSignMsg(action, pub, amount)
		if !r.verifyValidatorSignature(pub, height, msg, sig) {
			return fmt.Errorf("registry: invalid stake signature from %s", pub.ID())
		}
		return nil

	case StakeWithdrawalPayloadSizeV2:
		a, err := DecodeStakeWithdrawalExtraV2(tx.Extra)
		if err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		r.mu.RLock()
		genesis := r.stakeWithdrawalGenesis
		enabled := r.stakeWithdrawalActivation != 0
		r.mu.RUnlock()
		if !enabled || a.Genesis != genesis || !r.verifyValidatorSignature(a.PubKey, height, StakeWithdrawalSignMsgV2(a), a.Signature) {
			return fmt.Errorf("registry: invalid or unconfigured stake withdrawal v2 authorization")
		}
		return nil

	case StakePayloadSizeV2:
		action, pub, amount, sig, burnTxHash, burnOutIdx, burnBlind, err := DecodeStakeExtraV2(tx.Extra)
		if err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		if keyImageActivation != 0 && height >= keyImageActivation {
			return fmt.Errorf("registry: v2 stake deposits disabled after key-image proof activation")
		}
		if action != StakeDeposit {
			return fmt.Errorf("registry: v2 payload (173 bytes) is only valid for StakeDeposit, got action=%d", action)
		}
		msg := StakeSignMsgV2(action, pub, amount, burnTxHash, burnOutIdx)
		if !r.verifyValidatorSignature(pub, height, msg, sig) {
			return fmt.Errorf("registry: invalid stake signature (v2) from %s", pub.ID())
		}
		if r.utxos == nil {
			return fmt.Errorf("registry: UTXO set not wired — cannot verify deposit (C-1 check)")
		}
		burnUTXO := r.utxos.Get(burnTxHash, burnOutIdx)
		if burnUTXO == nil {
			return fmt.Errorf("registry: burn UTXO %x:%d not found in active set (C-1 check)",
				burnTxHash[:8], burnOutIdx)
		}
		// F-008/F-049: transparent outputs need ownership proof — use v3.
		var zeroPoint crypto.Point32
		if burnUTXO.TxPubKey == zeroPoint {
			return fmt.Errorf("registry: transparent/mint outputs require v3 payload (237 bytes) " +
				"with one-time-key ownership proof (F-049)")
		}
		expectedCommit, commitErr := crypto.Commit(amount, burnBlind)
		if commitErr != nil {
			return fmt.Errorf("registry: burn commitment computation failed: %w", commitErr)
		}
		if expectedCommit != burnUTXO.AmountCommit {
			return fmt.Errorf("registry: burn UTXO %x:%d AmountCommit mismatch — "+
				"claimed amount/blind does not open to the on-chain commitment (C-1 check)",
				burnTxHash[:8], burnOutIdx)
		}
		return nil

	case StakePayloadSizeV3:
		action, pub, amount, sig, burnTxHash, burnOutIdx, burnBlind, oneTimeSig, err := DecodeStakeExtraV3(tx.Extra)
		if err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		if keyImageActivation != 0 && height >= keyImageActivation {
			return fmt.Errorf("registry: v3 stake deposits disabled after key-image proof activation")
		}
		if action != StakeDeposit {
			return fmt.Errorf("registry: v3 payload (237 bytes) is only valid for StakeDeposit, got action=%d", action)
		}
		msg := StakeSignMsgV2(action, pub, amount, burnTxHash, burnOutIdx)
		if !r.verifyValidatorSignature(pub, height, msg, sig) {
			return fmt.Errorf("registry: invalid stake signature (v3) from %s", pub.ID())
		}
		if r.utxos == nil {
			return fmt.Errorf("registry: UTXO set not wired — cannot verify deposit (C-1 check)")
		}
		burnUTXO := r.utxos.Get(burnTxHash, burnOutIdx)
		if burnUTXO == nil {
			return fmt.Errorf("registry: burn UTXO %x:%d not found in active set (C-1 check)",
				burnTxHash[:8], burnOutIdx)
		}
		expectedCommit, commitErr := crypto.Commit(amount, burnBlind)
		if commitErr != nil {
			return fmt.Errorf("registry: burn commitment computation failed: %w", commitErr)
		}
		if expectedCommit != burnUTXO.AmountCommit {
			return fmt.Errorf("registry: burn UTXO %x:%d AmountCommit mismatch (C-1 check)",
				burnTxHash[:8], burnOutIdx)
		}
		// F-049: verify one-time-key ownership proof.
		ownershipMsg := StakeOwnershipSignMsg(burnTxHash, burnOutIdx)
		oneTimePub, otErr := crypto.ValidatorPubKeyFromBytes(burnUTXO.OneTimePub[:])
		if otErr != nil {
			return fmt.Errorf("registry: invalid burn UTXO one-time pub: %w", otErr)
		}
		if !oneTimePub.Verify(ownershipMsg, oneTimeSig) {
			return fmt.Errorf("registry: UTXO ownership proof failed (F-049): " +
				"one-time-key sig does not verify against UTXO OneTimePub")
		}
		return nil

	case StakePayloadSizeV4:
		action, pub, amount, sig, burnTxHash, burnOutIdx, burnBlind, keyImage, proof, err := DecodeStakeExtraV4(tx.Extra)
		if err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		if _, err := r.validateStakeDepositV4(height, keyImageActivation, action, pub, amount, sig,
			burnTxHash, burnOutIdx, burnBlind, keyImage, proof, true); err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		return nil

	default:
		return fmt.Errorf("registry: invalid stake extra length %d", len(tx.Extra))
	}
}

// ReplayBlockStakeTxs re-applies stake transactions from a previously committed
// block during node startup.  It restores both the ValidatorRegistry entries and
// the UTXOSet.stakedUTXOs map so that burned collateral cannot be reused as a
// ring decoy or re-staked after a restart.
//
// Key differences from ApplyBlockStakeTxs (the live apply path):
//   - Signature is still verified (store-integrity check).
//   - UTXO existence in the active set is NOT checked — the UTXO was already
//     removed from the active set in the previous run and is no longer present.
//   - Pedersen commitment is NOT re-verified against the active UTXO set for the
//     same reason; it was verified when the block was first accepted.
//   - MarkStakedKnown is called instead of MarkStaked — idempotent, does not
//     require the UTXO to be in the active set.
//   - No rollback function is returned — committed blocks are never rolled back.
//
// Must be called in block-height order during startup before any peer connections
// or API traffic are accepted, so the registry and staked-UTXO set are complete
// before the first incoming stake tx or ring tx arrives.
func (r *ValidatorRegistry) ReplayBlockStakeTxs(txs []Transaction, height uint64) error {
	if err := validateStakeSlashCorrelationBlockIsolation(txs); err != nil {
		return err
	}
	if err := validateValidatorInactivityBlockIsolation(txs); err != nil {
		return err
	}
	if r == nil {
		for i, tx := range txs {
			if tx.IsStakeSlashSettlementV2() || tx.IsValidatorInactivitySettlement() {
				return fmt.Errorf("replay stake tx[%d]: validator penalty requires a registry", i)
			}
		}
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, tx := range txs {
		if tx.IsFinalityParticipation() {
			if err := r.applyFinalityParticipationLocked(tx, height); err != nil {
				return fmt.Errorf("replay finality participation at height %d: %w", height, err)
			}
			continue
		}
		if tx.IsStakeSlashSettlement() {
			if _, err := r.applyStakeSlashSettlementLocked(tx, height, true); err != nil {
				return err
			}
			continue
		}
		if tx.IsStakeSlashSettlementV2() {
			if _, _, err := r.applyStakeSlashSettlementV2Locked(tx, height, true); err != nil {
				return err
			}
			continue
		}
		if tx.IsValidatorInactivitySettlement() {
			if _, _, err := r.applyValidatorInactivitySettlementLocked(tx, height); err != nil {
				return fmt.Errorf("replay inactivity settlement at height %d: %w", height, err)
			}
			continue
		}
		if !tx.IsStake() {
			continue
		}
		if err := r.replayOneTxLocked(tx, height); err != nil {
			return err
		}
	}
	if err := completeZeroOrRequireInactivitySettlement(
		r.validators, r.slashedEvents, r.validatorPenaltyV2Genesis,
	); err != nil {
		return fmt.Errorf("replay inactivity settlement completeness at height %d: %w", height, err)
	}
	if _, err := r.releaseMaturedPenaltyCollateralLocked(height); err != nil {
		return fmt.Errorf("replay penalty collateral release at height %d: %w", height, err)
	}
	return nil
}

// replayOneTxLocked applies one stake tx during startup replay.
// Assumes r.mu is held by the caller (Write lock).
func (r *ValidatorRegistry) replayOneTxLocked(tx Transaction, height uint64) error {
	if tx.Version != TxVersionStake {
		return nil // not a stake tx — nothing to do
	}
	if IsStakeCollateralMigrationExtraV1(tx.Extra) {
		a, err := decodeStakeCollateralMigrationTransactionV1(tx)
		if err != nil {
			return fmt.Errorf("replay: %w", err)
		}
		return r.applyStakeCollateralMigrationV1Locked(a, height, true)
	}
	if IsStakeCollateralMigrationExtraV2(tx.Extra) {
		a, err := decodeStakeCollateralMigrationTransactionV2(tx)
		if err != nil {
			return fmt.Errorf("replay: %w", err)
		}
		return r.applyStakeCollateralMigrationV2Locked(a, height, true)
	}
	switch len(tx.Extra) {

	case StakePayloadSize:
		action, pub, amount, sig, err := DecodeStakeExtra(tx.Extra)
		if err != nil {
			return fmt.Errorf("replay: %w", err)
		}
		if action == StakeDeposit && r.stakeKeyImageActivation != 0 && height >= r.stakeKeyImageActivation {
			return fmt.Errorf("replay: v1 stake deposit after key-image proof activation at height %d", height)
		}
		if r.stakeWithdrawalActivation != 0 && height >= r.stakeWithdrawalActivation &&
			(action == StakeWithdraw || action == StakePartialWithdraw) {
			return fmt.Errorf("replay: legacy withdrawal after attested v2 activation at height %d", height)
		}
		msg := StakeSignMsg(action, pub, amount)
		if !r.verifyValidatorSignature(pub, height, msg, sig) {
			return fmt.Errorf("replay: invalid stake sig from %s at height %d", pub.ID(), height)
		}
		key := pub.Hex()
		switch action {
		case StakeWithdraw:
			return r.applyWithdraw(key, height)
		case StakePartialWithdraw:
			return r.applyPartialWithdraw(key, amount, height)
		case StakeDeposit:
			// v1 deposits should not exist in a chain that enforces C-1, but handle
			// them gracefully for chains that predate the C-1 fix.
			return r.applyDeposit(key, pub, amount, height)
		default:
			return fmt.Errorf("replay: unknown stake action %d at height %d", action, height)
		}

	case StakeWithdrawalPayloadSizeV2:
		a, err := DecodeStakeWithdrawalExtraV2(tx.Extra)
		if err != nil {
			return fmt.Errorf("replay: %w", err)
		}
		if err := r.applyWithdrawalV2Locked(a, height); err != nil {
			return fmt.Errorf("replay: %w", err)
		}
		return nil

	case StakePayloadSizeV2:
		action, pub, amount, sig, burnTxHash, burnOutIdx, burnBlind, err := DecodeStakeExtraV2(tx.Extra)
		if err != nil {
			return fmt.Errorf("replay: %w", err)
		}
		if r.stakeKeyImageActivation != 0 && height >= r.stakeKeyImageActivation {
			return fmt.Errorf("replay: v2 stake deposit after key-image proof activation at height %d", height)
		}
		if action != StakeDeposit {
			return fmt.Errorf("replay: v2 payload with non-deposit action=%d at height %d", action, height)
		}
		msg := StakeSignMsgV2(action, pub, amount, burnTxHash, burnOutIdx)
		if !r.verifyValidatorSignature(pub, height, msg, sig) {
			return fmt.Errorf("replay: invalid v2 stake sig from %s at height %d", pub.ID(), height)
		}
		// Reconstruct the burn-UTXO descriptor from payload data so MarkStakedKnown
		// can restore it to the staked set.  The OneTimePub is set to zero — staked
		// UTXOs are never used as ring decoys, so byPubKey lookup is irrelevant.
		expectedCommit, _ := crypto.Commit(amount, burnBlind)
		burnUTXO := &UTXO{
			TxHash:       burnTxHash,
			OutputIndex:  burnOutIdx,
			AmountCommit: expectedCommit,
		}
		if r.utxos != nil {
			r.utxos.MarkStakedKnown(burnTxHash, burnOutIdx, burnUTXO)
		}
		key := pub.Hex()
		return r.applyDepositWithCollateralLocked(key, pub, amount, height, StakeCollateralLot{
			TxHash: burnTxHash, OutputIndex: burnOutIdx, Amount: amount, Blind: burnBlind, DepositHeight: height,
		})

	case StakePayloadSizeV3:
		// V3 replay: same as V2 — sig verified, UTXO existence NOT re-checked
		// (UTXO was consumed when the block was first applied), ownership proof
		// NOT re-verified (already verified at apply time).
		action, pub, amount, sig, burnTxHash, burnOutIdx, burnBlind, _, err := DecodeStakeExtraV3(tx.Extra)
		if err != nil {
			return fmt.Errorf("replay: %w", err)
		}
		if r.stakeKeyImageActivation != 0 && height >= r.stakeKeyImageActivation {
			return fmt.Errorf("replay: v3 stake deposit after key-image proof activation at height %d", height)
		}
		if action != StakeDeposit {
			return fmt.Errorf("replay: v3 payload with non-deposit action=%d at height %d", action, height)
		}
		msg := StakeSignMsgV2(action, pub, amount, burnTxHash, burnOutIdx)
		if !r.verifyValidatorSignature(pub, height, msg, sig) {
			return fmt.Errorf("replay: invalid v3 stake sig from %s at height %d", pub.ID(), height)
		}
		expectedCommit, _ := crypto.Commit(amount, burnBlind)
		burnUTXO := &UTXO{
			TxHash:       burnTxHash,
			OutputIndex:  burnOutIdx,
			AmountCommit: expectedCommit,
		}
		if r.utxos != nil {
			r.utxos.MarkStakedKnown(burnTxHash, burnOutIdx, burnUTXO)
		}
		key := pub.Hex()
		return r.applyDepositWithCollateralLocked(key, pub, amount, height, StakeCollateralLot{
			TxHash: burnTxHash, OutputIndex: burnOutIdx, Amount: amount, Blind: burnBlind, DepositHeight: height,
		})

	case StakePayloadSizeV4:
		action, pub, amount, sig, burnTxHash, burnOutIdx, burnBlind, keyImage, proof, err := DecodeStakeExtraV4(tx.Extra)
		if err != nil {
			return fmt.Errorf("replay: %w", err)
		}
		burnUTXO, err := r.validateStakeDepositV4(height, r.stakeKeyImageActivation, action, pub, amount, sig,
			burnTxHash, burnOutIdx, burnBlind, keyImage, proof, false)
		if err != nil {
			return fmt.Errorf("replay: %w", err)
		}
		lot, err := r.penaltyRecoverableLotLocked(StakeCollateralLot{
			TxHash: burnTxHash, OutputIndex: burnOutIdx, Amount: amount, Blind: burnBlind, DepositHeight: height,
			StakeKeyImage: keyImage,
		}, pub, burnUTXO.OneTimePub, proof)
		if err != nil {
			return fmt.Errorf("replay: %w", err)
		}
		if r.utxos != nil {
			r.utxos.MarkStakedKnown(burnTxHash, burnOutIdx, burnUTXO)
		}
		return r.applyDepositWithCollateralLocked(pub.Hex(), pub, amount, height, lot)

	default:
		return fmt.Errorf("replay: invalid stake extra length %d at height %d", len(tx.Extra), height)
	}
}

// demoteSeededLocked sets all seeded sentinel entries to ValidatorExited and
// clears their Seeded flag.  Called from applyDeposit after any real stake
// deposit is applied so that synthetic entries do not persist once real stake
// data exists.  Caller must hold r.mu (Write lock).
func (r *ValidatorRegistry) demoteSeededLocked() {
	for _, e := range r.validators {
		if e.Seeded {
			e.Status = ValidatorExited
			e.Seeded = false
		}
	}
}

// applyDeposit applies a legacy deposit without a proven backing outpoint.
// Such a replay makes the collateral index incomplete and blocks future
// collateral-settlement migrations from treating aggregate stake as funds.
func (r *ValidatorRegistry) applyDeposit(key string, pub crypto.ValidatorPubKey, amount, height uint64) error {
	if err := r.applyDepositRegistryState(key, pub, amount, height); err != nil {
		return err
	}
	r.validators[key].StakeDepositIndexComplete = false
	return nil
}

// applyDepositWithCollateralLocked records a deposit only after its backing
// UTXO has been validated and marked staked. Caller holds r.mu.
func (r *ValidatorRegistry) applyDepositWithCollateralLocked(
	key string,
	pub crypto.ValidatorPubKey,
	amount, height uint64,
	lot StakeCollateralLot,
) error {
	if lot.TxHash == (crypto.Hash32{}) || lot.Amount != amount || lot.DepositHeight != height {
		return fmt.Errorf("registry: invalid stake collateral lot")
	}
	existing, existed := r.validators[key]
	wasSeeded := existed && existing.Seeded
	if r.penaltyDepositRulesActive(height) {
		if lot.MigrationVersion != 2 {
			return fmt.Errorf("registry: deposits after penalty activation require the v4 recoverable format")
		}
		if existed && len(existing.CollateralLots) >= MaxPenaltyCollateralLots {
			return fmt.Errorf("registry: validator already holds %d collateral lots", MaxPenaltyCollateralLots)
		}
	}
	for _, entry := range r.validators {
		for _, prior := range entry.CollateralLots {
			if prior.TxHash == lot.TxHash && prior.OutputIndex == lot.OutputIndex {
				return fmt.Errorf("registry: stake collateral outpoint already indexed")
			}
		}
	}
	if err := r.applyDepositRegistryState(key, pub, amount, height); err != nil {
		return err
	}
	entry := r.validators[key]
	entry.CollateralLots = append(entry.CollateralLots, lot)
	if !existed || wasSeeded {
		entry.StakeDepositIndexComplete = true
	}
	return nil
}

func (r *ValidatorRegistry) applyDepositRegistryState(key string, pub crypto.ValidatorPubKey, amount, height uint64) error {
	if r.hasPendingSlashLocked(key) {
		return fmt.Errorf("validator %s deposit blocked while slash settlement is pending", key[:8])
	}
	// Use dynamic minimum stake (DST) if oracle price has been set, otherwise
	// fall back to the static MinStakeNAPR constant.
	effectiveMin := r.dynamicMinNAPR
	if effectiveMin == 0 {
		effectiveMin = MinStakeNAPR
	}
	if amount < effectiveMin {
		return fmt.Errorf("deposit too low: %.4f APRO < minimum %.4f APRO",
			float64(amount)/float64(BaseUnitsPerAPR),
			float64(effectiveMin)/float64(BaseUnitsPerAPR))
	}

	// C-3 / C-1 guard: cap stake amount to prevent uint64 overflow attacks.
	if amount > MaxStakeNAPR {
		return fmt.Errorf("deposit amount %.4f APRO exceeds per-validator cap %.4f APRO",
			float64(amount)/float64(BaseUnitsPerAPR),
			float64(MaxStakeNAPR)/float64(BaseUnitsPerAPR))
	}

	if existing, ok := r.validators[key]; ok {
		switch existing.Status {
		case ValidatorUnbonding, ValidatorExited:
			return fmt.Errorf("validator is unbonding/exited; wait %d blocks before re-staking",
				UnbondingBlocks)
		default:
			if existing.Seeded {
				// Replace sentinel with real stake data instead of topping up
				// the artificial seed amount.  Re-enters the activation queue
				// like any other new deposit.
				existing.StakeNAPR = amount
				existing.Status = ValidatorPending
				existing.ActivationEpoch = height/EpochLength + 1
				existing.Seeded = false
				existing.UnbondEndBlock = 0
				existing.UnbondingQueue = nil
				existing.CollateralLots = nil
				existing.StakeGeneration++
				if existing.StakeGeneration == 0 {
					existing.StakeGeneration = 1
				}
			} else {
				// Top-up: increase stake — checked addition prevents uint64 overflow.
				if existing.StakeNAPR > math.MaxUint64-amount {
					return fmt.Errorf("stake top-up overflow: current %.4f + deposit %.4f would exceed uint64",
						float64(existing.StakeNAPR)/float64(BaseUnitsPerAPR),
						float64(amount)/float64(BaseUnitsPerAPR))
				}
				if existing.StakeGeneration == ^uint64(0) {
					return fmt.Errorf("stake collateral generation exhausted")
				}
				existing.StakeNAPR += amount
				existing.StakeGeneration++
			}
			// Any real deposit (same pubkey) also clears remaining seeded sentinels.
			r.demoteSeededLocked()
			return nil
		}
	}

	epoch := height / EpochLength
	r.validators[key] = &ValidatorEntry{
		PubKey:          pub,
		StakeNAPR:       amount,
		Status:          ValidatorPending,
		ActivationEpoch: epoch + 1, // earliest: next epoch
		StakeGeneration: 1,
	}
	// Any real deposit (new pubkey) clears all remaining seeded sentinels.
	r.demoteSeededLocked()
	return nil
}

func (r *ValidatorRegistry) applyWithdraw(key string, height uint64) error {
	if r.hasPendingSlashLocked(key) {
		return fmt.Errorf("validator %s withdrawal blocked while slash settlement is pending", key[:8])
	}
	entry, ok := r.validators[key]
	if !ok {
		return fmt.Errorf("validator %s not registered", key[:8])
	}
	if entry.Status == ValidatorUnbonding || entry.Status == ValidatorExited {
		return fmt.Errorf("validator already unbonding or exited")
	}
	endBlock, err := checkedUnbondEndBlock(height, UnbondingBlocks)
	if err != nil {
		return fmt.Errorf("full withdrawal: %w", err)
	}
	entry.Status = ValidatorUnbonding
	entry.UnbondEndBlock = endBlock
	return nil
}

func checkedUnbondEndBlock(height, delay uint64) (uint64, error) {
	if height > math.MaxUint64-delay {
		return 0, fmt.Errorf("unbonding end height overflows uint64")
	}
	return height + delay, nil
}

// applyPartialWithdraw reduces the validator's stake by amount and queues it for
// release after PartialUnbondingBlocks.  The validator remains Active/Pending as
// long as the remaining stake satisfies the current minimum stake threshold.
func (r *ValidatorRegistry) applyPartialWithdraw(key string, amount, height uint64) error {
	if r.hasPendingSlashLocked(key) {
		return fmt.Errorf("validator %s partial withdrawal blocked while slash settlement is pending", key[:8])
	}
	entry, ok := r.validators[key]
	if !ok {
		return fmt.Errorf("validator %s not registered", key[:8])
	}
	if entry.Status == ValidatorUnbonding || entry.Status == ValidatorExited {
		return fmt.Errorf("validator is unbonding/exited; cannot partial withdraw")
	}
	if amount == 0 {
		return fmt.Errorf("partial withdraw amount must be > 0")
	}
	if amount >= entry.StakeNAPR {
		return fmt.Errorf("withdrawal amount %d >= current stake %d; use full StakeWithdraw instead",
			amount, entry.StakeNAPR)
	}

	remaining := entry.StakeNAPR - amount
	effectiveMin := r.dynamicMinNAPR
	if effectiveMin == 0 {
		effectiveMin = MinStakeNAPR
	}
	if remaining < effectiveMin {
		return fmt.Errorf("remaining stake %.4f APRO < minimum %.4f APRO; reduce withdrawal amount or use full exit",
			float64(remaining)/float64(BaseUnitsPerAPR),
			float64(effectiveMin)/float64(BaseUnitsPerAPR))
	}
	endBlock, err := checkedUnbondEndBlock(height, PartialUnbondingBlocks)
	if err != nil {
		return fmt.Errorf("partial withdrawal: %w", err)
	}

	entry.StakeNAPR = remaining
	entry.UnbondingQueue = append(entry.UnbondingQueue, UnbondingEntry{
		Amount:   amount,
		EndBlock: endBlock,
	})
	return nil
}

// UpdateEpoch is called at every epoch boundary (height % EpochLength == 0).
// It finalizes unbonding validators, activates the top-staked pending ones
// (up to ChurnLimit), and rebalances the active set to MaxValidators.
// Returns the new active validator set.
func (r *ValidatorRegistry) UpdateEpoch(height uint64) []crypto.ValidatorPubKey {
	r.mu.Lock()
	defer r.mu.Unlock()

	currentEpoch := height / EpochLength
	deterministicTies := r.securityHardeningActivationHeight > 0 &&
		height >= r.securityHardeningActivationHeight

	// 1. Mark fully-unbonded validators exited and retain matured partial
	// withdrawal claims separately. Their backing UTXOs remain staked until a
	// versioned settlement transition identifies the exact outputs to release.
	for _, e := range r.validators {
		if e.Status == ValidatorUnbonding && height >= e.UnbondEndBlock {
			e.Status = ValidatorExited
		}
		// Keep mature claims for audit and future exact-outpoint settlement, but
		// remove them from the live pending queue so they no longer count as
		// time-locked requests.
		if len(e.UnbondingQueue) > 0 {
			active := e.UnbondingQueue[:0]
			for _, ub := range e.UnbondingQueue {
				if height < ub.EndBlock {
					active = append(active, ub)
				} else {
					e.MaturedUnbondingQueue = append(e.MaturedUnbondingQueue, ub)
				}
			}
			e.UnbondingQueue = active
		}
	}

	// 2. Count active slots
	activeCount := 0
	for _, e := range r.validators {
		if e.Status == ValidatorActive {
			activeCount++
		}
	}

	// 3. Activate pending validators: top-staked, up to ChurnLimit
	if activeCount < MaxValidators {
		slots := MaxValidators - activeCount
		if slots > ChurnLimit {
			slots = ChurnLimit
		}
		pending := r.sortedPendingLocked(deterministicTies)
		activated := 0
		for _, e := range pending {
			if activated >= slots {
				break
			}
			if currentEpoch >= e.ActivationEpoch {
				e.Status = ValidatorActive
				activated++
			}
		}
	}

	// 4. Rebalance: demote lowest-stake active validators if > MaxValidators
	r.rebalanceLocked(deterministicTies)

	return r.activeSetLocked()
}

// rebalanceLocked demotes the lowest-stake active validators if over cap.
// Must be called with r.mu held for writing.
func (r *ValidatorRegistry) rebalanceLocked(deterministicTies bool) {
	active := make([]*ValidatorEntry, 0)
	for _, e := range r.validators {
		if e.Status == ValidatorActive {
			active = append(active, e)
		}
	}
	if len(active) <= MaxValidators {
		return
	}
	sort.Slice(active, func(i, j int) bool {
		if active[i].StakeNAPR != active[j].StakeNAPR {
			return active[i].StakeNAPR > active[j].StakeNAPR
		}
		if deterministicTies {
			return active[i].PubKey.Hex() < active[j].PubKey.Hex()
		}
		return false
	})
	for i := MaxValidators; i < len(active); i++ {
		active[i].Status = ValidatorPending
		active[i].ActivationEpoch++ // re-queue for next epoch
	}
}

// sortedPendingLocked returns pending entries sorted by stake descending.
// Must be called with r.mu held.
func (r *ValidatorRegistry) sortedPendingLocked(deterministicTies bool) []*ValidatorEntry {
	out := make([]*ValidatorEntry, 0)
	for _, e := range r.validators {
		if e.Status == ValidatorPending {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].StakeNAPR != out[j].StakeNAPR {
			return out[i].StakeNAPR > out[j].StakeNAPR
		}
		if deterministicTies {
			return out[i].PubKey.Hex() < out[j].PubKey.Hex()
		}
		return false
	})
	return out
}

// activeSetLocked returns sorted active validator pubkeys.
// Must be called with r.mu held.
func (r *ValidatorRegistry) activeSetLocked() []crypto.ValidatorPubKey {
	out := make([]crypto.ValidatorPubKey, 0)
	for _, e := range r.validators {
		if e.Status == ValidatorActive {
			out = append(out, e.PubKey)
		}
	}
	// Sort lexicographically for deterministic round-robin ordering
	sort.Slice(out, func(i, j int) bool {
		return out[i].Hex() < out[j].Hex()
	})
	return out
}

// ─── Read-only query methods ──────────────────────────────────────────────────

// GetActiveValidators returns the current active validator pubkeys (thread-safe).
func (r *ValidatorRegistry) GetActiveValidators() []crypto.ValidatorPubKey {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.activeSetLocked()
}

// IsActive returns true if the pubkey belongs to a currently active validator.
func (r *ValidatorRegistry) IsActive(pub crypto.ValidatorPubKey) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.validators[pub.Hex()]
	return ok && e.Status == ValidatorActive
}

// GetEntry returns a snapshot of a validator's entry, or false if not found.
func (r *ValidatorRegistry) GetEntry(pub crypto.ValidatorPubKey) (ValidatorEntry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.validators[pub.Hex()]
	if !ok {
		return ValidatorEntry{}, false
	}
	return *cloneValidatorEntry(e), true
}

// AllEntries returns a snapshot of all validator entries sorted by stake.
func (r *ValidatorRegistry) AllEntries() []ValidatorEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]ValidatorEntry, 0, len(r.validators))
	for _, e := range r.validators {
		out = append(out, *cloneValidatorEntry(e))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].StakeNAPR > out[j].StakeNAPR
	})
	return out
}

// Count returns (active, total) validator counts.
func (r *ValidatorRegistry) Count() (active, total int) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, e := range r.validators {
		total++
		if e.Status == ValidatorActive {
			active++
		}
	}
	return
}
