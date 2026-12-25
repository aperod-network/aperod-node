package core

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/aperod/aperod/crypto"
)

// Stake collateral migration V1 wire constants.
const (
	StakeCollateralMigrationActionV1      StakeAction = 4
	stakeCollateralMigrationMagic                     = "SCM1"
	StakeCollateralMigrationMaxLotsV1                 = 8
	stakeCollateralMigrationHeaderSize                = 95
	stakeCollateralMigrationLotSize                   = 236
	stakeCollateralMigrationSignatureSize             = 64
)

// StakeCollateralMigrationLotV1 binds one retained deposit to an owner-chosen
// recovery key. The DLEQ proof demonstrates control of the original one-time
// key and binds that consent to the exact chain, validator, lot and recovery
// keys. It does not itself spend or unlock the collateral.
type StakeCollateralMigrationLotV1 struct {
	TxHash             crypto.Hash32
	OutputIndex        uint32
	Amount             uint64
	Blind              crypto.BlindFactor
	RecoveryOneTimePub crypto.Point32
	OwnerKeyImage      crypto.KeyImage
	OwnerProof         crypto.KeyImageDLEQProof
}

// StakeCollateralMigrationAuthorizationV1 is an owner-authorized, validator-
// co-signed migration of exact retained collateral lots to one-time recovery
// keys. It
// is a registry authorization only; monetary settlement remains a separate
// consensus transition.
type StakeCollateralMigrationAuthorizationV1 struct {
	Genesis      crypto.Hash32
	PubKey       crypto.ValidatorPubKey
	Generation   uint64
	Nonce        uint64
	ExpiryHeight uint64
	Lots         []StakeCollateralMigrationLotV1
	Signature    []byte
}

// StakeCollateralMigrationOwnerContextV1 binds the owner's proof to all
// migration fields except the proof itself, including the requested recovery
// one-time key and exact collateral opening.
func StakeCollateralMigrationOwnerContextV1(
	a StakeCollateralMigrationAuthorizationV1,
	lot StakeCollateralMigrationLotV1,
) []byte {
	var generation, nonce, expiry, outIdx, amount [8]byte
	binary.BigEndian.PutUint64(generation[:], a.Generation)
	binary.BigEndian.PutUint64(nonce[:], a.Nonce)
	binary.BigEndian.PutUint64(expiry[:], a.ExpiryHeight)
	binary.BigEndian.PutUint32(outIdx[:4], lot.OutputIndex)
	binary.BigEndian.PutUint64(amount[:], lot.Amount)
	digest := crypto.HashBytes(
		[]byte("aperod/stake-collateral-migration/owner/v1"),
		a.Genesis[:], a.PubKey, generation[:], nonce[:], expiry[:],
		lot.TxHash[:], outIdx[:4], amount[:], lot.Blind[:],
		lot.RecoveryOneTimePub[:],
	)
	return append([]byte(nil), digest[:]...)
}

// StakeCollateralMigrationSignMsgV1 is the validator's canonical co-signing
// message. It covers every owner proof and every recovery key in canonical
// outpoint order.
func StakeCollateralMigrationSignMsgV1(a StakeCollateralMigrationAuthorizationV1) crypto.Hash32 {
	payload, err := encodeStakeCollateralMigrationV1(a, false)
	if err != nil {
		return crypto.Hash32{}
	}
	return crypto.HashBytes([]byte("aperod/stake-collateral-migration/validator/v1"), payload)
}

// EncodeStakeCollateralMigrationExtraV1 encodes a bounded migration authorization.
func EncodeStakeCollateralMigrationExtraV1(a StakeCollateralMigrationAuthorizationV1) ([]byte, error) {
	return encodeStakeCollateralMigrationV1(a, true)
}

func encodeStakeCollateralMigrationV1(a StakeCollateralMigrationAuthorizationV1, includeSignature bool) ([]byte, error) {
	if a.Genesis == (crypto.Hash32{}) || len(a.PubKey) != 32 ||
		a.Generation == 0 || a.Nonce == 0 || a.ExpiryHeight == 0 {
		return nil, fmt.Errorf("stake collateral migration v1: incomplete chain or authorization fields")
	}
	if len(a.Lots) == 0 || len(a.Lots) > StakeCollateralMigrationMaxLotsV1 {
		return nil, fmt.Errorf("stake collateral migration v1: lot count must be 1..%d", StakeCollateralMigrationMaxLotsV1)
	}
	if includeSignature && len(a.Signature) != stakeCollateralMigrationSignatureSize {
		return nil, fmt.Errorf("stake collateral migration v1: validator signature must be 64 bytes")
	}
	if _, err := crypto.ValidatorPubKeyFromBytes(a.PubKey); err != nil {
		return nil, fmt.Errorf("stake collateral migration v1: invalid validator key: %w", err)
	}

	total := stakeCollateralMigrationHeaderSize + len(a.Lots)*stakeCollateralMigrationLotSize
	if includeSignature {
		total += stakeCollateralMigrationSignatureSize
	}
	out := make([]byte, total)
	out[0] = byte(StakeCollateralMigrationActionV1)
	copy(out[1:5], stakeCollateralMigrationMagic)
	copy(out[5:37], a.Genesis[:])
	copy(out[37:69], a.PubKey)
	binary.BigEndian.PutUint64(out[69:77], a.Generation)
	binary.BigEndian.PutUint64(out[77:85], a.Nonce)
	binary.BigEndian.PutUint64(out[85:93], a.ExpiryHeight)
	binary.BigEndian.PutUint16(out[93:95], uint16(len(a.Lots))) // #nosec G115 -- len(a.Lots) bounded to 1..StakeCollateralMigrationMaxLotsV1 (8)

	offset := stakeCollateralMigrationHeaderSize
	var previous UTXOKey
	for i, lot := range a.Lots {
		key := UTXOKey{TxHash: lot.TxHash, OutputIndex: lot.OutputIndex}
		if lot.TxHash == (crypto.Hash32{}) || lot.Amount == 0 {
			return nil, fmt.Errorf("stake collateral migration v1: lot %d has empty outpoint or amount", i)
		}
		if i > 0 && !stakeMigrationOutpointLess(previous, key) {
			return nil, fmt.Errorf("stake collateral migration v1: outpoints must be unique and sorted")
		}
		if err := crypto.ValidateOutputPoints(lot.RecoveryOneTimePub, lot.RecoveryOneTimePub); err != nil {
			return nil, fmt.Errorf("stake collateral migration v1: invalid one-time recovery key for lot %d: %w", i, err)
		}
		binary.BigEndian.PutUint32(out[offset:offset+4], lot.OutputIndex)
		copy(out[offset+4:offset+36], lot.TxHash[:])
		binary.BigEndian.PutUint64(out[offset+36:offset+44], lot.Amount)
		copy(out[offset+44:offset+76], lot.Blind[:])
		copy(out[offset+76:offset+108], lot.RecoveryOneTimePub[:])
		copy(out[offset+108:offset+140], lot.OwnerKeyImage[:])
		copy(out[offset+140:offset+172], lot.OwnerProof.CommitmentG[:])
		copy(out[offset+172:offset+204], lot.OwnerProof.CommitmentHp[:])
		copy(out[offset+204:offset+236], lot.OwnerProof.Response[:])
		offset += stakeCollateralMigrationLotSize
		previous = key
	}
	if includeSignature {
		copy(out[offset:], a.Signature)
	}
	return out, nil
}

// DecodeStakeCollateralMigrationExtraV1 parses the canonical migration payload.
func DecodeStakeCollateralMigrationExtraV1(extra []byte) (StakeCollateralMigrationAuthorizationV1, error) {
	var a StakeCollateralMigrationAuthorizationV1
	if len(extra) < stakeCollateralMigrationHeaderSize+stakeCollateralMigrationSignatureSize ||
		extra[0] != byte(StakeCollateralMigrationActionV1) ||
		string(extra[1:5]) != stakeCollateralMigrationMagic {
		return a, fmt.Errorf("stake collateral migration v1: invalid prefix or truncated payload")
	}
	copy(a.Genesis[:], extra[5:37])
	a.PubKey = append(crypto.ValidatorPubKey(nil), extra[37:69]...)
	a.Generation = binary.BigEndian.Uint64(extra[69:77])
	a.Nonce = binary.BigEndian.Uint64(extra[77:85])
	a.ExpiryHeight = binary.BigEndian.Uint64(extra[85:93])
	count := int(binary.BigEndian.Uint16(extra[93:95]))
	if count == 0 || count > StakeCollateralMigrationMaxLotsV1 {
		return StakeCollateralMigrationAuthorizationV1{}, fmt.Errorf("stake collateral migration v1: invalid lot count %d", count)
	}
	expected := stakeCollateralMigrationHeaderSize + count*stakeCollateralMigrationLotSize + stakeCollateralMigrationSignatureSize
	if len(extra) != expected {
		return StakeCollateralMigrationAuthorizationV1{}, fmt.Errorf("stake collateral migration v1: expected %d bytes, got %d", expected, len(extra))
	}
	a.Lots = make([]StakeCollateralMigrationLotV1, count)
	offset := stakeCollateralMigrationHeaderSize
	for i := range a.Lots {
		lot := &a.Lots[i]
		lot.OutputIndex = binary.BigEndian.Uint32(extra[offset : offset+4])
		copy(lot.TxHash[:], extra[offset+4:offset+36])
		lot.Amount = binary.BigEndian.Uint64(extra[offset+36 : offset+44])
		copy(lot.Blind[:], extra[offset+44:offset+76])
		copy(lot.RecoveryOneTimePub[:], extra[offset+76:offset+108])
		copy(lot.OwnerKeyImage[:], extra[offset+108:offset+140])
		copy(lot.OwnerProof.CommitmentG[:], extra[offset+140:offset+172])
		copy(lot.OwnerProof.CommitmentHp[:], extra[offset+172:offset+204])
		copy(lot.OwnerProof.Response[:], extra[offset+204:offset+236])
		offset += stakeCollateralMigrationLotSize
	}
	a.Signature = append([]byte(nil), extra[offset:]...)
	canonical, err := encodeStakeCollateralMigrationV1(a, true)
	if err != nil {
		return StakeCollateralMigrationAuthorizationV1{}, err
	}
	if !bytes.Equal(canonical, extra) {
		return StakeCollateralMigrationAuthorizationV1{}, fmt.Errorf("stake collateral migration v1: non-canonical encoding")
	}
	return a, nil
}

func stakeMigrationOutpointLess(a, b UTXOKey) bool {
	if cmp := bytes.Compare(a.TxHash[:], b.TxHash[:]); cmp != 0 {
		return cmp < 0
	}
	return a.OutputIndex < b.OutputIndex
}

func (r *ValidatorRegistry) validateStakeCollateralMigrationV1(
	a StakeCollateralMigrationAuthorizationV1,
	height, expectedNonce uint64,
	entry *ValidatorEntry,
	genesis crypto.Hash32,
	activation uint64,
	utxos *UTXOSet,
	replay bool,
) ([]int, error) {
	if activation == 0 || height < activation || a.Genesis != genesis {
		return nil, fmt.Errorf("stake collateral migration v1: not configured, pre-activation, or cross-chain")
	}
	if a.ExpiryHeight < height || a.ExpiryHeight-height > StakeWithdrawalMaxExpiryBlocks {
		return nil, fmt.Errorf("stake collateral migration v1: expired or excessive expiry")
	}
	if entry == nil || entry.Seeded || !entry.StakeDepositIndexComplete ||
		entry.Status < ValidatorPending || entry.Status > ValidatorUnbonding {
		return nil, fmt.Errorf("stake collateral migration v1: complete non-synthetic collateral registry required")
	}
	if !bytes.Equal(entry.PubKey, a.PubKey) || a.Generation != entry.StakeGeneration ||
		expectedNonce == 0 || a.Nonce != expectedNonce {
		return nil, fmt.Errorf("stake collateral migration v1: stale validator identity, generation, or nonce")
	}
	if !r.verifyValidatorSignature(a.PubKey, height, StakeCollateralMigrationSignMsgV1(a), a.Signature) {
		return nil, fmt.Errorf("stake collateral migration v1: invalid validator co-signature")
	}
	if utxos == nil {
		return nil, fmt.Errorf("stake collateral migration v1: UTXO set unavailable")
	}

	indices := make([]int, len(a.Lots))
	seenImages := make(map[crypto.KeyImage]struct{}, len(a.Lots))
	for i, requested := range a.Lots {
		found := -1
		for j := range entry.CollateralLots {
			lot := entry.CollateralLots[j]
			if lot.TxHash == requested.TxHash && lot.OutputIndex == requested.OutputIndex {
				found = j
				break
			}
		}
		if found < 0 {
			return nil, fmt.Errorf("stake collateral migration v1: outpoint is not registered collateral")
		}
		lot := entry.CollateralLots[found]
		if lot.MigrationVersion != 0 || lot.Amount != requested.Amount || lot.Blind != requested.Blind {
			return nil, fmt.Errorf("stake collateral migration v1: lot is already migrated or opening differs")
		}
		utxo := utxos.GetStaked(requested.TxHash, requested.OutputIndex)
		if utxo == nil || utxo.TxHash != requested.TxHash || utxo.OutputIndex != requested.OutputIndex {
			return nil, fmt.Errorf("stake collateral migration v1: original UTXO is not retained as staked")
		}
		expectedCommit, err := crypto.Commit(requested.Amount, requested.Blind)
		if err != nil || expectedCommit != utxo.AmountCommit {
			return nil, fmt.Errorf("stake collateral migration v1: collateral opening does not match retained UTXO")
		}
		if err := crypto.VerifyKeyImageProof(
			utxo.OneTimePub, requested.OwnerKeyImage,
			StakeCollateralMigrationOwnerContextV1(a, requested), requested.OwnerProof,
		); err != nil {
			return nil, fmt.Errorf("stake collateral migration v1: owner authorization proof failed: %w", err)
		}
		for _, prior := range entry.CollateralLots {
			if prior.MigrationVersion != 0 && prior.OwnerKeyImage == requested.OwnerKeyImage {
				return nil, fmt.Errorf("stake collateral migration v1: owner key image already authorizes another lot")
			}
		}
		if _, duplicate := seenImages[requested.OwnerKeyImage]; duplicate {
			return nil, fmt.Errorf("stake collateral migration v1: duplicate owner key image")
		}
		seenImages[requested.OwnerKeyImage] = struct{}{}
		spent, err := utxos.HasSpentKeyImage(requested.OwnerKeyImage)
		if err != nil {
			return nil, fmt.Errorf("stake collateral migration v1: spentness lookup failed: %w", err)
		}
		// A committed migration already spent its own image.
		if spent && !replay && lot.StakeKeyImage != requested.OwnerKeyImage {
			return nil, fmt.Errorf("stake collateral migration v1: owner key image is already spent")
		}
		indices[i] = found
	}
	return indices, nil
}

func (r *ValidatorRegistry) applyStakeCollateralMigrationV1Locked(
	a StakeCollateralMigrationAuthorizationV1,
	height uint64,
	replay bool,
) error {
	if r.hasPendingSlashLocked(a.PubKey.Hex()) {
		return fmt.Errorf("stake collateral migration v1: blocked while slash settlement is pending")
	}
	entry := r.validators[a.PubKey.Hex()]
	if entry == nil || entry.StakeMigrationNonce == ^uint64(0) {
		return fmt.Errorf("stake collateral migration v1: validator missing or migration nonce exhausted")
	}
	indices, err := r.validateStakeCollateralMigrationV1(a, height, entry.StakeMigrationNonce+1,
		entry, r.stakeCollateralMigrationGenesis, r.stakeCollateralMigrationActivation, r.utxos, replay)
	if err != nil {
		return err
	}
	images := make([]crypto.KeyImage, 0, len(a.Lots))
	for _, lot := range a.Lots {
		images = append(images, lot.OwnerKeyImage)
	}
	if err := r.burnCollateralKeyImagesLocked(images); err != nil {
		return err
	}
	markStakeCollateralMigrationV1(entry, a, indices, height)
	return nil
}

func markStakeCollateralMigrationV1(
	entry *ValidatorEntry,
	a StakeCollateralMigrationAuthorizationV1,
	indices []int,
	height uint64,
) {
	for i, index := range indices {
		requested := a.Lots[i]
		lot := &entry.CollateralLots[index]
		lot.MigrationVersion = 1
		lot.RecoveryOneTimePub = requested.RecoveryOneTimePub
		lot.OwnerKeyImage = requested.OwnerKeyImage
		lot.OwnerProof = requested.OwnerProof
		lot.MigrationHeight = height
	}
	entry.StakeMigrationNonce = a.Nonce
}

// IsStakeCollateralMigrationExtraV1 recognizes this stake payload without
// treating arbitrary action bytes as a migration.
func IsStakeCollateralMigrationExtraV1(extra []byte) bool {
	return len(extra) >= 5 &&
		extra[0] == byte(StakeCollateralMigrationActionV1) &&
		string(extra[1:5]) == stakeCollateralMigrationMagic
}

func decodeStakeCollateralMigrationTransactionV1(tx Transaction) (StakeCollateralMigrationAuthorizationV1, error) {
	if tx.Version != TxVersionStake || len(tx.Inputs) != 0 || len(tx.Outputs) != 0 ||
		tx.Fee != 0 || tx.FeeCommit != (crypto.Commitment{}) ||
		len(tx.RangeProofs) != 0 || len(tx.Signatures) != 0 ||
		len(tx.CLSAGSignatures) != 0 || tx.AVM != nil {
		return StakeCollateralMigrationAuthorizationV1{}, fmt.Errorf("stake collateral migration must be a zero-value registry authorization")
	}
	return DecodeStakeCollateralMigrationExtraV1(tx.Extra)
}
