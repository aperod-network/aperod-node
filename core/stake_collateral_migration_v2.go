package core

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/aperod/aperod/crypto"
)

// Stake collateral migration V2 wire constants.
const (
	StakeCollateralMigrationActionV2 StakeAction = 5
	stakeCollateralMigrationMagicV2              = "SCM2"
)

// StakeCollateralMigrationAuthorizationV2 preserves the V1 wire fields while
// requiring the recovery key to be deterministically derived from the original
// one-time key. Owners can rederive the payout key from their wallet seed and
// the public migration fields instead of keeping an unrelated recovery secret.
type StakeCollateralMigrationAuthorizationV2 StakeCollateralMigrationAuthorizationV1

func migrationV2AsV1(a StakeCollateralMigrationAuthorizationV2) StakeCollateralMigrationAuthorizationV1 {
	return StakeCollateralMigrationAuthorizationV1(a)
}

func migrationV1AsV2(a StakeCollateralMigrationAuthorizationV1) StakeCollateralMigrationAuthorizationV2 {
	return StakeCollateralMigrationAuthorizationV2(a)
}

// StakeCollateralRecoveryTweakV2 derives the public tweak applied to each
// collateral output's original one-time key. The owner proof binds this value
// to the exact chain, validator generation, migration nonce, expiry, outpoint
// and amount; a validator co-signature is optional.
func StakeCollateralRecoveryTweakV2(
	a StakeCollateralMigrationAuthorizationV2,
	lot StakeCollateralMigrationLotV1,
) (crypto.Scalar32, error) {
	var generation, nonce, expiry, outputIndex, amount [8]byte
	binary.BigEndian.PutUint64(generation[:], a.Generation)
	binary.BigEndian.PutUint64(nonce[:], a.Nonce)
	binary.BigEndian.PutUint64(expiry[:], a.ExpiryHeight)
	binary.BigEndian.PutUint32(outputIndex[:4], lot.OutputIndex)
	binary.BigEndian.PutUint64(amount[:], lot.Amount)
	context := crypto.HashBytes(
		[]byte("aperod/stake-collateral-recovery-tweak/v2"),
		a.Genesis[:], a.PubKey, generation[:], nonce[:], expiry[:],
		lot.TxHash[:], outputIndex[:4], amount[:], lot.Blind[:],
	)
	tweak := crypto.HashToScalar(context[:], "aperod/stake-collateral-recovery-scalar/v2")
	if tweak == (crypto.Scalar32{}) {
		return crypto.Scalar32{}, fmt.Errorf("stake collateral migration v2: zero recovery tweak")
	}
	return tweak, nil
}

// StakeCollateralRecoveryPrivateV2 derives the spend scalar for a migrated
// remainder from the original UTXO's one-time private key.
func StakeCollateralRecoveryPrivateV2(
	sourcePrivate crypto.Scalar32,
	a StakeCollateralMigrationAuthorizationV2,
	lot StakeCollateralMigrationLotV1,
) (crypto.Scalar32, error) {
	tweak, err := StakeCollateralRecoveryTweakV2(a, lot)
	if err != nil {
		return crypto.Scalar32{}, err
	}
	recoveryPrivate, err := crypto.AddScalars(sourcePrivate, tweak)
	if err != nil {
		return crypto.Scalar32{}, fmt.Errorf("stake collateral migration v2: derive recovery private key: %w", err)
	}
	recoveryPublic, err := crypto.PublicKeyFromPrivate(recoveryPrivate)
	if err != nil {
		return crypto.Scalar32{}, fmt.Errorf("stake collateral migration v2: invalid recovery private key: %w", err)
	}
	if err := crypto.ValidateOutputPoints(recoveryPublic, recoveryPublic); err != nil {
		return crypto.Scalar32{}, fmt.Errorf("stake collateral migration v2: unusable recovery key: %w", err)
	}
	return recoveryPrivate, nil
}

// StakeCollateralRecoveryPublicV2 derives the recovery one-time public key
// from the retained UTXO key and the public authorization fields.
func StakeCollateralRecoveryPublicV2(
	sourcePublic crypto.Point32,
	a StakeCollateralMigrationAuthorizationV2,
	lot StakeCollateralMigrationLotV1,
) (crypto.Point32, error) {
	tweak, err := StakeCollateralRecoveryTweakV2(a, lot)
	if err != nil {
		return crypto.Point32{}, err
	}
	tweakPublic, err := crypto.ScalarMulBase(tweak)
	if err != nil {
		return crypto.Point32{}, fmt.Errorf("stake collateral migration v2: derive recovery tweak: %w", err)
	}
	recoveryPublic, err := crypto.AddPoints(sourcePublic, tweakPublic)
	if err != nil {
		return crypto.Point32{}, fmt.Errorf("stake collateral migration v2: derive recovery public key: %w", err)
	}
	if err := crypto.ValidateOutputPoints(recoveryPublic, recoveryPublic); err != nil {
		return crypto.Point32{}, fmt.Errorf("stake collateral migration v2: unusable recovery public key: %w", err)
	}
	return recoveryPublic, nil
}

// StakeCollateralSlashOutputTweakV1 derives the unique output-key tweak for
// one collateral lot settled against one authenticated offense. Retrying the
// same event is deterministic; a distinct event or outpoint gets another key.
func StakeCollateralSlashOutputTweakV1(
	eventID crypto.Hash32,
	txHash crypto.Hash32,
	outputIndex uint32,
) (crypto.Scalar32, error) {
	if eventID == (crypto.Hash32{}) || txHash == (crypto.Hash32{}) {
		return crypto.Scalar32{}, fmt.Errorf("slash output key: event and collateral outpoint required")
	}
	var index [4]byte
	binary.BigEndian.PutUint32(index[:], outputIndex)
	context := crypto.HashBytes(
		[]byte("aperod/stake-slash-output/v1"),
		eventID[:], txHash[:], index[:],
	)
	tweak := crypto.HashToScalar(context[:], "aperod/stake-slash-output-scalar/v1")
	if tweak == (crypto.Scalar32{}) {
		return crypto.Scalar32{}, fmt.Errorf("slash output key: zero tweak")
	}
	return tweak, nil
}

// StakeCollateralSlashOutputPrivateV2 derives the spend scalar for a remainder
// output from the owner-authorized recovery key and canonical slash event.
func StakeCollateralSlashOutputPrivateV2(
	recoveryPrivate crypto.Scalar32,
	eventID crypto.Hash32,
	txHash crypto.Hash32,
	outputIndex uint32,
) (crypto.Scalar32, error) {
	tweak, err := StakeCollateralSlashOutputTweakV1(eventID, txHash, outputIndex)
	if err != nil {
		return crypto.Scalar32{}, err
	}
	outputPrivate, err := crypto.AddScalars(recoveryPrivate, tweak)
	if err != nil {
		return crypto.Scalar32{}, fmt.Errorf("slash output key: derive private key: %w", err)
	}
	outputPublic, err := crypto.PublicKeyFromPrivate(outputPrivate)
	if err != nil || crypto.ValidateOutputPoints(outputPublic, outputPublic) != nil {
		crypto.ZeroBytes(outputPrivate[:])
		return crypto.Scalar32{}, fmt.Errorf("slash output key: derived private key is unusable")
	}
	return outputPrivate, nil
}

// StakeCollateralSlashOutputPublicV2 is the public counterpart used by
// consensus to verify a settlement output without learning the owner key.
func StakeCollateralSlashOutputPublicV2(
	recoveryPublic crypto.Point32,
	eventID crypto.Hash32,
	txHash crypto.Hash32,
	outputIndex uint32,
) (crypto.Point32, error) {
	if err := crypto.ValidateOutputPoints(recoveryPublic, recoveryPublic); err != nil {
		return crypto.Point32{}, fmt.Errorf("slash output key: invalid recovery public key")
	}
	tweak, err := StakeCollateralSlashOutputTweakV1(eventID, txHash, outputIndex)
	if err != nil {
		return crypto.Point32{}, err
	}
	tweakPublic, err := crypto.ScalarMulBase(tweak)
	if err != nil {
		return crypto.Point32{}, fmt.Errorf("slash output key: derive public tweak: %w", err)
	}
	outputPublic, err := crypto.AddPoints(recoveryPublic, tweakPublic)
	if err != nil || crypto.ValidateOutputPoints(outputPublic, outputPublic) != nil {
		return crypto.Point32{}, fmt.Errorf("slash output key: derived public key is unusable")
	}
	return outputPublic, nil
}

// StakeCollateralMigrationOwnerContextV2 binds the original-key proof to the
// deterministic recovery key and all collateral-opening fields.
func StakeCollateralMigrationOwnerContextV2(
	a StakeCollateralMigrationAuthorizationV2,
	lot StakeCollateralMigrationLotV1,
) []byte {
	base := StakeCollateralMigrationOwnerContextV1(migrationV2AsV1(a), lot)
	digest := crypto.HashBytes([]byte("aperod/stake-collateral-migration/owner/v2"), base)
	return append([]byte(nil), digest[:]...)
}

// StakeCollateralMigrationSignMsgV2 is the optional validator co-signing digest
// for a V2 migration. Owner DLEQ proofs authorize the exact migration; the
// validator co-signature is retained for compatibility but is not required.
func StakeCollateralMigrationSignMsgV2(a StakeCollateralMigrationAuthorizationV2) crypto.Hash32 {
	payload, err := encodeStakeCollateralMigrationV2(a, false)
	if err != nil {
		return crypto.Hash32{}
	}
	return crypto.HashBytes([]byte("aperod/stake-collateral-migration/validator/v2"), payload)
}

// ValidateStakeCollateralMigrationValidatorCoSignatureV2 accepts either an
// all-zero optional co-signature or a valid validator signature. The owner
// proofs remain mandatory and bind every migration field.
func ValidateStakeCollateralMigrationValidatorCoSignatureV2(
	a StakeCollateralMigrationAuthorizationV2,
) error {
	if len(a.Signature) == 0 {
		return nil
	}
	if len(a.Signature) != stakeCollateralMigrationSignatureSize {
		return fmt.Errorf("stake collateral migration v2: malformed optional validator signature")
	}
	allZero := true
	for _, b := range a.Signature {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return nil
	}
	if !a.PubKey.Verify(StakeCollateralMigrationSignMsgV2(a), a.Signature) {
		return fmt.Errorf("stake collateral migration v2: invalid optional validator co-signature")
	}
	return nil
}

// EncodeStakeCollateralMigrationExtraV2 encodes the V2 owner authorization.
func EncodeStakeCollateralMigrationExtraV2(a StakeCollateralMigrationAuthorizationV2) ([]byte, error) {
	return encodeStakeCollateralMigrationV2(a, true)
}

func encodeStakeCollateralMigrationV2(a StakeCollateralMigrationAuthorizationV2, includeSignature bool) ([]byte, error) {
	if includeSignature && len(a.Signature) == 0 {
		a.Signature = make([]byte, stakeCollateralMigrationSignatureSize)
	}
	out, err := encodeStakeCollateralMigrationV1(migrationV2AsV1(a), includeSignature)
	if err != nil {
		return nil, err
	}
	out[0] = byte(StakeCollateralMigrationActionV2)
	copy(out[1:5], stakeCollateralMigrationMagicV2)
	return out, nil
}

// DecodeStakeCollateralMigrationExtraV2 decodes and canonicalizes the V2 wire
// format. The validator later checks each included recovery key against the
// retained UTXO and deterministic tweak.
func DecodeStakeCollateralMigrationExtraV2(extra []byte) (StakeCollateralMigrationAuthorizationV2, error) {
	if len(extra) < stakeCollateralMigrationHeaderSize+stakeCollateralMigrationSignatureSize ||
		extra[0] != byte(StakeCollateralMigrationActionV2) ||
		string(extra[1:5]) != stakeCollateralMigrationMagicV2 {
		return StakeCollateralMigrationAuthorizationV2{}, fmt.Errorf("stake collateral migration v2: invalid prefix or truncated payload")
	}
	v1 := append([]byte(nil), extra...)
	v1[0] = byte(StakeCollateralMigrationActionV1)
	copy(v1[1:5], stakeCollateralMigrationMagic)
	decoded, err := DecodeStakeCollateralMigrationExtraV1(v1)
	if err != nil {
		return StakeCollateralMigrationAuthorizationV2{}, fmt.Errorf("stake collateral migration v2: %w", err)
	}
	canonical, err := encodeStakeCollateralMigrationV2(migrationV1AsV2(decoded), true)
	if err != nil || !bytes.Equal(canonical, extra) {
		return StakeCollateralMigrationAuthorizationV2{}, fmt.Errorf("stake collateral migration v2: non-canonical encoding")
	}
	return migrationV1AsV2(decoded), nil
}

// IsStakeCollateralMigrationExtraV2 recognizes only the explicit V2 prefix.
func IsStakeCollateralMigrationExtraV2(extra []byte) bool {
	return len(extra) >= 5 &&
		extra[0] == byte(StakeCollateralMigrationActionV2) &&
		string(extra[1:5]) == stakeCollateralMigrationMagicV2
}

func decodeStakeCollateralMigrationTransactionV2(tx Transaction) (StakeCollateralMigrationAuthorizationV2, error) {
	if tx.Version != TxVersionStake || len(tx.Inputs) != 0 || len(tx.Outputs) != 0 ||
		tx.Fee != 0 || tx.FeeCommit != (crypto.Commitment{}) ||
		len(tx.RangeProofs) != 0 || len(tx.Signatures) != 0 ||
		len(tx.CLSAGSignatures) != 0 || tx.AVM != nil {
		return StakeCollateralMigrationAuthorizationV2{}, fmt.Errorf("stake collateral migration v2 must be a zero-value registry authorization")
	}
	return DecodeStakeCollateralMigrationExtraV2(tx.Extra)
}

func (r *ValidatorRegistry) validateStakeCollateralMigrationV2(
	a StakeCollateralMigrationAuthorizationV2,
	height, expectedNonce uint64,
	entry *ValidatorEntry,
	genesis crypto.Hash32,
	activation uint64,
	utxos *UTXOSet,
	replay bool,
) ([]int, error) {
	if activation == 0 || height < activation || a.Genesis != genesis {
		return nil, fmt.Errorf("stake collateral migration v2: not configured, pre-activation, or cross-chain")
	}
	if a.ExpiryHeight < height || a.ExpiryHeight-height > StakeWithdrawalMaxExpiryBlocks {
		return nil, fmt.Errorf("stake collateral migration v2: expired or excessive expiry")
	}
	if entry == nil || entry.Seeded || !entry.StakeDepositIndexComplete ||
		(entry.Status != ValidatorPending && entry.Status != ValidatorActive &&
			entry.Status != ValidatorUnbonding && entry.Status != ValidatorExited) {
		return nil, fmt.Errorf("stake collateral migration v2: complete non-synthetic collateral registry required")
	}
	if !bytes.Equal(entry.PubKey, a.PubKey) || a.Generation != entry.StakeGeneration ||
		expectedNonce == 0 || a.Nonce != expectedNonce {
		return nil, fmt.Errorf("stake collateral migration v2: stale validator identity, generation, or nonce")
	}
	if err := ValidateStakeCollateralMigrationValidatorCoSignatureV2(a); err != nil {
		return nil, err
	}
	if utxos == nil {
		return nil, fmt.Errorf("stake collateral migration v2: UTXO set unavailable")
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
			return nil, fmt.Errorf("stake collateral migration v2: outpoint is not registered collateral")
		}
		lot := entry.CollateralLots[found]
		if lot.MigrationVersion != 0 || lot.Amount != requested.Amount || lot.Blind != requested.Blind {
			return nil, fmt.Errorf("stake collateral migration v2: lot is already migrated or opening differs")
		}
		utxo := utxos.GetStaked(requested.TxHash, requested.OutputIndex)
		if utxo == nil || utxo.TxHash != requested.TxHash || utxo.OutputIndex != requested.OutputIndex {
			return nil, fmt.Errorf("stake collateral migration v2: original UTXO is not retained as staked")
		}
		expectedCommit, err := crypto.Commit(requested.Amount, requested.Blind)
		if err != nil || expectedCommit != utxo.AmountCommit {
			return nil, fmt.Errorf("stake collateral migration v2: collateral opening does not match retained UTXO")
		}
		recoveryPublic, err := StakeCollateralRecoveryPublicV2(utxo.OneTimePub, a, requested)
		if err != nil || recoveryPublic != requested.RecoveryOneTimePub {
			return nil, fmt.Errorf("stake collateral migration v2: recovery key is not derived from the original owner key")
		}
		if err := crypto.VerifyKeyImageProof(
			utxo.OneTimePub, requested.OwnerKeyImage,
			StakeCollateralMigrationOwnerContextV2(a, requested), requested.OwnerProof,
		); err != nil {
			return nil, fmt.Errorf("stake collateral migration v2: owner authorization proof failed: %w", err)
		}
		for _, prior := range entry.CollateralLots {
			if prior.MigrationVersion != 0 && prior.OwnerKeyImage == requested.OwnerKeyImage {
				return nil, fmt.Errorf("stake collateral migration v2: owner key image already authorizes another lot")
			}
		}
		if _, duplicate := seenImages[requested.OwnerKeyImage]; duplicate {
			return nil, fmt.Errorf("stake collateral migration v2: duplicate owner key image")
		}
		seenImages[requested.OwnerKeyImage] = struct{}{}
		spent, err := utxos.HasSpentKeyImage(requested.OwnerKeyImage)
		if err != nil {
			return nil, fmt.Errorf("stake collateral migration v2: spentness lookup failed: %w", err)
		}
		// A committed migration already spent its own image.
		if spent && !replay && lot.StakeKeyImage != requested.OwnerKeyImage {
			return nil, fmt.Errorf("stake collateral migration v2: owner key image is already spent")
		}
		indices[i] = found
	}
	return indices, nil
}

func (r *ValidatorRegistry) applyStakeCollateralMigrationV2Locked(
	a StakeCollateralMigrationAuthorizationV2,
	height uint64,
	replay bool,
) error {
	if r.hasPendingSlashLocked(a.PubKey.Hex()) {
		return fmt.Errorf("stake collateral migration v2: blocked while slash settlement is pending")
	}
	entry := r.validators[a.PubKey.Hex()]
	if entry == nil || entry.StakeMigrationNonce == ^uint64(0) {
		return fmt.Errorf("stake collateral migration v2: validator missing or migration nonce exhausted")
	}
	indices, err := r.validateStakeCollateralMigrationV2(
		a, height, entry.StakeMigrationNonce+1, entry,
		r.stakeCollateralMigrationGenesis, r.stakeCollateralMigrationActivation, r.utxos, replay,
	)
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
	markStakeCollateralMigrationV2(entry, a, indices, height)
	return nil
}

func markStakeCollateralMigrationV2(
	entry *ValidatorEntry,
	a StakeCollateralMigrationAuthorizationV2,
	indices []int,
	height uint64,
) {
	for i, index := range indices {
		requested := a.Lots[i]
		lot := &entry.CollateralLots[index]
		lot.MigrationVersion = 2
		lot.RecoveryOneTimePub = requested.RecoveryOneTimePub
		lot.OwnerKeyImage = requested.OwnerKeyImage
		lot.OwnerProof = requested.OwnerProof
		lot.MigrationHeight = height
	}
	entry.StakeMigrationNonce = a.Nonce
}
