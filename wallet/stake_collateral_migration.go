package wallet

import (
	"fmt"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

// AuthorizeStakeCollateralMigrationV2 creates the owner's authorization for
// one retained collateral lot and returns its deterministic recovery private
// key. The resulting DLEQ proof is sufficient to submit; a validator co-sign is
// optional.
func (dk *DerivedKeys) AuthorizeStakeCollateralMigrationV2(
	owned core.OwnedUTXO,
	auth core.StakeCollateralMigrationAuthorizationV2,
	lot core.StakeCollateralMigrationLotV1,
) (core.StakeCollateralMigrationAuthorizationV2, crypto.Scalar32, error) {
	fail := func(reason string) (core.StakeCollateralMigrationAuthorizationV2, crypto.Scalar32, error) {
		return core.StakeCollateralMigrationAuthorizationV2{}, crypto.Scalar32{},
			fmt.Errorf("stake collateral authorization: %s", reason)
	}
	if dk == nil || dk.Keys == nil {
		return fail("wallet keys are required")
	}
	if auth.Genesis == (crypto.Hash32{}) || len(auth.PubKey) != 32 ||
		auth.Nonce == 0 || auth.ExpiryHeight == 0 || len(auth.Lots) != 0 || len(auth.Signature) != 0 {
		return fail("unsigned migration context without lots is required")
	}
	if err := crypto.ValidateValidatorPublicKey(auth.PubKey); err != nil {
		return fail("invalid validator identity")
	}
	if lot.RecoveryOneTimePub != (crypto.Point32{}) ||
		lot.OwnerKeyImage != (crypto.KeyImage{}) ||
		lot.OwnerProof != (crypto.KeyImageDLEQProof{}) {
		return fail("owner authorization fields must be empty")
	}
	sourcePrivate, err := sourceOneTimePrivate(dk, owned, lot)
	if err != nil {
		return core.StakeCollateralMigrationAuthorizationV2{}, crypto.Scalar32{}, err
	}
	defer crypto.ZeroBytes(sourcePrivate[:])

	recoveryPrivate, err := core.StakeCollateralRecoveryPrivateV2(sourcePrivate, auth, lot)
	if err != nil {
		return core.StakeCollateralMigrationAuthorizationV2{}, crypto.Scalar32{}, err
	}
	recoveryPublic, err := crypto.PublicKeyFromPrivate(recoveryPrivate)
	if err != nil {
		crypto.ZeroBytes(recoveryPrivate[:])
		return fail("derived recovery key is invalid")
	}
	lot.RecoveryOneTimePub = recoveryPublic
	context := core.StakeCollateralMigrationOwnerContextV2(auth, lot)
	lot.OwnerKeyImage, lot.OwnerProof, err = crypto.ProveKeyImage(
		sourcePrivate, owned.OneTimePub, context,
	)
	if err != nil {
		crypto.ZeroBytes(recoveryPrivate[:])
		return core.StakeCollateralMigrationAuthorizationV2{}, crypto.Scalar32{},
			fmt.Errorf("stake collateral authorization: create owner proof: %w", err)
	}
	auth.Lots = []core.StakeCollateralMigrationLotV1{lot}
	return auth, recoveryPrivate, nil
}

// DeriveStakeCollateralRecoveryPrivateV2 derives the private key needed to
// spend the owner-authorized recovery output for one scanned UTXO. The source
// spend key stays in the wallet; callers should keep the returned scalar
// private and clear it after use.
func (dk *DerivedKeys) DeriveStakeCollateralRecoveryPrivateV2(
	owned core.OwnedUTXO,
	auth core.StakeCollateralMigrationAuthorizationV2,
	lot core.StakeCollateralMigrationLotV1,
) (crypto.Scalar32, error) {
	if dk == nil || dk.Keys == nil {
		return crypto.Scalar32{}, fmt.Errorf("stake collateral recovery: wallet keys are required")
	}
	inAuthorization := false
	for _, authorizedLot := range auth.Lots {
		if authorizedLot == lot {
			inAuthorization = true
			break
		}
	}
	if !inAuthorization {
		return crypto.Scalar32{}, fmt.Errorf("stake collateral recovery: lot is not in the signed authorization")
	}
	if err := core.ValidateStakeCollateralMigrationValidatorCoSignatureV2(auth); err != nil {
		return crypto.Scalar32{}, fmt.Errorf("stake collateral recovery: %w", err)
	}
	sourcePrivate, err := sourceOneTimePrivate(dk, owned, lot)
	if err != nil {
		return crypto.Scalar32{}, err
	}
	defer crypto.ZeroBytes(sourcePrivate[:])
	if err := crypto.VerifyKeyImageProof(
		owned.OneTimePub, lot.OwnerKeyImage,
		core.StakeCollateralMigrationOwnerContextV2(auth, lot), lot.OwnerProof,
	); err != nil {
		return crypto.Scalar32{}, fmt.Errorf("stake collateral recovery: owner authorization proof is invalid: %w", err)
	}

	recoveryPrivate, err := core.StakeCollateralRecoveryPrivateV2(sourcePrivate, auth, lot)
	if err != nil {
		return crypto.Scalar32{}, err
	}
	recoveryPublic, err := crypto.PublicKeyFromPrivate(recoveryPrivate)
	if err != nil || recoveryPublic != lot.RecoveryOneTimePub {
		crypto.ZeroBytes(recoveryPrivate[:])
		return crypto.Scalar32{}, fmt.Errorf("stake collateral recovery: derived key does not match the authorized recovery output")
	}
	return recoveryPrivate, nil
}

func sourceOneTimePrivate(
	dk *DerivedKeys,
	owned core.OwnedUTXO,
	lot core.StakeCollateralMigrationLotV1,
) (crypto.Scalar32, error) {
	if dk == nil || dk.Keys == nil {
		return crypto.Scalar32{}, fmt.Errorf("stake collateral recovery: wallet keys are required")
	}
	if lot.TxHash == (crypto.Hash32{}) || owned.TxHash == (crypto.Hash32{}) ||
		lot.Amount == 0 || owned.Amount != lot.Amount ||
		owned.TxHash != lot.TxHash || owned.OutputIndex != lot.OutputIndex ||
		owned.OneTimePub == (crypto.Point32{}) {
		return crypto.Scalar32{}, fmt.Errorf("stake collateral recovery: scanned UTXO does not match the authorized lot")
	}
	if owned.Blind != (crypto.BlindFactor{}) && owned.Blind != lot.Blind {
		return crypto.Scalar32{}, fmt.Errorf("stake collateral recovery: known scanned blind differs from the authorized opening")
	}
	sourcePrivate, err := crypto.AddScalars(dk.Keys.Spend.Private, owned.HsScalar)
	if err != nil {
		return crypto.Scalar32{}, fmt.Errorf("stake collateral recovery: derive source key: %w", err)
	}
	sourcePublic, err := crypto.PublicKeyFromPrivate(sourcePrivate)
	if err != nil || sourcePublic != owned.OneTimePub {
		crypto.ZeroBytes(sourcePrivate[:])
		return crypto.Scalar32{}, fmt.Errorf("stake collateral recovery: wallet does not control the scanned source UTXO")
	}
	return sourcePrivate, nil
}
