package core

import (
	"fmt"

	"github.com/aperod/aperod/crypto"
)

// MaxPenaltyCollateralLots keeps every validator within one bounded penalty
// settlement; further deposits are refused once penalties are active.
const MaxPenaltyCollateralLots = MaxValidatorInactivitySettlementBatches * MaxSlashSettlementBatchLots

// StakeDepositRecoveryContext is the public recovery context of a deposit made
// after penalty activation. It needs no registry nonce: an outpoint can only be
// deposited once, so the owner can rederive the key from chain data.
func StakeDepositRecoveryContext(
	genesis crypto.Hash32, pub crypto.ValidatorPubKey,
) StakeCollateralMigrationAuthorizationV2 {
	return StakeCollateralMigrationAuthorizationV2{Genesis: genesis, PubKey: pub}
}

func (r *ValidatorRegistry) penaltyDepositRulesActive(height uint64) bool {
	return r.validatorPenaltyV2ActivationHeight != 0 && height >= r.validatorPenaltyV2ActivationHeight
}

// penaltyRecoverableLotLocked makes a new v4 deposit debitable: the node derives
// the public key that will own any remainder from the owner's one-time key.
func (r *ValidatorRegistry) penaltyRecoverableLotLocked(
	lot StakeCollateralLot, pub crypto.ValidatorPubKey,
	source crypto.Point32, proof crypto.KeyImageDLEQProof,
) (StakeCollateralLot, error) {
	if !r.penaltyDepositRulesActive(lot.DepositHeight) {
		return lot, nil
	}
	if r.validatorPenaltyV2Genesis == (crypto.Hash32{}) {
		return lot, fmt.Errorf("stake deposit recovery: chain identity is not configured")
	}
	recovery, err := StakeCollateralRecoveryPublicV2(source,
		StakeDepositRecoveryContext(r.validatorPenaltyV2Genesis, pub),
		StakeCollateralMigrationLotV1{
			TxHash: lot.TxHash, OutputIndex: lot.OutputIndex, Amount: lot.Amount, Blind: lot.Blind,
		})
	if err != nil {
		return lot, fmt.Errorf("stake deposit recovery: %w", err)
	}
	lot.MigrationVersion = 2
	lot.RecoveryOneTimePub = recovery
	lot.OwnerKeyImage = lot.StakeKeyImage
	lot.OwnerProof = proof
	lot.MigrationHeight = lot.DepositHeight
	return lot, nil
}
