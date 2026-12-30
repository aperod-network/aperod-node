package wallet

import (
	"fmt"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

// PenaltyCollateralKey is the spend scalar for one retained collateral lot.
// Callers must keep Private secret and clear it after use.
type PenaltyCollateralKey struct {
	TxHash      crypto.Hash32
	OutputIndex uint32
	Private     crypto.Scalar32
}

// MigratedPenaltyCollateralKey derives the key of a V2-migrated lot before any
// penalty has replaced it: the starting point of the recovery chain.
func (dk *DerivedKeys) MigratedPenaltyCollateralKey(
	owned core.OwnedUTXO,
	auth core.StakeCollateralMigrationAuthorizationV2,
	lot core.StakeCollateralMigrationLotV1,
) (PenaltyCollateralKey, error) {
	if owned.TxHash != lot.TxHash || owned.OutputIndex != lot.OutputIndex {
		return PenaltyCollateralKey{}, fmt.Errorf("stake penalty recovery: owned output does not match lot")
	}
	private, err := dk.DeriveStakeCollateralRecoveryPrivateV2(owned, auth, lot)
	if err != nil {
		return PenaltyCollateralKey{}, fmt.Errorf("stake penalty recovery: derive recovery key: %w", err)
	}
	return PenaltyCollateralKey{TxHash: lot.TxHash, OutputIndex: lot.OutputIndex, Private: private}, nil
}

// DepositPenaltyCollateralKey derives the recovery key of a lot deposited after
// penalty activation, using only the owner's wallet and public chain data.
func (dk *DerivedKeys) DepositPenaltyCollateralKey(
	owned core.OwnedUTXO, genesis crypto.Hash32, validator crypto.ValidatorPubKey,
	lot core.StakeCollateralMigrationLotV1,
) (PenaltyCollateralKey, error) {
	source, err := sourceOneTimePrivate(dk, owned, lot)
	if err != nil {
		return PenaltyCollateralKey{}, err
	}
	defer crypto.ZeroBytes(source[:])
	private, err := core.StakeCollateralRecoveryPrivateV2(
		source, core.StakeDepositRecoveryContext(genesis, validator), lot,
	)
	if err != nil {
		return PenaltyCollateralKey{}, fmt.Errorf("stake penalty recovery: derive deposit key: %w", err)
	}
	return PenaltyCollateralKey{TxHash: lot.TxHash, OutputIndex: lot.OutputIndex, Private: private}, nil
}

// RecoverPenaltyRemainders opens the remainder outputs of one canonical V2
// slash (base or correlation) or inactivity settlement. Each result replaces
// its source lot, so feed Key() of a result into the next settlement.
func RecoverPenaltyRemainders(keys []PenaltyCollateralKey, tx core.Transaction) ([]RecoveredSlashUTXO, error) {
	var genesis, eventID crypto.Hash32
	var sources []core.UTXOKey
	switch tx.Version {
	case core.TxVersionStakeSlashSettlementV2:
		payload, err := core.DecodeStakeSlashSettlementExtraV2(tx.Extra)
		if err != nil {
			return nil, fmt.Errorf("stake penalty recovery: decode slash payload: %w", err)
		}
		genesis, eventID, sources = payload.Genesis, payload.EventID, payload.SourceLots
	case core.TxVersionValidatorInactivitySettlement:
		payload, err := core.DecodeValidatorInactivitySettlementExtra(tx.Extra)
		if err != nil {
			return nil, fmt.Errorf("stake penalty recovery: decode inactivity payload: %w", err)
		}
		genesis, eventID, sources = payload.Genesis, payload.EventID, payload.SourceLots
	default:
		return nil, fmt.Errorf("stake penalty recovery: transaction is not a penalty settlement")
	}
	owned := make(map[core.UTXOKey]crypto.Scalar32, len(keys))
	for _, key := range keys {
		owned[core.UTXOKey{TxHash: key.TxHash, OutputIndex: key.OutputIndex}] = key.Private
	}

	txHash := tx.Hash()
	var recovered []RecoveredSlashUTXO
	for _, source := range sources {
		private, ok := owned[source]
		if !ok {
			continue
		}
		outPriv, err := core.StakeCollateralSlashOutputPrivateV2(private, eventID, source.TxHash, source.OutputIndex)
		if err != nil {
			return nil, fmt.Errorf("stake penalty recovery: derive output key: %w", err)
		}
		outPub, err := crypto.PublicKeyFromPrivate(outPriv)
		if err != nil {
			return nil, fmt.Errorf("stake penalty recovery: derive output public key: %w", err)
		}
		for i, out := range tx.Outputs {
			// A fully burned lot has no remainder output.
			if out.OneTimePub != outPub {
				continue
			}
			amount, err := crypto.DecryptAmountBinding(out.AmountBinding, outPriv)
			if err != nil {
				return nil, fmt.Errorf("stake penalty recovery: decrypt amount at output %d: %w", i, err)
			}
			blind, err := core.StakeCollateralSlashOutputBlindV1(genesis, eventID, source.TxHash, source.OutputIndex)
			if err != nil {
				return nil, err
			}
			commit, err := crypto.Commit(amount, blind)
			if err != nil || commit != out.AmountCommit {
				return nil, fmt.Errorf("stake penalty recovery: commitment mismatch at output %d", i)
			}
			recovered = append(recovered, RecoveredSlashUTXO{
				TxHash:      txHash,
				OutputIndex: uint32(i), // #nosec G115 -- bounded by len(tx.Outputs)
				SourceTx:    source.TxHash,
				SourceIndex: source.OutputIndex,
				EventID:     eventID,
				OneTimePub:  outPub,
				OneTimePriv: outPriv,
				TxPubKey:    out.TxPubKey,
				Amount:      amount,
				Blind:       blind,
				Commitment:  commit,
			})
			break
		}
	}
	return recovered, nil
}

// Key returns the spend key of a recovered remainder for the next settlement.
func (u RecoveredSlashUTXO) Key() PenaltyCollateralKey {
	return PenaltyCollateralKey{TxHash: u.TxHash, OutputIndex: u.OutputIndex, Private: u.OneTimePriv}
}
