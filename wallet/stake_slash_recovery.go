package wallet

import (
	"fmt"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

// RecoveredSlashUTXO holds all secret and public opening material needed for
// the collateral owner to spend a 90% slash-settlement remainder output in a
// standard CLSAG / amount-bound transaction.
type RecoveredSlashUTXO struct {
	TxHash      crypto.Hash32
	OutputIndex uint32
	SourceTx    crypto.Hash32
	SourceIndex uint32
	EventID     crypto.Hash32
	OneTimePub  crypto.Point32
	OneTimePriv crypto.Scalar32
	TxPubKey    crypto.Point32
	Amount      uint64
	Blind       crypto.BlindFactor
	Commitment  crypto.Commitment
}

// RecoverStakeSlashOutputs scans a canonical TxVersionStakeSlashSettlement
// transaction and recovers every remainder output belonging to the owner's
// V2-migrated collateral lots. It decrypts the bound amount with the derived
// one-time private key and verifies both the public key and Pedersen commitment.
func (dk *DerivedKeys) RecoverStakeSlashOutputs(
	owned []core.OwnedUTXO,
	auth core.StakeCollateralMigrationAuthorizationV2,
	tx core.Transaction,
) ([]RecoveredSlashUTXO, error) {
	if dk == nil || dk.Keys == nil {
		return nil, fmt.Errorf("stake slash recovery: wallet keys are required")
	}
	if !tx.IsStakeSlashSettlement() {
		return nil, fmt.Errorf("stake slash recovery: transaction is not a slash settlement")
	}
	payload, err := core.DecodeStakeSlashSettlementExtraV1(tx.Extra)
	if err != nil {
		return nil, fmt.Errorf("stake slash recovery: decode payload: %w", err)
	}
	ownedByKey := make(map[core.UTXOKey]core.OwnedUTXO, len(owned))
	for _, u := range owned {
		ownedByKey[core.UTXOKey{TxHash: u.TxHash, OutputIndex: u.OutputIndex}] = u
	}
	lotByKey := make(map[core.UTXOKey]core.StakeCollateralMigrationLotV1, len(auth.Lots))
	for _, lot := range auth.Lots {
		lotByKey[core.UTXOKey{TxHash: lot.TxHash, OutputIndex: lot.OutputIndex}] = lot
	}

	txHash := tx.Hash()
	var recovered []RecoveredSlashUTXO
	for _, srcKey := range payload.SourceLots {
		ownedUTXO, okOwned := ownedByKey[srcKey]
		migLot, okMig := lotByKey[srcKey]
		if !okOwned || !okMig {
			continue
		}
		recoveryPriv, err := dk.DeriveStakeCollateralRecoveryPrivateV2(ownedUTXO, auth, migLot)
		if err != nil {
			return nil, fmt.Errorf("stake slash recovery: derive recovery key for %x:%d: %w",
				srcKey.TxHash[:8], srcKey.OutputIndex, err)
		}
		outPriv, err := core.StakeCollateralSlashOutputPrivateV2(
			recoveryPriv, payload.EventID, srcKey.TxHash, srcKey.OutputIndex,
		)
		crypto.ZeroBytes(recoveryPriv[:])
		if err != nil {
			return nil, fmt.Errorf("stake slash recovery: derive slash output key: %w", err)
		}
		outPub, err := crypto.PublicKeyFromPrivate(outPriv)
		if err != nil {
			crypto.ZeroBytes(outPriv[:])
			return nil, fmt.Errorf("stake slash recovery: derive slash output pubkey: %w", err)
		}
		matchedIdx := -1
		for i, out := range tx.Outputs {
			if out.OneTimePub == outPub {
				matchedIdx = i
				break
			}
		}
		if matchedIdx < 0 {
			crypto.ZeroBytes(outPriv[:])
			continue
		}
		out := tx.Outputs[matchedIdx]
		amount, err := crypto.DecryptAmountBinding(out.AmountBinding, outPriv)
		if err != nil {
			crypto.ZeroBytes(outPriv[:])
			return nil, fmt.Errorf("stake slash recovery: decrypt amount at output %d: %w", matchedIdx, err)
		}
		blind, err := core.StakeCollateralSlashOutputBlindV1(
			payload.Genesis, payload.EventID, srcKey.TxHash, srcKey.OutputIndex,
		)
		if err != nil {
			crypto.ZeroBytes(outPriv[:])
			return nil, err
		}
		commit, err := crypto.Commit(amount, blind)
		if err != nil || commit != out.AmountCommit {
			crypto.ZeroBytes(outPriv[:])
			return nil, fmt.Errorf("stake slash recovery: commitment mismatch at output %d", matchedIdx)
		}
		recovered = append(recovered, RecoveredSlashUTXO{
			TxHash:      txHash,
			OutputIndex: uint32(matchedIdx), // #nosec G115 -- matchedIdx >= 0 bounded by len(tx.Outputs)
			SourceTx:    srcKey.TxHash,
			SourceIndex: srcKey.OutputIndex,
			EventID:     payload.EventID,
			OneTimePub:  outPub,
			OneTimePriv: outPriv,
			TxPubKey:    out.TxPubKey,
			Amount:      amount,
			Blind:       blind,
			Commitment:  commit,
		})
	}
	return recovered, nil
}
