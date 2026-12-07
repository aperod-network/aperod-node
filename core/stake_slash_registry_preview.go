package core

import (
	"fmt"
	"math/bits"

	"github.com/aperod/aperod/crypto"
)

// registryStakeSlashPreview is an owned, read-only accounting proposal. It is
// NOT authenticated evidence, a debit, a replay fence, or an eligibility change.
// No canonical transaction or consensus handler calls this preview.
type registryStakeSlashPreview struct {
	accounting stakeSlashPlan
	after      ValidatorEntry
}

// previewRetainedStakeSlash projects the existing ten-percent arithmetic onto
// collateral still retained in one immutable validator-registry snapshot.
//
// Maturity dates alone do not release registry collateral: UpdateEpoch removes
// queued withdrawals and changes full withdrawals to Exited. In particular, a
// queue item past EndBlock remains included until that canonical release phase
// has run. The future transition must define its ordering against withdrawals
// and UpdateEpoch; this function must not be given an arbitrary stale snapshot.
//
// Exited entries retain a nominal StakeNAPR field in the legacy registry. That
// released amount is not slashable again. Any still-retained queue is accounted
// separately. Seeded entries represent synthetic, not funded collateral and
// must never produce a monetary preview. Historical lifecycle code is unchanged.
//
// This preview rejects registry entries whose real-deposit collateral index is
// incomplete or whose indexed lot total does not match the retained exposure.
// That aggregate check is necessary but not sufficient: the caller must still
// prove snapshot provenance, exact outpoint spentness, offense/authority,
// once-only inclusion and atomic monetary/burn persistence. Even a
// zero-rounded penalty needs that caller's durable replay fence.
func previewRetainedStakeSlash(entry *ValidatorEntry) (registryStakeSlashPreview, error) {
	if entry == nil || entry.Seeded || !entry.StakeDepositIndexComplete {
		return registryStakeSlashPreview{}, fmt.Errorf("stake slash preview: real registry collateral required")
	}
	var retained uint64
	switch entry.Status {
	case ValidatorPending, ValidatorActive, ValidatorUnbonding:
		retained = entry.StakeNAPR
	case ValidatorExited:
		// Keep the nominal field for historical/recovery compatibility.
	default:
		return registryStakeSlashPreview{}, fmt.Errorf("stake slash preview: unknown validator status")
	}
	var collateral uint64
	seen := make(map[struct {
		txHash      crypto.Hash32
		outputIndex uint32
	}]struct{}, len(entry.CollateralLots))
	for _, lot := range entry.CollateralLots {
		if lot.TxHash == (crypto.Hash32{}) || lot.Amount == 0 {
			return registryStakeSlashPreview{}, fmt.Errorf("stake slash preview: malformed collateral lot")
		}
		outpoint := struct {
			txHash      crypto.Hash32
			outputIndex uint32
		}{txHash: lot.TxHash, outputIndex: lot.OutputIndex}
		if _, duplicate := seen[outpoint]; duplicate {
			return registryStakeSlashPreview{}, fmt.Errorf("stake slash preview: duplicate collateral outpoint")
		}
		seen[outpoint] = struct{}{}
		next, carry := bits.Add64(collateral, lot.Amount, 0)
		if carry != 0 {
			return registryStakeSlashPreview{}, fmt.Errorf("stake slash preview: collateral total overflows uint64")
		}
		collateral = next
	}
	accounting, err := planStakeSlash(retained, entry.UnbondingQueue)
	if err != nil {
		return registryStakeSlashPreview{}, err
	}
	if collateral != accounting.exposure {
		return registryStakeSlashPreview{}, fmt.Errorf(
			"stake slash preview: indexed collateral %d does not match retained exposure %d",
			collateral, accounting.exposure)
	}
	after := *entry
	if entry.PubKey != nil {
		after.PubKey = make([]byte, len(entry.PubKey))
		copy(after.PubKey, entry.PubKey)
	}
	if entry.Status != ValidatorExited {
		after.StakeNAPR = accounting.stakeRemaining
	}
	// Own separate slices: neither returned view can alter the other, nor the
	// original registry. Do not silently discard zero-amount or matured items.
	if entry.UnbondingQueue != nil {
		after.UnbondingQueue = make([]UnbondingEntry, len(accounting.queueRemaining))
		copy(after.UnbondingQueue, accounting.queueRemaining)
	}
	return registryStakeSlashPreview{accounting: accounting, after: after}, nil
}
