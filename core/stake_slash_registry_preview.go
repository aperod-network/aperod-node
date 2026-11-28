package core

import "fmt"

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
// The caller must separately prove snapshot provenance, collateral backing,
// offense/authority, once-only inclusion and atomic monetary/burn persistence.
// Even a zero-rounded penalty needs that caller's durable replay fence.
func previewRetainedStakeSlash(entry *ValidatorEntry) (registryStakeSlashPreview, error) {
	if entry == nil || entry.Seeded {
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
	accounting, err := planStakeSlash(retained, entry.UnbondingQueue)
	if err != nil {
		return registryStakeSlashPreview{}, err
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
