package core

import (
	"bytes"
	"fmt"
	"sort"

	"github.com/aperod/aperod/crypto"
)

// BuildStakeSlashBaseSettlementFromProofV2 builds the base settlement a
// proposer includes at height. An already recorded offense yields no work.
func (r *ValidatorRegistry) BuildStakeSlashBaseSettlementFromProofV2(
	proof SlashBlockProof, height uint64,
) ([]Transaction, error) {
	r.mu.RLock()
	verifier, utxos := r.slashProofVerifier, r.utxos
	r.mu.RUnlock()
	if verifier == nil || utxos == nil || height == 0 {
		return nil, fmt.Errorf("stake slash base v2: proof verifier and UTXO set required")
	}
	verified, err := verifier(proof, height)
	if err != nil {
		return nil, err
	}
	if !verified.FullBodiesVerified() {
		return nil, fmt.Errorf("stake slash base v2: full candidate bodies were not authenticated by historical replay")
	}
	if _, recorded := r.GetSlashedEvent(verified.eventID); recorded {
		return nil, nil
	}
	entry, ok := r.GetEntry(proof.First.ValidatorPub)
	if !ok {
		return nil, fmt.Errorf("stake slash base v2: validator is not registered")
	}
	retained, err := NewRetainedSlashCollateralState(
		verified.genesis, verified.inclusionParent, height-1, &entry, utxos.TakeSnapshotView(),
	)
	if err != nil {
		return nil, err
	}
	return BuildStakeSlashBaseSettlementTxsV2(verified, retained, utxos)
}

// DueStakeSlashCorrelationEventsV2 lists, in deterministic order, the offenses
// whose delayed correlation penalty may settle at height.
func (r *ValidatorRegistry) DueStakeSlashCorrelationEventsV2(height uint64) []crypto.Hash32 {
	if height%EpochLength != 0 {
		return nil
	}
	delay := ValidatorSlashingCorrelationDelayEpochs * EpochLength
	r.mu.RLock()
	defer r.mu.RUnlock()
	var due []crypto.Hash32
	for id, record := range r.slashedEvents {
		if record != nil && record.BaseSettlementComplete && !record.CorrelationComplete &&
			height > delay && record.InclusionHeight <= height-delay {
			due = append(due, id)
		}
	}
	sort.Slice(due, func(i, j int) bool { return bytes.Compare(due[i][:], due[j][:]) < 0 })
	return due
}
