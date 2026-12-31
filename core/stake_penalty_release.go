package core

import (
	"fmt"

	"github.com/aperod/aperod/crypto"
)

// hasMaturedPenaltyCollateral is the lock-free fast-path decision before
// ApplyBlockStakeTxs acquires its write lock. The state is checked again under
// that lock before any UTXO becomes spendable.
func (r *ValidatorRegistry) hasMaturedPenaltyCollateral(height uint64) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	pending := make(map[string]struct{})
	for _, record := range r.slashedEvents {
		if record != nil && !record.Completed {
			pending[record.ValidatorPub.Hex()] = struct{}{}
		}
	}
	for key, entry := range r.validators {
		if entry == nil || entry.PenaltyCollateralUnlockHeight == 0 ||
			height < entry.PenaltyCollateralUnlockHeight {
			continue
		}
		if _, blocked := pending[key]; !blocked {
			return true
		}
	}
	return false
}

// releaseMaturedPenaltyCollateralLocked deterministically returns forced-exit
// collateral to the owner's spendable UTXO set after its canonical hold. Any
// incomplete slash event keeps every lot locked, including when its nominal
// withdrawal timer has passed. All candidates are checked before mutation.
// The caller holds r.mu.
func (r *ValidatorRegistry) releaseMaturedPenaltyCollateralLocked(height uint64) ([]*UTXO, error) {
	pending := make(map[string]struct{})
	for _, record := range r.slashedEvents {
		if record != nil && !record.Completed {
			pending[record.ValidatorPub.Hex()] = struct{}{}
		}
	}

	type releaseCandidate struct {
		entry *ValidatorEntry
		lots  []StakeCollateralLot
	}
	var candidates []releaseCandidate
	seen := make(map[UTXOKey]string)
	for key, entry := range r.validators {
		if entry == nil || entry.PenaltyCollateralUnlockHeight == 0 ||
			height < entry.PenaltyCollateralUnlockHeight {
			continue
		}
		if _, blocked := pending[key]; blocked {
			continue
		}
		if entry.Status != ValidatorExited || entry.Seeded ||
			!entry.StakeDepositIndexComplete || len(entry.CollateralLots) == 0 {
			return nil, fmt.Errorf("penalty collateral release: validator %s lacks an exited, complete collateral record", key)
		}
		if r.utxos == nil {
			return nil, fmt.Errorf("penalty collateral release: UTXO set unavailable")
		}
		lots := append([]StakeCollateralLot(nil), entry.CollateralLots...)
		for _, lot := range lots {
			utxoKey := UTXOKey{TxHash: lot.TxHash, OutputIndex: lot.OutputIndex}
			if lot.TxHash == (crypto.Hash32{}) || lot.Amount == 0 ||
				lot.MigrationVersion != 2 || lot.RecoveryOneTimePub == (crypto.Point32{}) {
				return nil, fmt.Errorf("penalty collateral release: malformed owner-recoverable lot")
			}
			if prior, duplicate := seen[utxoKey]; duplicate {
				return nil, fmt.Errorf("penalty collateral release: outpoint is shared by validators %s and %s", prior, key)
			}
			seen[utxoKey] = key
			if r.utxos.GetStaked(lot.TxHash, lot.OutputIndex) == nil {
				return nil, fmt.Errorf("penalty collateral release: lot %x:%d is not retained as staked",
					lot.TxHash[:8], lot.OutputIndex)
			}
		}
		candidates = append(candidates, releaseCandidate{entry: entry, lots: lots})
	}

	if len(candidates) == 0 {
		return nil, nil
	}
	keys := make([]UTXOKey, 0, len(seen))
	for _, candidate := range candidates {
		for _, lot := range candidate.lots {
			keys = append(keys, UTXOKey{TxHash: lot.TxHash, OutputIndex: lot.OutputIndex})
		}
	}
	released, err := r.utxos.ReleaseStakedBatch(keys)
	if err != nil {
		return nil, fmt.Errorf("penalty collateral release: return retained UTXOs: %w", err)
	}
	for _, candidate := range candidates {
		candidate.entry.CollateralLots = nil
		candidate.entry.StakeNAPR = 0
		candidate.entry.UnbondingQueue = nil
		candidate.entry.MaturedUnbondingQueue = nil
		candidate.entry.UnbondEndBlock = 0
		candidate.entry.PenaltyCollateralUnlockHeight = 0
	}
	return released, nil
}
