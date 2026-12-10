package core

import (
	"bytes"
	"fmt"
	"math/bits"
	"sort"
)

// stakeSlashPlan is a pure accounting preview, NOT evidence authorization or a
// canonical receipt. Nothing currently calls it from transaction processing.
// An activation-gated consensus transition must authenticate evidence, select
// still-locked collateral and persist its replay fence before using this plan.
type stakeSlashPlan struct {
	exposure       uint64
	penalty        uint64
	remaining      uint64
	stakeRemaining uint64
	queueRemaining []UnbondingEntry
}

// planStakeSlash previews a floor-rounded ten-percent penalty without
// multiplying uint64 amounts. The caller owns maturity/eligibility decisions;
// locked must contain only collateral still subject to a penalty.
//
// All selected collateral contributes to one total, not independently rounded
// penalties: splitting collateral into small unbonding entries must not reduce
// the aggregate penalty. Distribute the remaining indivisible units by largest
// fractional remainder, with stable ties (stake, then queue order). Every bucket
// loses either floor(amount/10) or ceil(amount/10), while the total loses exactly
// floor(total/10). Input entries and their release heights remain unchanged.
func planStakeSlash(stake uint64, locked []UnbondingEntry) (stakeSlashPlan, error) {
	p := stakeSlashPlan{exposure: stake, stakeRemaining: stake - stake/10}
	allocated := stake / 10
	if locked != nil {
		p.queueRemaining = make([]UnbondingEntry, len(locked))
		copy(p.queueRemaining, locked)
	}
	for i, entry := range locked {
		var carry uint64
		p.exposure, carry = bits.Add64(p.exposure, entry.Amount, 0)
		if carry != 0 {
			return stakeSlashPlan{}, fmt.Errorf("stake slash: total locked collateral overflows uint64")
		}
		cut := entry.Amount / 10
		// The already-checked exposure bounds this sum of partial quotients.
		allocated += cut
		p.queueRemaining[i].Amount -= cut
	}
	p.penalty = p.exposure / 10
	p.remaining = p.exposure - p.penalty
	unallocated := p.penalty - allocated
	// There are only nine nonzero remainder classes. This avoids sorting or
	// an additional allocation proportional to the number of queued requests.
	for remainder := uint64(9); remainder > 0 && unallocated > 0; remainder-- {
		if stake%10 == remainder {
			p.stakeRemaining--
			unallocated--
		}
		for i, entry := range locked {
			if unallocated == 0 {
				break
			}
			if entry.Amount%10 == remainder {
				p.queueRemaining[i].Amount--
				unallocated--
			}
		}
	}
	if unallocated != 0 {
		return stakeSlashPlan{}, fmt.Errorf("stake slash: unallocated rounding remainder")
	}
	return p, nil
}

type stakeCollateralLotSlashCut struct {
	lot       StakeCollateralLot
	burn      uint64
	remaining uint64
	remainder uint64
}

// planStakeCollateralSlashLots allocates one aggregate floor-rounded 10%
// penalty across the exact retained UTXOs. Canonical outpoint order breaks
// equal-remainder ties, so caller order cannot change the resulting outputs.
// This is accounting only; it does not authenticate evidence or mutate state.
func planStakeCollateralSlashLots(
	lots []StakeCollateralLot,
) (exposure, burn uint64, cuts []stakeCollateralLotSlashCut, err error) {
	if len(lots) == 0 {
		return 0, 0, nil, fmt.Errorf("stake slash lots: retained collateral required")
	}
	cuts = make([]stakeCollateralLotSlashCut, len(lots))
	seen := make(map[UTXOKey]struct{}, len(lots))
	for i, lot := range lots {
		if lot.TxHash == ([32]byte{}) || lot.Amount == 0 {
			return 0, 0, nil, fmt.Errorf("stake slash lots: malformed collateral")
		}
		key := UTXOKey{TxHash: lot.TxHash, OutputIndex: lot.OutputIndex}
		if _, duplicate := seen[key]; duplicate {
			return 0, 0, nil, fmt.Errorf("stake slash lots: duplicate collateral outpoint")
		}
		seen[key] = struct{}{}
		nextExposure, carry := bits.Add64(exposure, lot.Amount, 0)
		if carry != 0 {
			return 0, 0, nil, fmt.Errorf("stake slash lots: collateral total overflows uint64")
		}
		exposure = nextExposure
		cuts[i] = stakeCollateralLotSlashCut{
			lot: lot, burn: lot.Amount / 10, remaining: lot.Amount - lot.Amount/10,
			remainder: lot.Amount % 10,
		}
	}
	burn = exposure / 10
	var allocated uint64
	for _, cut := range cuts {
		allocated += cut.burn
	}
	// Canonical output order is independent of caller and map iteration order.
	sort.Slice(cuts, func(i, j int) bool {
		if cmp := bytes.Compare(cuts[i].lot.TxHash[:], cuts[j].lot.TxHash[:]); cmp != 0 {
			return cmp < 0
		}
		return cuts[i].lot.OutputIndex < cuts[j].lot.OutputIndex
	})
	priorities := make([]int, len(cuts))
	for i := range priorities {
		priorities[i] = i
	}
	sort.Slice(priorities, func(i, j int) bool {
		a, b := cuts[priorities[i]], cuts[priorities[j]]
		if a.remainder != b.remainder {
			return a.remainder > b.remainder
		}
		if cmp := bytes.Compare(a.lot.TxHash[:], b.lot.TxHash[:]); cmp != 0 {
			return cmp < 0
		}
		return a.lot.OutputIndex < b.lot.OutputIndex
	})
	unallocated := burn - allocated
	if unallocated > uint64(len(priorities)) {
		return 0, 0, nil, fmt.Errorf("stake slash lots: invalid aggregate remainder")
	}
	for _, index := range priorities[:unallocated] {
		if cuts[index].remainder == 0 || cuts[index].remaining == 0 {
			return 0, 0, nil, fmt.Errorf("stake slash lots: invalid remainder allocation")
		}
		cuts[index].burn++
		cuts[index].remaining--
	}
	return exposure, burn, cuts, nil
}
