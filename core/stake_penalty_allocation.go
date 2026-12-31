package core

import (
	"bytes"
	"fmt"
	"math/big"
	"math/bits"
	"sort"
)

// planStakeCollateralPenaltyLots allocates one caller-computed aggregate
// penalty across exact retained collateral outpoints. It uses floor shares,
// then distributes the remaining nAPRO by largest fractional remainder;
// canonical outpoint order breaks ties. This helper does not authorize an
// offense, choose a penalty, or mutate consensus state.
func planStakeCollateralPenaltyLots(
	lots []StakeCollateralLot,
	penalty uint64,
) (exposure uint64, cuts []stakeCollateralLotSlashCut, err error) {
	if len(lots) == 0 {
		return 0, nil, fmt.Errorf("stake penalty lots: retained collateral required")
	}

	cuts = make([]stakeCollateralLotSlashCut, len(lots))
	seen := make(map[UTXOKey]struct{}, len(lots))
	for i, lot := range lots {
		if lot.TxHash == ([32]byte{}) || lot.Amount == 0 {
			return 0, nil, fmt.Errorf("stake penalty lots: malformed collateral")
		}
		key := UTXOKey{TxHash: lot.TxHash, OutputIndex: lot.OutputIndex}
		if _, duplicate := seen[key]; duplicate {
			return 0, nil, fmt.Errorf("stake penalty lots: duplicate collateral outpoint")
		}
		seen[key] = struct{}{}

		next, carry := bits.Add64(exposure, lot.Amount, 0)
		if carry != 0 {
			return 0, nil, fmt.Errorf("stake penalty lots: collateral total overflows uint64")
		}
		exposure = next
		cuts[i].lot = lot
	}
	if penalty > exposure {
		return 0, nil, fmt.Errorf("stake penalty lots: penalty %d exceeds retained collateral %d", penalty, exposure)
	}

	total := new(big.Int).SetUint64(exposure)
	penaltyBig := new(big.Int).SetUint64(penalty)
	allocated := uint64(0)
	for i := range cuts {
		product := new(big.Int).Mul(new(big.Int).SetUint64(cuts[i].lot.Amount), penaltyBig)
		quotient, remainder := new(big.Int), new(big.Int)
		quotient.QuoRem(product, total, remainder)
		if !quotient.IsUint64() || !remainder.IsUint64() {
			return 0, nil, fmt.Errorf("stake penalty lots: allocation exceeds supported integer range")
		}
		cuts[i].burn = quotient.Uint64()
		cuts[i].remaining = cuts[i].lot.Amount - cuts[i].burn
		cuts[i].remainder = remainder.Uint64()
		next, carry := bits.Add64(allocated, cuts[i].burn, 0)
		if carry != 0 {
			return 0, nil, fmt.Errorf("stake penalty lots: allocated amount overflows uint64")
		}
		allocated = next
	}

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

	unallocated := penalty - allocated
	if unallocated > uint64(len(priorities)) {
		return 0, nil, fmt.Errorf("stake penalty lots: invalid aggregate remainder")
	}
	for _, index := range priorities[:unallocated] {
		if cuts[index].remainder == 0 || cuts[index].remaining == 0 {
			return 0, nil, fmt.Errorf("stake penalty lots: invalid remainder allocation")
		}
		cuts[index].burn++
		cuts[index].remaining--
	}
	return exposure, cuts, nil
}
