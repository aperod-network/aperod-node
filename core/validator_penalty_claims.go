package core

import (
	"fmt"
	"math/big"
	"math/bits"
	"sort"
)

// planValidatorPenaltyClaims proportionally reduces active stake and every
// pending or matured withdrawal claim by one aggregate debit. It preserves
// queue heights and uses the bucket's canonical registry order to break equal
// fractional remainders.
func planValidatorPenaltyClaims(
	entry *ValidatorEntry,
	penalty uint64,
) (exposure uint64, after *ValidatorEntry, err error) {
	if entry == nil {
		return 0, nil, fmt.Errorf("validator penalty claims: entry required")
	}
	bucketCount, err := validatorPenaltyClaimBucketCount(
		len(entry.UnbondingQueue), len(entry.MaturedUnbondingQueue),
	)
	if err != nil {
		return 0, nil, err
	}
	after = cloneValidatorEntry(entry)
	buckets := make([]uint64, bucketCount)
	buckets[0] = entry.StakeNAPR
	for i, request := range entry.UnbondingQueue {
		buckets[1+i] = request.Amount
	}
	maturedOffset := 1 + len(entry.UnbondingQueue)
	for i, request := range entry.MaturedUnbondingQueue {
		buckets[maturedOffset+i] = request.Amount
	}

	for _, amount := range buckets {
		next, carry := bits.Add64(exposure, amount, 0)
		if carry != 0 {
			return 0, nil, fmt.Errorf("validator penalty claims: exposure overflows uint64")
		}
		exposure = next
	}
	if penalty > exposure {
		return 0, nil, fmt.Errorf("validator penalty claims: debit %d exceeds claims %d", penalty, exposure)
	}
	if exposure == 0 {
		return 0, after, nil
	}

	allocated := uint64(0)
	remainders := make([]uint64, len(buckets))
	for i, amount := range buckets {
		product := new(big.Int).Mul(new(big.Int).SetUint64(amount), new(big.Int).SetUint64(penalty))
		quotient, remainder := new(big.Int), new(big.Int)
		quotient.QuoRem(product, new(big.Int).SetUint64(exposure), remainder)
		if !quotient.IsUint64() || !remainder.IsUint64() {
			return 0, nil, fmt.Errorf("validator penalty claims: allocation exceeds uint64")
		}
		buckets[i] -= quotient.Uint64()
		remainders[i] = remainder.Uint64()
		next, carry := bits.Add64(allocated, quotient.Uint64(), 0)
		if carry != 0 {
			return 0, nil, fmt.Errorf("validator penalty claims: allocated total overflows uint64")
		}
		allocated = next
	}

	order := make([]int, len(buckets))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(i, j int) bool {
		if remainders[order[i]] != remainders[order[j]] {
			return remainders[order[i]] > remainders[order[j]]
		}
		return order[i] < order[j]
	})
	unallocated := penalty - allocated
	if unallocated > uint64(len(order)) {
		return 0, nil, fmt.Errorf("validator penalty claims: invalid rounding remainder")
	}
	for _, index := range order[:unallocated] {
		if remainders[index] == 0 || buckets[index] == 0 {
			return 0, nil, fmt.Errorf("validator penalty claims: invalid remainder recipient")
		}
		buckets[index]--
	}

	after.StakeNAPR = buckets[0]
	for i := range after.UnbondingQueue {
		after.UnbondingQueue[i].Amount = buckets[1+i]
	}
	for i := range after.MaturedUnbondingQueue {
		after.MaturedUnbondingQueue[i].Amount = buckets[maturedOffset+i]
	}
	return exposure, after, nil
}

func validatorPenaltyClaimBucketCount(unbondingCount, maturedCount int) (int, error) {
	maxInt := int(^uint(0) >> 1)
	maxBuckets := maxInt / 8 // buckets and remainders are uint64 slices.
	if unbondingCount < 0 || maturedCount < 0 ||
		unbondingCount > maxBuckets-1 ||
		maturedCount > maxBuckets-1-unbondingCount {
		return 0, fmt.Errorf("validator penalty claims: bucket allocation size overflows int")
	}
	return 1 + unbondingCount + maturedCount, nil
}
