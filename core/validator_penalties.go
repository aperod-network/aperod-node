package core

import (
	"math/big"
)

const (
	// ValidatorInactivityLeakDelayEpochs is the first epoch boundary at which
	// inactivity penalties may be settled after finality has stopped.
	ValidatorInactivityLeakDelayEpochs uint64 = 4

	// ValidatorInactivityScoreBias matches the score update and penalty scale
	// used by the Ethereum-style inactivity leak.
	ValidatorInactivityScoreBias uint64 = 4

	// ValidatorInactivityPenaltyQuotient is the integer denominator used by
	// the inactivity penalty. The score bias is applied separately.
	ValidatorInactivityPenaltyQuotient uint64 = 1 << 24

	// ValidatorSlashingBasePenaltyQuotient gives the initial double-block-sign
	// penalty as 1/4096 of effective collateral.
	ValidatorSlashingBasePenaltyQuotient uint64 = 4096

	// ValidatorSlashingCorrelationMultiplier caps a correlated penalty at the
	// offender's effective collateral once the slashed share reaches one third.
	ValidatorSlashingCorrelationMultiplier uint64 = 3

	// ValidatorSlashingCorrelationDelayEpochs is the midpoint at which the
	// correlated penalty is determined. Aperod epochs contain 100 blocks; this
	// value corresponds to 18 days at the 3-second Mainnet target interval.
	ValidatorSlashingCorrelationDelayEpochs uint64 = 5_184

	// ValidatorSlashingWithdrawalDelayEpochs is the forced-exit hold. At 100
	// blocks per epoch and a 3-second target interval it corresponds to 36 days.
	ValidatorSlashingWithdrawalDelayEpochs uint64 = 10_368

	// ValidatorInactivityScoreCap prevents unbounded state growth. At this
	// value the calculated penalty reaches the remaining collateral.
	ValidatorInactivityScoreCap uint64 = ValidatorInactivityScoreBias * ValidatorInactivityPenaltyQuotient
)

// UpdateValidatorInactivityScore advances one epoch of a validator's score.
// An epoch with no canonical participation adds four; a participating epoch
// recovers one point. The result is bounded for deterministic state storage.
func UpdateValidatorInactivityScore(score uint64, participated bool) uint64 {
	if participated {
		if score == 0 {
			return 0
		}
		return score - 1
	}
	if score >= ValidatorInactivityScoreCap-ValidatorInactivityScoreBias {
		return ValidatorInactivityScoreCap
	}
	return score + ValidatorInactivityScoreBias
}

// ValidatorInactivityPenaltyNAPR returns the canonical integer penalty for
// remaining collateral and inactivity score. It uses floor division and never
// returns more than the collateral supplied by the caller.
func ValidatorInactivityPenaltyNAPR(collateralNAPR, inactivityScore uint64) uint64 {
	if collateralNAPR == 0 || inactivityScore == 0 {
		return 0
	}
	denominator := ValidatorInactivityScoreBias * ValidatorInactivityPenaltyQuotient
	if inactivityScore >= denominator {
		return collateralNAPR
	}
	numerator := new(big.Int).SetUint64(collateralNAPR)
	numerator.Mul(numerator, new(big.Int).SetUint64(inactivityScore))
	numerator.Quo(numerator, new(big.Int).SetUint64(denominator))
	if !numerator.IsUint64() {
		return collateralNAPR
	}
	penalty := numerator.Uint64()
	if penalty > collateralNAPR {
		return collateralNAPR
	}
	return penalty
}

// ValidatorDoubleBlockBasePenaltyNAPR returns the immediate 1/4096 penalty
// for a verified conflicting block-signature offense.
func ValidatorDoubleBlockBasePenaltyNAPR(effectiveCollateralNAPR uint64) uint64 {
	return effectiveCollateralNAPR / ValidatorSlashingBasePenaltyQuotient
}

// ValidatorCorrelationPenaltyNAPR calculates the delayed correlated penalty:
// min(3 * slashed share, 1) * offender effective collateral. totalSlashedNAPR
// and totalActiveNAPR must be snapshots for the same canonical correlation
// window. A zero active balance fails closed to zero.
func ValidatorCorrelationPenaltyNAPR(
	offenderCollateralNAPR, totalSlashedNAPR, totalActiveNAPR uint64,
) uint64 {
	if offenderCollateralNAPR == 0 || totalSlashedNAPR == 0 || totalActiveNAPR == 0 {
		return 0
	}
	numerator := new(big.Int).SetUint64(totalSlashedNAPR)
	numerator.Mul(numerator, new(big.Int).SetUint64(ValidatorSlashingCorrelationMultiplier))
	denominator := new(big.Int).SetUint64(totalActiveNAPR)
	if numerator.Cmp(denominator) >= 0 {
		return offenderCollateralNAPR
	}
	numerator.Mul(numerator, new(big.Int).SetUint64(offenderCollateralNAPR))
	numerator.Quo(numerator, denominator)
	if !numerator.IsUint64() {
		return offenderCollateralNAPR
	}
	penalty := numerator.Uint64()
	if penalty > offenderCollateralNAPR {
		return offenderCollateralNAPR
	}
	return penalty
}

// ValidatorTotalSlashBurnNAPR combines the immediate and delayed penalties
// while enforcing the 100% cap against the collateral at the offense.
func ValidatorTotalSlashBurnNAPR(
	offenseCollateralNAPR, basePenaltyNAPR, correlationPenaltyNAPR uint64,
) uint64 {
	if basePenaltyNAPR >= offenseCollateralNAPR ||
		correlationPenaltyNAPR >= offenseCollateralNAPR-basePenaltyNAPR {
		return offenseCollateralNAPR
	}
	return basePenaltyNAPR + correlationPenaltyNAPR
}
