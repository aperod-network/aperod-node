package core

import (
	"math"
	"strings"
	"testing"
)

func TestPlanValidatorPenaltyClaimsIncludesEveryWithdrawalStage(t *testing.T) {
	entry := &ValidatorEntry{
		StakeNAPR: 101,
		UnbondingQueue: []UnbondingEntry{
			{Amount: 50, EndBlock: 100},
			{Amount: 25, EndBlock: 200},
		},
		MaturedUnbondingQueue: []UnbondingEntry{
			{Amount: 24, EndBlock: 50},
		},
	}
	exposure, after, err := planValidatorPenaltyClaims(entry, 20)
	if err != nil {
		t.Fatal(err)
	}
	if exposure != 200 || after.StakeNAPR != 91 ||
		after.UnbondingQueue[0] != (UnbondingEntry{Amount: 45, EndBlock: 100}) ||
		after.UnbondingQueue[1] != (UnbondingEntry{Amount: 22, EndBlock: 200}) ||
		after.MaturedUnbondingQueue[0] != (UnbondingEntry{Amount: 22, EndBlock: 50}) {
		t.Fatalf("proportional claim reduction = exposure %d, entry %+v", exposure, after)
	}
	if entry.StakeNAPR != 101 || entry.UnbondingQueue[0].Amount != 50 ||
		entry.MaturedUnbondingQueue[0].Amount != 24 {
		t.Fatal("penalty planning mutated the source registry entry")
	}
}

func TestPlanValidatorPenaltyClaimsBoundariesAndOverflow(t *testing.T) {
	for _, test := range []struct {
		name    string
		entry   *ValidatorEntry
		penalty uint64
		wantErr bool
	}{
		{"zero", &ValidatorEntry{}, 0, false},
		{"full-burn", &ValidatorEntry{StakeNAPR: 8, UnbondingQueue: []UnbondingEntry{{Amount: 5}}}, 13, false},
		{"over-claims", &ValidatorEntry{StakeNAPR: 8}, 9, true},
		{"overflow", &ValidatorEntry{StakeNAPR: math.MaxUint64, UnbondingQueue: []UnbondingEntry{{Amount: 1}}}, 1, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, after, err := planValidatorPenaltyClaims(test.entry, test.penalty)
			if (err != nil) != test.wantErr {
				t.Fatalf("error = %v, wantErr %t", err, test.wantErr)
			}
			if err == nil && test.name == "full-burn" &&
				(after.StakeNAPR != 0 || after.UnbondingQueue[0].Amount != 0) {
				t.Fatalf("full debit left claims: %+v", after)
			}
		})
	}
}

func TestValidatorPenaltyClaimBucketCountRejectsOverflow(t *testing.T) {
	maxInt := int(^uint(0) >> 1)
	maxBuckets := maxInt / 8
	for _, test := range []struct {
		name, wantError string
		unbonding       int
		matured         int
		wantCount       int
	}{
		{name: "empty", wantCount: 1},
		{name: "combined allocation limit", unbonding: maxBuckets - 2, matured: 1, wantCount: maxBuckets},
		{name: "negative unbonding length", unbonding: -1, wantError: "overflows int"},
		{name: "negative matured length", matured: -1, wantError: "overflows int"},
		{name: "uint64 allocation size overflow", unbonding: maxBuckets, wantError: "overflows int"},
		{name: "combined length overflow", unbonding: maxBuckets - 2, matured: 2, wantError: "overflows int"},
	} {
		t.Run(test.name, func(t *testing.T) {
			count, err := validatorPenaltyClaimBucketCount(test.unbonding, test.matured)
			if test.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("error = %v, want substring %q", err, test.wantError)
				}
				return
			}
			if err != nil || count != test.wantCount {
				t.Fatalf("count = %d, error = %v, want %d", count, err, test.wantCount)
			}
		})
	}
}
