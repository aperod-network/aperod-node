package core

import (
	"testing"

	"github.com/aperod/aperod/crypto"
)

func TestPlanStakeCollateralPenaltyLotsUsesAggregateFloorAndStableTies(t *testing.T) {
	lots := []StakeCollateralLot{
		{TxHash: crypto.HashBytes([]byte("lot-a")), OutputIndex: 0, Amount: 17},
		{TxHash: crypto.HashBytes([]byte("lot-b")), OutputIndex: 1, Amount: 29},
		{TxHash: crypto.HashBytes([]byte("lot-c")), OutputIndex: 2, Amount: 54},
	}

	exposure, cuts, err := planStakeCollateralPenaltyLots(lots, 23)
	if err != nil {
		t.Fatal(err)
	}
	if exposure != 100 {
		t.Fatalf("exposure = %d, want 100", exposure)
	}
	var burned, remaining uint64
	for _, cut := range cuts {
		burned += cut.burn
		remaining += cut.remaining
	}
	if burned != 23 || remaining != 77 {
		t.Fatalf("aggregate burn/remainder = %d/%d, want 23/77", burned, remaining)
	}
	want := map[UTXOKey]uint64{
		{TxHash: lots[0].TxHash, OutputIndex: lots[0].OutputIndex}: 4,
		{TxHash: lots[1].TxHash, OutputIndex: lots[1].OutputIndex}: 7,
		{TxHash: lots[2].TxHash, OutputIndex: lots[2].OutputIndex}: 12,
	}
	for _, cut := range cuts {
		key := UTXOKey{TxHash: cut.lot.TxHash, OutputIndex: cut.lot.OutputIndex}
		if cut.burn != want[key] {
			t.Errorf("burn for %x:%d = %d, want %d", key.TxHash[:4], key.OutputIndex, cut.burn, want[key])
		}
	}

	reversed := []StakeCollateralLot{lots[2], lots[0], lots[1]}
	_, reversedCuts, err := planStakeCollateralPenaltyLots(reversed, 23)
	if err != nil {
		t.Fatal(err)
	}
	for i := range cuts {
		if cuts[i].lot.TxHash != reversedCuts[i].lot.TxHash ||
			cuts[i].lot.OutputIndex != reversedCuts[i].lot.OutputIndex ||
			cuts[i].burn != reversedCuts[i].burn {
			t.Fatalf("caller order changed canonical allocation at index %d", i)
		}
	}
}

func TestPlanStakeCollateralPenaltyLotsRejectsInvalidTotalsAndCapsAtCollateral(t *testing.T) {
	lots := []StakeCollateralLot{
		{TxHash: crypto.HashBytes([]byte("lot-a")), Amount: 5},
		{TxHash: crypto.HashBytes([]byte("lot-b")), Amount: 7},
	}
	if _, _, err := planStakeCollateralPenaltyLots(lots, 13); err == nil {
		t.Fatal("penalty greater than collateral was accepted")
	}
	if _, _, err := planStakeCollateralPenaltyLots([]StakeCollateralLot{lots[0], lots[0]}, 1); err == nil {
		t.Fatal("duplicate collateral outpoint was accepted")
	}

	exposure, cuts, err := planStakeCollateralPenaltyLots(lots, 12)
	if err != nil {
		t.Fatal(err)
	}
	var burned, leftover uint64
	for _, cut := range cuts {
		burned += cut.burn
		leftover += cut.remaining
	}
	if exposure != 12 || burned != 12 || leftover != 0 {
		t.Fatalf("full penalty = exposure %d, burned %d, left %d; want 12/12/0", exposure, burned, leftover)
	}
}

func TestPlanStakeCollateralPenaltyLotsHandlesUint64Totals(t *testing.T) {
	lots := []StakeCollateralLot{
		{TxHash: crypto.HashBytes([]byte("max-half-a")), Amount: ^uint64(0) / 2},
		{TxHash: crypto.HashBytes([]byte("max-half-b")), Amount: ^uint64(0) - (^uint64(0) / 2)},
	}
	exposure, cuts, err := planStakeCollateralPenaltyLots(lots, ^uint64(0)/4096)
	if err != nil {
		t.Fatal(err)
	}
	if exposure != ^uint64(0) {
		t.Fatalf("exposure = %d, want %d", exposure, ^uint64(0))
	}
	var burned uint64
	for _, cut := range cuts {
		burned += cut.burn
	}
	if burned != ^uint64(0)/4096 {
		t.Fatalf("burned = %d, want %d", burned, ^uint64(0)/4096)
	}
}
