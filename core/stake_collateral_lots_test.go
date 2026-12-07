package core

import (
	"encoding/json"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func TestStakeCollateralLotsPersistExactDepositBacking(t *testing.T) {
	_, pub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	lot := StakeCollateralLot{
		TxHash:        crypto.HashStr("stake-collateral-lot"),
		OutputIndex:   3,
		Amount:        MinStakeNAPR,
		Blind:         crypto.BlindFactor{7},
		DepositHeight: 100,
	}
	registry := NewValidatorRegistry()
	registry.mu.Lock()
	err = registry.applyDepositWithCollateralLocked(pub.Hex(), pub, lot.Amount, lot.DepositHeight, lot)
	registry.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := func() error {
		registry.mu.Lock()
		defer registry.mu.Unlock()
		return registry.applyDepositWithCollateralLocked(pub.Hex(), pub, lot.Amount, lot.DepositHeight, lot)
	}(); err == nil {
		t.Fatal("duplicate collateral outpoint was indexed twice")
	}
	before := registry.TakeSnapshot()
	entry := before.Validators[pub.Hex()]
	if !registry.CollateralIndexComplete() || entry == nil || !entry.StakeDepositIndexComplete ||
		entry.StakeNAPR != lot.Amount || len(entry.CollateralLots) != 1 ||
		entry.CollateralLots[0] != lot {
		t.Fatalf("snapshot did not retain exact collateral lot: %+v", before)
	}
	entry.CollateralLots[0].Amount++
	if got := registry.TakeSnapshot().Validators[pub.Hex()].CollateralLots[0]; got != lot {
		t.Fatal("mutating a returned snapshot changed live collateral metadata")
	}
	entryFromGetter, ok := registry.GetEntry(pub)
	if !ok {
		t.Fatal("validator entry disappeared")
	}
	entryFromGetter.CollateralLots[0].Amount++
	allEntries := registry.AllEntries()
	allEntries[0].CollateralLots[0].Amount++
	if got := registry.TakeSnapshot().Validators[pub.Hex()].CollateralLots[0]; got != lot {
		t.Fatal("read-only registry query exposed mutable collateral metadata")
	}

	raw, err := json.Marshal(registry.TakeSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	var decoded RegistrySnapshot
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	reopened := NewValidatorRegistry()
	reopened.RestoreFromSnapshot(decoded)
	after := reopened.TakeSnapshot()
	if !reopened.CollateralIndexComplete() ||
		!after.Validators[pub.Hex()].StakeDepositIndexComplete ||
		after.Validators[pub.Hex()].CollateralLots[0] != lot {
		t.Fatal("collateral metadata did not survive snapshot serialization/reopen")
	}
}

func TestLegacyRegistrySnapshotFailsCollateralCompletenessClosed(t *testing.T) {
	_, pub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	legacy := RegistrySnapshot{
		Validators: map[string]*ValidatorEntry{
			pub.Hex(): {PubKey: pub, StakeNAPR: MinStakeNAPR, Status: ValidatorActive},
		},
	}
	registry := NewValidatorRegistry()
	registry.RestoreFromSnapshot(legacy)
	if registry.CollateralIndexComplete() {
		t.Fatal("legacy snapshot without collateral outpoints was treated as complete")
	}
}
