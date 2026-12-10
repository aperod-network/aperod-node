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

func TestMaturedPartialClaimIsRetainedWhileBackingUTXOStaysStaked(t *testing.T) {
	_, validatorPub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	_, ownerPub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	_, txPub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	const amount = MinStakeNAPR + 10
	const claim = uint64(10)
	const maturity = uint64(200)
	txHash := crypto.HashStr("matured-partial-stake-claim")
	blind := crypto.BlindFactor{9}
	commitment, err := crypto.Commit(amount, blind)
	if err != nil {
		t.Fatal(err)
	}
	var oneTimePub, txPublic crypto.Point32
	copy(oneTimePub[:], ownerPub)
	copy(txPublic[:], txPub)

	utxos := NewUTXOSet()
	utxos.Add(&UTXO{
		TxHash: txHash, OutputIndex: 0, OneTimePub: oneTimePub,
		TxPubKey: txPublic, AmountCommit: commitment, BlockHeight: 1,
	})
	if err := utxos.MarkStaked(txHash, 0); err != nil {
		t.Fatal(err)
	}

	registry := NewValidatorRegistry()
	registry.utxos = utxos
	registry.validators[validatorPub.Hex()] = &ValidatorEntry{
		PubKey: validatorPub, StakeNAPR: amount - claim, Status: ValidatorActive,
		UnbondingQueue:            []UnbondingEntry{{Amount: claim, EndBlock: maturity}},
		StakeDepositIndexComplete: true,
		CollateralLots: []StakeCollateralLot{{
			TxHash: txHash, OutputIndex: 0, Amount: amount, Blind: blind, DepositHeight: 1,
		}},
	}

	registry.UpdateEpoch(maturity)
	entry, ok := registry.GetEntry(validatorPub)
	if !ok || len(entry.UnbondingQueue) != 0 || len(entry.MaturedUnbondingQueue) != 1 ||
		entry.MaturedUnbondingQueue[0] != (UnbondingEntry{Amount: claim, EndBlock: maturity}) {
		t.Fatalf("matured claim was not retained: %+v", entry)
	}
	if !utxos.IsStaked(txHash, 0) || utxos.Get(txHash, 0) != nil {
		t.Fatal("maturity metadata incorrectly unlocked the backing UTXO")
	}
}
