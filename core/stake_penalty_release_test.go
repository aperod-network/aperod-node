package core

import (
	"testing"

	"github.com/aperod/aperod/crypto"
)

func schedulePenaltyCollateralRelease(
	t *testing.T,
	registry *ValidatorRegistry,
	utxos *UTXOSet,
	public crypto.ValidatorPubKey,
	height uint64,
) {
	t.Helper()
	registry.mu.Lock()
	defer registry.mu.Unlock()
	entry := registry.validators[public.Hex()]
	if entry == nil {
		t.Fatal("validator entry missing")
		return
	}
	entry.Status = ValidatorExited
	entry.StakeNAPR = 0
	entry.UnbondingQueue = nil
	entry.MaturedUnbondingQueue = nil
	entry.PenaltyCollateralUnlockHeight = height
	for i := range entry.CollateralLots {
		u := utxos.GetStaked(entry.CollateralLots[i].TxHash, entry.CollateralLots[i].OutputIndex)
		if u == nil {
			t.Fatal("fixture collateral is not staked")
			return
		}
		entry.CollateralLots[i].MigrationVersion = 2
		entry.CollateralLots[i].RecoveryOneTimePub = u.OneTimePub
	}
}

func TestPenaltyCollateralReleaseIsHeightBoundReversibleAndReplayable(t *testing.T) {
	registry, utxos, public := retainedSlashCollateralFixture(t)
	schedulePenaltyCollateralRelease(t, registry, utxos, public, 20)
	beforeRegistry := registry.TakeSnapshot()
	beforeUTXOs := utxos.TakeSnapshot()
	lot := beforeRegistry.Validators[public.Hex()].CollateralLots[0]

	if _, err := registry.ApplyBlockStakeTxs(nil, 19); err != nil {
		t.Fatalf("pre-maturity block rejected: %v", err)
	}
	if !utxos.IsStaked(lot.TxHash, lot.OutputIndex) || utxos.Get(lot.TxHash, lot.OutputIndex) != nil {
		t.Fatal("penalty collateral became spendable before its unlock height")
	}

	rollback, err := registry.ApplyBlockStakeTxs(nil, 20)
	if err != nil {
		t.Fatalf("matured collateral release failed: %v", err)
	}
	if utxos.IsStaked(lot.TxHash, lot.OutputIndex) || utxos.Get(lot.TxHash, lot.OutputIndex) == nil {
		t.Fatal("matured penalty collateral did not return to the active UTXO set")
	}
	entry, ok := registry.GetEntry(public)
	if !ok || entry.PenaltyCollateralUnlockHeight != 0 || len(entry.CollateralLots) != 0 ||
		entry.StakeNAPR != 0 || entry.Status != ValidatorExited {
		t.Fatalf("registry did not close the released collateral record: %+v", entry)
	}

	rollback()
	if !utxos.IsStaked(lot.TxHash, lot.OutputIndex) || utxos.Get(lot.TxHash, lot.OutputIndex) != nil {
		t.Fatal("rollback did not restore released collateral to the staked set")
	}
	entry, ok = registry.GetEntry(public)
	if !ok || entry.PenaltyCollateralUnlockHeight != 20 || len(entry.CollateralLots) != 1 {
		t.Fatalf("rollback did not restore the scheduled registry record: %+v", entry)
	}

	replayRegistry := NewValidatorRegistry()
	replayRegistry.RestoreFromSnapshot(beforeRegistry)
	replayUTXOs := NewUTXOSet()
	replayUTXOs.RestoreFromSnapshot(beforeUTXOs)
	replayRegistry.SetUTXOSet(replayUTXOs)
	if err := replayRegistry.ReplayBlockStakeTxs(nil, 19); err != nil {
		t.Fatalf("replay before maturity failed: %v", err)
	}
	if err := replayRegistry.ReplayBlockStakeTxs(nil, 20); err != nil {
		t.Fatalf("replay of matured release failed: %v", err)
	}
	if replayUTXOs.IsStaked(lot.TxHash, lot.OutputIndex) ||
		replayUTXOs.Get(lot.TxHash, lot.OutputIndex) == nil {
		t.Fatal("canonical replay did not return matured collateral to the active set")
	}
}

func TestPenaltyCollateralReleaseWaitsForIncompleteSlashAndFailsAtomically(t *testing.T) {
	registry, utxos, public := retainedSlashCollateralFixture(t)
	schedulePenaltyCollateralRelease(t, registry, utxos, public, 20)
	entry := registry.validators[public.Hex()]

	pendingEvent := crypto.HashStr("pending-slash-event")
	registry.mu.Lock()
	registry.slashedEvents = map[crypto.Hash32]*SlashedEventRecord{
		pendingEvent: {
			EventID:      pendingEvent,
			ValidatorPub: append(crypto.ValidatorPubKey(nil), public...),
			Completed:    false,
		},
	}
	registry.mu.Unlock()
	lot := entry.CollateralLots[0]
	if _, err := registry.ApplyBlockStakeTxs(nil, 20); err != nil {
		t.Fatalf("incomplete slash should delay, not fail, release: %v", err)
	}
	if !utxos.IsStaked(lot.TxHash, lot.OutputIndex) {
		t.Fatal("collateral released while a slash event remained incomplete")
	}

	registry.mu.Lock()
	delete(registry.slashedEvents, pendingEvent)
	// Add a second claimed lot with no corresponding staked output. The release
	// preflight must reject the entire batch without releasing the valid first lot.
	missing := entry.CollateralLots[0]
	missing.TxHash = crypto.HashStr("missing-release-lot")
	missing.OutputIndex = 9
	entry.CollateralLots = append(entry.CollateralLots, missing)
	registry.mu.Unlock()

	if _, err := registry.ApplyBlockStakeTxs(nil, 20); err == nil {
		t.Fatal("release accepted a missing staked collateral output")
	}
	if !utxos.IsStaked(lot.TxHash, lot.OutputIndex) || utxos.Get(lot.TxHash, lot.OutputIndex) != nil {
		t.Fatal("failed release partially exposed a valid collateral output")
	}
	entryAfter, ok := registry.GetEntry(public)
	if !ok || entryAfter.PenaltyCollateralUnlockHeight != 20 || len(entryAfter.CollateralLots) != 2 {
		t.Fatalf("failed release changed registry state: %+v", entryAfter)
	}
}

func TestReleaseStakedBatchValidatesAllOutpointsBeforeMutation(t *testing.T) {
	registry, utxos, public := retainedSlashCollateralFixture(t)
	entry, ok := registry.GetEntry(public)
	if !ok || len(entry.CollateralLots) != 1 {
		t.Fatal("fixture validator collateral missing")
	}
	lot := entry.CollateralLots[0]
	missing := UTXOKey{TxHash: crypto.HashStr("missing-batch-output"), OutputIndex: 3}
	if _, err := utxos.ReleaseStakedBatch([]UTXOKey{
		{TxHash: lot.TxHash, OutputIndex: lot.OutputIndex},
		missing,
	}); err == nil {
		t.Fatal("batch with a missing outpoint was accepted")
	}
	if !utxos.IsStaked(lot.TxHash, lot.OutputIndex) || utxos.Get(lot.TxHash, lot.OutputIndex) != nil {
		t.Fatal("failed batch partially returned its valid outpoint")
	}
	released, err := utxos.ReleaseStakedBatch([]UTXOKey{{
		TxHash: lot.TxHash, OutputIndex: lot.OutputIndex,
	}})
	if err != nil || len(released) != 1 {
		t.Fatalf("valid single-output batch failed: outputs=%d err=%v", len(released), err)
	}
	if utxos.IsStaked(lot.TxHash, lot.OutputIndex) || utxos.Get(lot.TxHash, lot.OutputIndex) == nil {
		t.Fatal("valid batch did not atomically restore the active output")
	}
}
