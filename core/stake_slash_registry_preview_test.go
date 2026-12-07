package core

import (
	"fmt"
	"math"
	"reflect"
	"sync"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func retainedSlashFixture() *ValidatorEntry {
	entry := &ValidatorEntry{
		PubKey: make(crypto.ValidatorPubKey, 32), Status: ValidatorActive,
		StakeNAPR: 191, ActivationEpoch: 7, StakeGeneration: 9, StakeAuthNonce: 3,
		UnbondingQueue:            []UnbondingEntry{{Amount: 90, EndBlock: 100}, {Amount: 19, EndBlock: 101}},
		StakeDepositIndexComplete: true,
	}
	setSlashFixtureCollateral(entry, true)
	return entry
}

func setSlashFixtureCollateral(entry *ValidatorEntry, includeStake bool) {
	entry.CollateralLots = nil
	if includeStake && entry.StakeNAPR > 0 {
		entry.CollateralLots = append(entry.CollateralLots, StakeCollateralLot{
			TxHash: crypto.HashStr("slash-fixture-stake"), Amount: entry.StakeNAPR, DepositHeight: 1,
		})
	}
	for i, pending := range entry.UnbondingQueue {
		if pending.Amount == 0 {
			continue
		}
		entry.CollateralLots = append(entry.CollateralLots, StakeCollateralLot{
			TxHash: crypto.HashStr(fmt.Sprintf("slash-fixture-unbonding-%d", i)),
			Amount: pending.Amount, DepositHeight: uint64(i + 2),
		})
	}
}

func copyRetainedSlashEntry(entry *ValidatorEntry) *ValidatorEntry {
	cloned := *entry
	if entry.PubKey != nil {
		cloned.PubKey = make(crypto.ValidatorPubKey, len(entry.PubKey))
		copy(cloned.PubKey, entry.PubKey)
	}
	if entry.UnbondingQueue != nil {
		cloned.UnbondingQueue = make([]UnbondingEntry, len(entry.UnbondingQueue))
		copy(cloned.UnbondingQueue, entry.UnbondingQueue)
	}
	if entry.CollateralLots != nil {
		cloned.CollateralLots = make([]StakeCollateralLot, len(entry.CollateralLots))
		copy(cloned.CollateralLots, entry.CollateralLots)
	}
	return &cloned
}

func TestRetainedStakeSlashLifecycleExposure(t *testing.T) {
	for _, status := range []ValidatorStatus{ValidatorPending, ValidatorActive, ValidatorUnbonding, ValidatorExited} {
		entry := retainedSlashFixture()
		entry.Status, entry.UnbondEndBlock = status, 100
		setSlashFixtureCollateral(entry, status != ValidatorExited)
		original := copyRetainedSlashEntry(entry)
		p, err := previewRetainedStakeSlash(entry)
		if err != nil {
			t.Fatal(err)
		}
		retained := entry.StakeNAPR
		if status == ValidatorExited {
			retained = 0
		}
		want, cuts, valid := referenceStakeSlash(retained, entry.UnbondingQueue)
		if !valid || p.accounting.penalty != want || p.accounting.exposure != retained+109 {
			t.Fatal("wrong aggregate exposure/penalty", status, p)
		}
		expected := copyRetainedSlashEntry(entry)
		if status != ValidatorExited {
			expected.StakeNAPR -= cuts[0]
		}
		for i := range expected.UnbondingQueue {
			expected.UnbondingQueue[i].Amount -= cuts[i+1]
		}
		if !reflect.DeepEqual(&p.after, expected) || !reflect.DeepEqual(entry, original) {
			t.Fatal("changed lifecycle/auth fields, release heights or input", status)
		}
		if p.after.Status != status {
			t.Fatal("preview changed eligibility")
		}
	}
}

func TestRetainedStakeSlashEpochReleaseBoundary(t *testing.T) {
	// Registry queue entries do not identify the exact collateral outpoints.
	// The aggregate preview may only run while indexed lots still exactly match
	// the retained exposure; once legacy UpdateEpoch drops queue metadata, it
	// must refuse to infer that collateral was actually released.
	entry := retainedSlashFixture()
	registry := NewValidatorRegistry()
	registry.validators["fixture"] = entry
	check := func(exposure uint64) {
		t.Helper()
		p, err := previewRetainedStakeSlash(entry)
		if err != nil || p.accounting.exposure != exposure || p.accounting.penalty != exposure/10 {
			t.Fatalf("wrong retained exposure: %+v %v", p, err)
		}
	}
	check(300) // Before the canonical epoch release, including at EndBlock.
	registry.UpdateEpoch(100)
	if _, err := previewRetainedStakeSlash(entry); err == nil {
		t.Fatal("preview treated dropped queue metadata as proof that collateral was released")
	}
	// At block 101 the engine does NOT call UpdateEpoch. The collateral index
	// still reflects both queued lots, so a stale registry view remains rejected.
	registry.UpdateEpoch(200)
	if _, err := previewRetainedStakeSlash(entry); err == nil {
		t.Fatal("preview accepted collateral after legacy queue metadata was discarded")
	}

	full := &ValidatorEntry{PubKey: make(crypto.ValidatorPubKey, 32),
		Status: ValidatorUnbonding, StakeNAPR: 99, UnbondEndBlock: 300,
		StakeDepositIndexComplete: true}
	setSlashFixtureCollateral(full, true)
	registry.validators = map[string]*ValidatorEntry{"fixture": full}
	p, err := previewRetainedStakeSlash(full)
	if err != nil || p.accounting.exposure != 99 {
		t.Fatal("full withdrawal excluded before release")
	}
	registry.UpdateEpoch(300)
	if _, err = previewRetainedStakeSlash(full); err == nil {
		t.Fatal("legacy exited status was treated as proof the collateral UTXO was released")
	}
}

func TestRetainedStakeSlashRejectsSyntheticMalformedAndOverflow(t *testing.T) {
	for _, entry := range []*ValidatorEntry{
		nil,
		{Status: ValidatorActive, StakeNAPR: MinStakeNAPR, Seeded: true},
		{Status: ValidatorActive, StakeNAPR: MinStakeNAPR},
		{Status: 0}, {Status: 255},
		{Status: ValidatorActive, StakeNAPR: math.MaxUint64, StakeDepositIndexComplete: true,
			CollateralLots: []StakeCollateralLot{{TxHash: crypto.HashStr("max"), Amount: math.MaxUint64}},
			UnbondingQueue: []UnbondingEntry{{Amount: 1}}},
		{Status: ValidatorExited, StakeNAPR: 1, StakeDepositIndexComplete: true,
			CollateralLots: []StakeCollateralLot{{TxHash: crypto.HashStr("exited"), Amount: 1}},
			UnbondingQueue: []UnbondingEntry{{Amount: math.MaxUint64}, {Amount: 1}}},
	} {
		p, err := previewRetainedStakeSlash(entry)
		if err == nil || !reflect.DeepEqual(p, registryStakeSlashPreview{}) {
			t.Fatal("unsafe input produced a partial preview")
		}
	}
	// A real, complete, zero-exposure exited record may produce a zero preview.
	p, err := previewRetainedStakeSlash(&ValidatorEntry{Status: ValidatorExited,
		StakeDepositIndexComplete: true})
	if err != nil || p.accounting.exposure != 0 || p.accounting.penalty != 0 {
		t.Fatal("empty exited collateral did not produce a zero preview", p, err)
	}
}

func TestRetainedStakeSlashRequiresExactUniqueCollateralLots(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*ValidatorEntry)
	}{
		{"incomplete index", func(entry *ValidatorEntry) {
			entry.StakeDepositIndexComplete = false
		}},
		{"missing collateral", func(entry *ValidatorEntry) {
			entry.CollateralLots = nil
		}},
		{"amount mismatch", func(entry *ValidatorEntry) {
			entry.CollateralLots[0].Amount--
		}},
		{"zero outpoint", func(entry *ValidatorEntry) {
			entry.CollateralLots[0].TxHash = crypto.Hash32{}
		}},
		{"zero amount", func(entry *ValidatorEntry) {
			entry.CollateralLots[0].Amount = 0
		}},
		{"duplicate outpoint", func(entry *ValidatorEntry) {
			entry.CollateralLots = append(entry.CollateralLots, entry.CollateralLots[0])
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry := copyRetainedSlashEntry(retainedSlashFixture())
			tc.mutate(entry)
			preview, err := previewRetainedStakeSlash(entry)
			if err == nil || !reflect.DeepEqual(preview, registryStakeSlashPreview{}) {
				t.Fatalf("unsafe collateral produced preview=%+v err=%v", preview, err)
			}
		})
	}
}

func TestRetainedStakeSlashNoAliasesOrRepresentationChanges(t *testing.T) {
	for _, queue := range [][]UnbondingEntry{nil, {}, {{Amount: 1, EndBlock: 0}}} {
		entry := &ValidatorEntry{Status: ValidatorPending, StakeNAPR: 1,
			PubKey: crypto.ValidatorPubKey{}, UnbondingQueue: queue, StakeDepositIndexComplete: true}
		setSlashFixtureCollateral(entry, true)
		p, err := previewRetainedStakeSlash(entry)
		if err != nil || p.accounting.penalty != 0 || !reflect.DeepEqual(p.after, *entry) {
			t.Fatal("zero-rounding or nil/empty representation changed")
		}
	}
	entry := retainedSlashFixture()
	before := copyRetainedSlashEntry(entry)
	p, err := previewRetainedStakeSlash(entry)
	if err != nil {
		t.Fatal(err)
	}
	p.after.PubKey[0] = 1
	p.after.UnbondingQueue[0].Amount = 0
	p.accounting.queueRemaining[1].Amount = 0
	if !reflect.DeepEqual(entry, before) || p.accounting.queueRemaining[0].Amount == 0 ||
		p.after.UnbondingQueue[1].Amount == 0 {
		t.Fatal("returned views alias each other or original collateral")
	}
}

func TestRetainedStakeSlashSplittingAndConcurrentPreviews(t *testing.T) {
	entry := retainedSlashFixture()
	entry.StakeNAPR = 0
	entry.UnbondingQueue = make([]UnbondingEntry, 100)
	for i := range entry.UnbondingQueue {
		entry.UnbondingQueue[i] = UnbondingEntry{Amount: 1, EndBlock: uint64(i)}
	}
	setSlashFixtureCollateral(entry, false)
	var group sync.WaitGroup
	for range 16 {
		group.Go(func() {
			p, err := previewRetainedStakeSlash(entry)
			if err != nil || p.accounting.exposure != 100 || p.accounting.penalty != 10 {
				t.Error("queue splitting or concurrent preview changed aggregate penalty")
			}
		})
	}
	group.Wait()
}

func FuzzRetainedStakeSlashReference(f *testing.F) {
	f.Add(uint64(191), byte(ValidatorActive), []byte{90, 19, 1})
	f.Add(uint64(math.MaxUint64), byte(ValidatorExited), []byte{10})
	f.Fuzz(func(t *testing.T, stake uint64, status byte, input []byte) {
		if len(input) > 64 {
			t.Skip()
		}
		entry := &ValidatorEntry{Status: ValidatorStatus(status), StakeNAPR: stake}
		for i, amount := range input {
			entry.UnbondingQueue = append(entry.UnbondingQueue,
				UnbondingEntry{Amount: uint64(amount), EndBlock: uint64(i)})
		}
		entry.StakeDepositIndexComplete = true
		setSlashFixtureCollateral(entry, entry.Status != ValidatorExited)
		retained := stake
		known := entry.Status >= ValidatorPending && entry.Status <= ValidatorExited
		if entry.Status == ValidatorExited {
			retained = 0
		}
		want, cuts, valid := referenceStakeSlash(retained, entry.UnbondingQueue)
		p, err := previewRetainedStakeSlash(entry)
		if !known || !valid {
			if err == nil || !reflect.DeepEqual(p, registryStakeSlashPreview{}) {
				t.Fatal("invalid input produced a partial preview")
			}
			return
		}
		if err != nil || p.accounting.penalty != want {
			t.Fatal("reference mismatch", p, err)
		}
		if entry.Status != ValidatorExited && p.after.StakeNAPR != stake-cuts[0] ||
			entry.Status == ValidatorExited && p.after.StakeNAPR != stake {
			t.Fatal("wrong retained principal")
		}
		for i, item := range entry.UnbondingQueue {
			if p.after.UnbondingQueue[i].Amount != item.Amount-cuts[i+1] ||
				p.after.UnbondingQueue[i].EndBlock != item.EndBlock {
				t.Fatal("withdrawal differs from independent reference")
			}
		}
	})
}
