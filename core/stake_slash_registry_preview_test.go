package core

import (
	"math"
	"reflect"
	"sync"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func retainedSlashFixture() *ValidatorEntry {
	return &ValidatorEntry{
		PubKey: make(crypto.ValidatorPubKey, 32), Status: ValidatorActive,
		StakeNAPR: 191, ActivationEpoch: 7, StakeGeneration: 9, StakeAuthNonce: 3,
		UnbondingQueue: []UnbondingEntry{{Amount: 90, EndBlock: 100}, {Amount: 19, EndBlock: 101}},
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
	return &cloned
}

func TestRetainedStakeSlashLifecycleExposure(t *testing.T) {
	for _, status := range []ValidatorStatus{ValidatorPending, ValidatorActive, ValidatorUnbonding, ValidatorExited} {
		entry := retainedSlashFixture()
		entry.Status, entry.UnbondEndBlock = status, 100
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
	// These are registry accounting fixtures, not authenticated evidence or an
	// end-to-end monetary transition. Exercise the REAL legacy release method,
	// rather than a mock which drops an item as soon as its date elapses.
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
	check(210) // EndBlock=100 released; EndBlock=101 still retained.
	// At block 101 the engine does NOT call UpdateEpoch: do not under-penalize
	// by treating the date alone as an already-executed release.
	check(210)
	registry.UpdateEpoch(200)
	check(191)

	full := &ValidatorEntry{PubKey: make(crypto.ValidatorPubKey, 32),
		Status: ValidatorUnbonding, StakeNAPR: 99, UnbondEndBlock: 300}
	registry.validators = map[string]*ValidatorEntry{"fixture": full}
	p, err := previewRetainedStakeSlash(full)
	if err != nil || p.accounting.exposure != 99 {
		t.Fatal("full withdrawal excluded before release")
	}
	registry.UpdateEpoch(300)
	p, err = previewRetainedStakeSlash(full)
	if err != nil || p.accounting.exposure != 0 || p.accounting.penalty != 0 ||
		p.after.StakeNAPR != 99 || p.after.Status != ValidatorExited {
		t.Fatal("released nominal stake was charged again or erased", p, err)
	}
}

func TestRetainedStakeSlashRejectsSyntheticMalformedAndOverflow(t *testing.T) {
	for _, entry := range []*ValidatorEntry{
		nil,
		{Status: ValidatorActive, StakeNAPR: MinStakeNAPR, Seeded: true},
		{Status: 0}, {Status: 255},
		{Status: ValidatorActive, StakeNAPR: math.MaxUint64,
			UnbondingQueue: []UnbondingEntry{{Amount: 1}}},
		{Status: ValidatorExited, StakeNAPR: 1,
			UnbondingQueue: []UnbondingEntry{{Amount: math.MaxUint64}, {Amount: 1}}},
	} {
		p, err := previewRetainedStakeSlash(entry)
		if err == nil || !reflect.DeepEqual(p, registryStakeSlashPreview{}) {
			t.Fatal("unsafe input produced a partial preview")
		}
	}
	// Released nominal principal does not participate in overflow or penalty.
	p, err := previewRetainedStakeSlash(&ValidatorEntry{Status: ValidatorExited, StakeNAPR: math.MaxUint64,
		UnbondingQueue: []UnbondingEntry{{Amount: 10}}})
	if err != nil || p.accounting.exposure != 10 || p.accounting.penalty != 1 ||
		p.after.StakeNAPR != math.MaxUint64 || p.after.UnbondingQueue[0].Amount != 9 {
		t.Fatal("released nominal principal contaminated locked accounting", p, err)
	}
}

func TestRetainedStakeSlashNoAliasesOrRepresentationChanges(t *testing.T) {
	for _, queue := range [][]UnbondingEntry{nil, {}, {{Amount: 1, EndBlock: 0}}} {
		entry := &ValidatorEntry{Status: ValidatorPending, StakeNAPR: 1,
			PubKey: crypto.ValidatorPubKey{}, UnbondingQueue: queue}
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
