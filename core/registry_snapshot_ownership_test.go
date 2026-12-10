package core

import (
	"bytes"
	"encoding/json"
	"reflect"
	"sync"
	"testing"

	"github.com/aperod/aperod/crypto"
)

// These are snapshot-ownership controls, not funded slashing or proof-of-
// equivocation tests. No network or monetary authorization is inferred here.
func registryOwnershipFixture(t *testing.T) (RegistrySnapshot, string) {
	t.Helper()
	_, pub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	id := pub.Hex()
	return RegistrySnapshot{
		DynamicMinNAPR: MinStakeNAPR,
		Validators: map[string]*ValidatorEntry{
			id: {
				PubKey: pub, StakeNAPR: MinStakeNAPR + 1000,
				Status: ValidatorPending, ActivationEpoch: 1,
				StakeGeneration: 7, StakeAuthNonce: 3,
				UnbondingQueue: []UnbondingEntry{
					{Amount: 90, EndBlock: EpochLength},
					{Amount: 19, EndBlock: 2 * EpochLength},
				},
				MaturedUnbondingQueue: []UnbondingEntry{{Amount: 7, EndBlock: 50}},
			},
		},
	}, id
}

func registryOwnershipBytes(t *testing.T, snapshot RegistrySnapshot) []byte {
	t.Helper()
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRegistrySnapshotOwnsPublicKeyAndQueue(t *testing.T) {
	parent, id := registryOwnershipFixture(t)
	r := NewValidatorRegistry()
	r.RestoreFromSnapshot(parent)
	before := registryOwnershipBytes(t, r.TakeSnapshot())
	out := r.TakeSnapshot()
	out.Validators[id].PubKey[0] ^= 1
	out.Validators[id].UnbondingQueue[0].Amount++
	out.Validators[id].MaturedUnbondingQueue[0].Amount++
	out.Validators[id].StakeNAPR++
	delete(out.Validators, id)
	if !bytes.Equal(before, registryOwnershipBytes(t, r.TakeSnapshot())) {
		t.Fatal("mutating a returned snapshot changed the live registry")
	}
}

func TestRegistryRestoreOwnsInputMapEntryKeyAndQueue(t *testing.T) {
	parent, id := registryOwnershipFixture(t)
	r := NewValidatorRegistry()
	r.RestoreFromSnapshot(parent)
	before := registryOwnershipBytes(t, r.TakeSnapshot())
	parent.Validators[id].StakeNAPR++
	parent.Validators[id].PubKey[0] ^= 1
	parent.Validators[id].UnbondingQueue[0].Amount++
	parent.Validators[id].MaturedUnbondingQueue[0].Amount++
	parent.Validators["replacement"] = &ValidatorEntry{StakeNAPR: 1}
	delete(parent.Validators, id)
	if !bytes.Equal(before, registryOwnershipBytes(t, r.TakeSnapshot())) {
		t.Fatal("restored registry still aliases caller-owned input")
	}
}

func TestRegistryRestoredBranchesKeepParentImmutableAcrossEpoch(t *testing.T) {
	parent, id := registryOwnershipFixture(t)
	parentBytes := registryOwnershipBytes(t, parent)
	// Include the persisted representation without opening a real chain DB.
	// This proves ownership after JSON decode, not durable storage recovery.
	var decoded RegistrySnapshot
	if err := json.Unmarshal(parentBytes, &decoded); err != nil {
		t.Fatal(err)
	}
	left, right := NewValidatorRegistry(), NewValidatorRegistry()
	left.RestoreFromSnapshot(decoded)
	right.RestoreFromSnapshot(decoded)
	activated := left.UpdateEpoch(EpochLength)
	after := left.TakeSnapshot().Validators[id]
	if len(activated) != 1 || after.Status != ValidatorActive ||
		len(after.UnbondingQueue) != 1 || after.UnbondingQueue[0].Amount != 19 {
		t.Fatal("control did not execute the real activation and release transition")
	}
	if !bytes.Equal(parentBytes, registryOwnershipBytes(t, decoded)) ||
		!bytes.Equal(parentBytes, registryOwnershipBytes(t, right.TakeSnapshot())) {
		t.Fatal("processing one branch changed the parent or the other branch")
	}
	right.UpdateEpoch(2 * EpochLength)
	if len(right.TakeSnapshot().Validators[id].UnbondingQueue) != 0 ||
		len(left.TakeSnapshot().Validators[id].UnbondingQueue) != 1 {
		t.Fatal("branch epoch releases were not independent")
	}
}

func TestRegistrySnapshotCopyPreservesFieldsAndNilSemantics(t *testing.T) {
	for _, queue := range [][]UnbondingEntry{nil, {}} {
		for _, pub := range []crypto.ValidatorPubKey{nil, {}} {
			original := RegistrySnapshot{Validators: map[string]*ValidatorEntry{
				"entry": {PubKey: pub, UnbondingQueue: queue, MaturedUnbondingQueue: queue, StakeNAPR: 99,
					Status: ValidatorUnbonding, UnbondEndBlock: 400,
					ActivationEpoch: 2, StakeGeneration: 8, StakeAuthNonce: 6,
					Seeded: true},
			}, DynamicMinNAPR: 123}
			r := NewValidatorRegistry()
			r.RestoreFromSnapshot(original)
			if !reflect.DeepEqual(original, r.TakeSnapshot()) {
				t.Fatal("copy changed serialized/lifecycle/auth fields or nil semantics")
			}
		}
	}
	r := NewValidatorRegistry()
	r.RestoreFromSnapshot(RegistrySnapshot{})
	if got := r.TakeSnapshot(); got.Validators == nil || len(got.Validators) != 0 {
		t.Fatal("legacy nil map did not restore as an owned empty registry")
	}
}

func TestRegistryRestoredBranchesConcurrentOwnership(t *testing.T) {
	parent, id := registryOwnershipFixture(t)
	want := registryOwnershipBytes(t, parent)
	left, right := NewValidatorRegistry(), NewValidatorRegistry()
	left.RestoreFromSnapshot(parent)
	right.RestoreFromSnapshot(parent)
	var workers sync.WaitGroup
	for _, r := range []*ValidatorRegistry{left, right} {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for range 1000 {
				r.mu.Lock()
				r.validators[id].PubKey[0] ^= 1
				r.validators[id].UnbondingQueue[0].Amount++
				r.validators[id].MaturedUnbondingQueue[0].Amount++
				r.mu.Unlock()
				snapshot := r.TakeSnapshot()
				snapshot.Validators[id].PubKey[0] ^= 1
				snapshot.Validators[id].UnbondingQueue[0].Amount++
				snapshot.Validators[id].MaturedUnbondingQueue[0].Amount++
			}
		}()
	}
	for range 1000 {
		if !bytes.Equal(want, registryOwnershipBytes(t, parent)) {
			t.Error("concurrent branch updates changed the immutable parent")
			break
		}
	}
	workers.Wait()
	for _, r := range []*ValidatorRegistry{left, right} {
		if got := r.TakeSnapshot().Validators[id].UnbondingQueue[0].Amount; got != 1090 {
			t.Fatalf("branch accumulated another owner's writes: got %d, want 1090", got)
		}
	}
}
