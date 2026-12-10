package consensus

import (
	"encoding/json"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func makeViewChangeCommittee(t *testing.T, n int) ([]crypto.ValidatorPrivKey, []crypto.ValidatorPubKey) {
	t.Helper()
	privs := make([]crypto.ValidatorPrivKey, n)
	pubs := make([]crypto.ValidatorPubKey, n)
	for i := 0; i < n; i++ {
		priv, pub, err := crypto.GenerateValidatorKey()
		if err != nil {
			t.Fatal(err)
		}
		privs[i] = priv
		pubs[i] = pub
	}
	return privs, pubs
}

func TestViewChangeMissingProposerAdvancesSafelyAndEnforcesLockedValue(t *testing.T) {
	genesis := crypto.HashStr("view-change-genesis")
	const height, epoch, activation = uint64(100), uint64(1), uint64(50)
	privs, pubs := makeViewChangeCommittee(t, 4) // f=1, quorum=3

	// Scenario 1: Missing proposer at round 1, no prepared block yet.
	trackers := make([]*RoundChangeTracker, 4)
	for i := range trackers {
		trackers[i] = NewRoundChangeTracker(genesis, height, epoch, 1, pubs, nil)
	}
	// Validator 1 (round 1 proposer) is offline; validators 0, 2, 3 time out to round 2.
	var cert *RoundChangeCertificate
	for _, idx := range []int{0, 2, 3} {
		msg, err := trackers[idx].BuildRoundChangeMessage(privs[idx], 2)
		if err != nil {
			t.Fatalf("validator %d BuildRoundChangeMessage: %v", idx, err)
		}
		c, err := trackers[2].AddRoundChangeMessage(msg)
		if err != nil {
			t.Fatalf("AddRoundChangeMessage(%d): %v", idx, err)
		}
		if c != nil {
			cert = c
		}
	}
	if cert == nil {
		t.Fatal("quorum of 3/4 round-change messages did not form a certificate")
	}
	freshBlock := crypto.HashStr("round-2-fresh-block")
	// Pre-activation must reject.
	if err := ValidateRoundChangeProposal(genesis, 49, epoch, activation, pubs, nil, cert, pubs[2], freshBlock); err == nil {
		t.Fatal("view-change accepted before activation height")
	}
	// Wrong proposer (pubs[3] instead of pubs[2] for round 2) must reject.
	if err := ValidateRoundChangeProposal(genesis, height, epoch, activation, pubs, nil, cert, pubs[3], freshBlock); err == nil {
		t.Fatal("wrong scheduled proposer accepted for round 2")
	}
	// Scheduled round-2 proposer (pubs[2]) succeeds.
	if err := ValidateRoundChangeProposal(genesis, height, epoch, activation, pubs, nil, cert, pubs[2], freshBlock); err != nil {
		t.Fatalf("valid round-2 proposal rejected: %v", err)
	}

	// Scenario 2: Block A was prepared by quorum in round 1, then validator 1 crashed
	// before commit, AND validator 2 restarted before round-change!
	blockA := crypto.HashStr("prepared-block-A")
	blockB := crypto.HashStr("conflicting-block-B")
	for i := range trackers {
		trackers[i] = NewRoundChangeTracker(genesis, height, epoch, 1, pubs, nil)
	}
	for _, idx := range []int{0, 1, 2} {
		sig, err := privs[idx].Sign(PreparedVoteSignMsg(genesis, height, epoch, 1, blockA))
		if err != nil {
			t.Fatal(err)
		}
		vote := PreparedVote{
			Genesis: genesis, Height: height, Epoch: epoch, Round: 1,
			BlockHash: blockA, ValidatorPub: pubs[idx], Signature: sig,
		}
		// Deliver to validator 2 (who will survive and restart).
		if _, err := trackers[2].AddPrepareVote(vote); err != nil {
			t.Fatal(err)
		}
	}

	// Simulate validator 2 crash & restart via JSON snapshot persistence.
	snapBytes, err := json.Marshal(trackers[2].TakeSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	var decoded RoundChangeTrackerSnapshot
	if err := json.Unmarshal(snapBytes, &decoded); err != nil {
		t.Fatal(err)
	}
	restarted2 := NewRoundChangeTracker(genesis, height, epoch, 1, pubs, nil)
	if err := restarted2.RestoreFromSnapshot(decoded); err != nil {
		t.Fatalf("RestoreFromSnapshot: %v", err)
	}

	// Now validators 0, 2 (restarted!), 3 time out to round 2. Even though only
	// restarted2 carries the PreparedCertificate for blockA, quorum intersection
	// forces round 2's proposer to lock on blockA.
	var lockedCert *RoundChangeCertificate
	for _, pair := range []struct {
		idx     int
		tracker *RoundChangeTracker
	}{{0, trackers[0]}, {2, restarted2}, {3, trackers[3]}} {
		msg, err := pair.tracker.BuildRoundChangeMessage(privs[pair.idx], 2)
		if err != nil {
			t.Fatal(err)
		}
		c, err := restarted2.AddRoundChangeMessage(msg)
		if err != nil {
			t.Fatal(err)
		}
		if c != nil {
			lockedCert = c
		}
	}
	if lockedCert == nil {
		t.Fatal("failed to build locked RoundChangeCertificate")
	}
	// Malicious round-2 proposer attempting to substitute blockB MUST be rejected!
	if err := ValidateRoundChangeProposal(genesis, height, epoch, activation, pubs, nil, lockedCert, pubs[2], blockB); err == nil {
		t.Fatal("safety violation: round-2 proposer replaced locked prepared blockA with blockB")
	}
	// Re-proposing locked blockA MUST succeed!
	if err := ValidateRoundChangeProposal(genesis, height, epoch, activation, pubs, nil, lockedCert, pubs[2], blockA); err != nil {
		t.Fatalf("locked blockA rejected after view-change: %v", err)
	}
}

func TestViewChangePartitionCannotFormQuorumAndRejectsMalformedMessages(t *testing.T) {
	genesis := crypto.HashStr("view-change-partition-genesis")
	const height, epoch = uint64(200), uint64(2)
	privs, pubs := makeViewChangeCommittee(t, 4) // quorum = 3

	// 2 vs 2 network partition: neither side can form a RoundChangeCertificate.
	left := NewRoundChangeTracker(genesis, height, epoch, 1, pubs, nil)
	right := NewRoundChangeTracker(genesis, height, epoch, 1, pubs, nil)
	for _, idx := range []int{0, 1} {
		msg, _ := left.BuildRoundChangeMessage(privs[idx], 2)
		cert, err := left.AddRoundChangeMessage(msg)
		if err != nil || cert != nil {
			t.Fatalf("2/4 partition formed cert or errored: cert=%v err=%v", cert, err)
		}
		// Duplicate delivery must be ignored without increasing quorum count.
		certDup, err := left.AddRoundChangeMessage(msg)
		if err != nil || certDup != nil {
			t.Fatalf("duplicate message forged quorum: cert=%v err=%v", certDup, err)
		}
	}
	for _, idx := range []int{2, 3} {
		msg, _ := right.BuildRoundChangeMessage(privs[idx], 2)
		cert, err := right.AddRoundChangeMessage(msg)
		if err != nil || cert != nil {
			t.Fatalf("2/4 right partition formed cert: cert=%v err=%v", cert, err)
		}
	}

	// Wrong epoch, wrong chain, and corrupted signature must be rejected.
	badEpoch, _ := left.BuildRoundChangeMessage(privs[2], 2)
	badEpoch.Epoch = epoch + 1
	if _, err := left.AddRoundChangeMessage(badEpoch); err == nil {
		t.Fatal("wrong-epoch round-change message accepted")
	}
	badSig, _ := left.BuildRoundChangeMessage(privs[2], 2)
	badSig.Signature[0] ^= 0xff
	if _, err := left.AddRoundChangeMessage(badSig); err == nil {
		t.Fatal("corrupted-signature round-change message accepted")
	}

	// Partition heals: message from validator 2 reaches left → quorum (3/4) formed.
	msg2, _ := right.BuildRoundChangeMessage(privs[2], 2)
	cert, err := left.AddRoundChangeMessage(msg2)
	if err != nil || cert == nil {
		t.Fatalf("healed partition did not form quorum: cert=%v err=%v", cert, err)
	}
}
