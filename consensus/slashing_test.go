package consensus

import (
	"strings"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func TestSlashing_NoDoubleSign(t *testing.T) {
	sd := newSlashingDetector()
	_, pub, _ := crypto.GenerateValidatorKey()
	var h1 crypto.Hash32
	h1[0] = 1

	ev := sd.DetectDoubleSign(1, 0, crypto.Hash32{}, pub, h1, []byte("sig1"))
	if ev != nil {
		t.Errorf("expected no evidence for first block, got: %s", ev.String())
	}
	if ev := sd.RecordAcceptedBlock(1, 0, crypto.Hash32{}, pub, h1, []byte("sig1")); ev != nil {
		t.Fatalf("record accepted block: %s", ev.String())
	}
}

func TestSlashing_SameBlockTwice(t *testing.T) {
	sd := newSlashingDetector()
	_, pub, _ := crypto.GenerateValidatorKey()
	var h1 crypto.Hash32
	h1[0] = 1

	sd.RecordAcceptedBlock(1, 0, crypto.Hash32{}, pub, h1, []byte("sig1"))
	ev := sd.DetectDoubleSign(1, 0, crypto.Hash32{}, pub, h1, []byte("sig1"))
	if ev != nil {
		t.Error("same block twice should not produce evidence")
	}
}

func TestSlashing_DoubleSign(t *testing.T) {
	sd := newSlashingDetector()
	_, pub, _ := crypto.GenerateValidatorKey()
	var h1, h2 crypto.Hash32
	h1[0] = 0xAA
	h2[0] = 0xBB

	sd.RecordAcceptedBlock(2, 0, crypto.Hash32{}, pub, h1, []byte("sig1"))
	ev := sd.DetectDoubleSign(2, 0, crypto.Hash32{}, pub, h2, []byte("sig2"))
	if ev == nil {
		t.Fatal("expected double-sign evidence")
		return
	}
	if ev.Height != 2 || ev.Round1 != 0 || ev.Round2 != 0 {
		t.Errorf("wrong evidence location: height=%d rounds=%d,%d", ev.Height, ev.Round1, ev.Round2)
	}
	if ev.Hash1 != h1 || ev.Hash2 != h2 {
		t.Error("wrong hashes in evidence")
	}
	if len(ev.String()) == 0 {
		t.Error("evidence String() must not be empty")
	}
}

func TestSlashing_DetectedConflictIsNotSlashEvidence(t *testing.T) {
	sd := newSlashingDetector()
	_, pub, _ := crypto.GenerateValidatorKey()
	var accepted, candidate crypto.Hash32
	accepted[0], candidate[0] = 0xA1, 0xB2
	if ev := sd.RecordAcceptedBlock(9, 2, crypto.Hash32{}, pub, accepted, []byte("accepted-signature")); ev != nil {
		t.Fatalf("record accepted block: %s", ev.String())
	}

	observed := sd.DetectDoubleSign(9, 2, crypto.Hash32{}, pub, candidate, []byte("candidate-signature"))
	if observed == nil {
		t.Fatal("conflicting signature candidate was not detected")
		return
	}
	if text := observed.String(); !strings.Contains(text, "unverified") ||
		strings.Contains(text, "DOUBLE-SIGN evidence") {
		t.Fatalf("candidate was mislabeled as slash evidence: %q", text)
	}
	if observed.Hash1 != accepted || observed.Hash2 != candidate {
		t.Fatalf("candidate conflict hashes = %x,%x", observed.Hash1, observed.Hash2)
	}
	if repeated := sd.DetectDoubleSign(9, 2, crypto.Hash32{}, pub, candidate, []byte("candidate-signature")); repeated == nil {
		t.Fatal("read-only candidate detection changed the accepted slot")
	}
}

func TestSlashing_DifferentRoundsAreSeparateSlots(t *testing.T) {
	sd := newSlashingDetector()
	_, pub, _ := crypto.GenerateValidatorKey()
	var h1, h2 crypto.Hash32
	h1[0] = 0xAA
	h2[0] = 0xBB

	sd.RecordAcceptedBlock(3, 0, crypto.Hash32{}, pub, h1, []byte("sig1"))
	ev := sd.DetectDoubleSign(3, 1, crypto.Hash32{}, pub, h2, []byte("sig2"))
	if ev != nil {
		t.Fatalf("a later-round proposal is not same-slot equivocation: %s", ev.String())
	}
	if ev := sd.RecordAcceptedBlock(3, 1, crypto.Hash32{}, pub, h2, []byte("sig2")); ev != nil {
		t.Fatalf("recording a separate round produced evidence: %s", ev.String())
	}
}

func TestSlashing_ConflictsAreScopedToSameParent(t *testing.T) {
	sd := newSlashingDetector()
	_, pub, _ := crypto.GenerateValidatorKey()
	var parentA, parentB, first, second, third crypto.Hash32
	parentA[0], parentB[0] = 0xA1, 0xB2
	first[0], second[0], third[0] = 0x11, 0x22, 0x33

	if ev := sd.RecordAcceptedBlock(8, 3, parentA, pub, first, []byte("sig-a")); ev != nil {
		t.Fatalf("record first accepted block: %s", ev.String())
	}
	if candidate := sd.DetectDoubleSign(8, 3, parentB, pub, second, []byte("sig-b")); candidate != nil {
		t.Fatalf("different parent produced same-parent conflict: %s", candidate.String())
	}
	if ev := sd.RecordAcceptedBlock(8, 3, parentB, pub, second, []byte("sig-b")); ev != nil {
		t.Fatalf("different parent produced accepted-slot evidence: %s", ev.String())
	}

	candidate := sd.DetectDoubleSign(8, 3, parentA, pub, third, []byte("sig-c"))
	if candidate == nil {
		t.Fatal("same-parent conflicting proposal was not detected")
		return
	}
	if candidate.ParentHash != parentA || candidate.Hash1 != first || candidate.Hash2 != third {
		t.Fatalf("candidate did not retain the exact parent/hash pair: parent=%x hashes=%x,%x",
			candidate.ParentHash, candidate.Hash1, candidate.Hash2)
	}
	evidence := sd.RecordAcceptedBlock(8, 3, parentA, pub, third, []byte("sig-c"))
	if evidence == nil {
		t.Fatal("accepted same-parent conflict did not produce evidence")
		return
	}
	if evidence.Hash1 != first || evidence.Hash2 != third {
		t.Fatalf("same-parent evidence has wrong hash pair: hashes=%x,%x",
			evidence.Hash1, evidence.Hash2)
	}
}

func TestSlashing_DifferentValidators(t *testing.T) {
	sd := newSlashingDetector()
	_, pub1, _ := crypto.GenerateValidatorKey()
	_, pub2, _ := crypto.GenerateValidatorKey()
	var h1, h2 crypto.Hash32
	h1[0] = 1
	h2[0] = 2

	sd.RecordAcceptedBlock(1, 0, crypto.Hash32{}, pub1, h1, []byte("sig1"))
	ev := sd.DetectDoubleSign(1, 0, crypto.Hash32{}, pub2, h2, []byte("sig2"))
	if ev != nil {
		t.Error("different validators in same slot should not trigger evidence")
	}
}

func TestSlashing_InvalidCandidateDoesNotPoisonAcceptedSlot(t *testing.T) {
	sd := newSlashingDetector()
	_, pub, _ := crypto.GenerateValidatorKey()
	var invalid, valid crypto.Hash32
	invalid[0], valid[0] = 1, 2

	// A signed candidate that later fails transaction or state validation is
	// checked but must not be committed to the accepted-slot detector.
	if ev := sd.DetectDoubleSign(4, 0, crypto.Hash32{}, pub, invalid, []byte("invalid-sig")); ev != nil {
		t.Fatalf("unexpected evidence before first accepted block: %v", ev)
	}
	if ev := sd.DetectDoubleSign(4, 0, crypto.Hash32{}, pub, valid, []byte("valid-sig")); ev != nil {
		t.Fatalf("invalid candidate poisoned the slot: %s", ev.String())
	}
	if ev := sd.RecordAcceptedBlock(4, 0, crypto.Hash32{}, pub, valid, []byte("valid-sig")); ev != nil {
		t.Fatalf("valid candidate could not be recorded: %s", ev.String())
	}
	if ev := sd.DetectDoubleSign(4, 0, crypto.Hash32{}, pub, invalid, []byte("invalid-sig")); ev == nil {
		t.Fatal("conflict with an accepted block was not detected")
	}
}
