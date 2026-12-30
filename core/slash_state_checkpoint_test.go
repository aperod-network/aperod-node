package core

import (
	"bytes"
	"sort"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func slashStateCheckpointFixture(t *testing.T, signerCount int) (
	SlashStateCheckpoint,
	[]crypto.ValidatorPrivKey,
	[]crypto.ValidatorPubKey,
) {
	t.Helper()
	private := make([]crypto.ValidatorPrivKey, 4)
	public := make([]crypto.ValidatorPubKey, 4)
	for i := range private {
		var err error
		private[i], public[i], err = crypto.GenerateValidatorKey()
		if err != nil {
			t.Fatal(err)
		}
	}
	order := []int{0, 1, 2, 3}
	sort.Slice(order, func(i, j int) bool {
		return bytes.Compare(public[order[i]], public[order[j]]) < 0
	})
	sortedPrivate := make([]crypto.ValidatorPrivKey, len(private))
	sortedPublic := make([]crypto.ValidatorPubKey, len(public))
	for i, source := range order {
		sortedPrivate[i] = private[source]
		sortedPublic[i] = public[source]
	}
	private, public = sortedPrivate, sortedPublic
	// The consensus schema order is fixed and returned detached from the global.
	sections := make([]SlashStateSection, 0, len(SlashStateCheckpointSections()))
	for _, name := range SlashStateCheckpointSections() {
		digest, err := SlashStateSectionDigest(name, []byte("synthetic complete state: "+name))
		if err != nil {
			t.Fatal(err)
		}
		sections = append(sections, SlashStateSection{Name: name, Digest: digest})
	}
	root, err := ComputeSlashStateRoot(sections)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := SlashStateCheckpoint{
		Version:          SlashStateCheckpointVersion,
		Genesis:          crypto.HashStr("slash-state-checkpoint-test-genesis"),
		ActivationHeight: 101,
		Height:           100,
		BlockHash:        crypto.HashStr("slash-state-checkpoint-test-parent"),
		StateRoot:        root,
		Sections:         sections,
	}
	message, err := SlashStateCheckpointMessage(checkpoint, public, 666_667)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < signerCount; i++ {
		signature, err := private[i].Sign(message)
		if err != nil {
			t.Fatal(err)
		}
		checkpoint.Attestations = append(checkpoint.Attestations, SlashStateAttestation{
			Validator: append(crypto.ValidatorPubKey(nil), public[i]...),
			Signature: signature,
		})
	}
	return checkpoint, private, public
}

func TestSlashStateCheckpointQuorumAndBoundary(t *testing.T) {
	checkpoint, _, committee := slashStateCheckpointFixture(t, 3)
	if err := VerifySlashStateCheckpoint(
		checkpoint,
		checkpoint.Genesis,
		checkpoint.ActivationHeight,
		checkpoint.BlockHash,
		committee,
		666_667,
	); err != nil {
		t.Fatalf("valid checkpoint rejected: %v", err)
	}

	tests := []struct {
		name       string
		genesis    crypto.Hash32
		activation uint64
		parent     crypto.Hash32
		committee  []crypto.ValidatorPubKey
		threshold  uint32
		mutate     func(*SlashStateCheckpoint)
	}{
		{
			name: "wrong genesis", genesis: crypto.HashStr("other-genesis"),
			activation: checkpoint.ActivationHeight, parent: checkpoint.BlockHash,
			committee: committee, threshold: 666_667,
		},
		{
			name: "wrong activation", genesis: checkpoint.Genesis,
			activation: checkpoint.ActivationHeight + 1, parent: checkpoint.BlockHash,
			committee: committee, threshold: 666_667,
		},
		{
			name: "wrong canonical parent", genesis: checkpoint.Genesis,
			activation: checkpoint.ActivationHeight, parent: crypto.HashStr("other-parent"),
			committee: committee, threshold: 666_667,
		},
		{
			name: "wrong threshold", genesis: checkpoint.Genesis,
			activation: checkpoint.ActivationHeight, parent: checkpoint.BlockHash,
			committee: committee, threshold: 666_666,
		},
		{
			name: "altered section", genesis: checkpoint.Genesis,
			activation: checkpoint.ActivationHeight, parent: checkpoint.BlockHash,
			committee: committee, threshold: 666_667,
			mutate: func(c *SlashStateCheckpoint) { c.Sections[0].Digest[0] ^= 1 },
		},
		{
			name: "altered root", genesis: checkpoint.Genesis,
			activation: checkpoint.ActivationHeight, parent: checkpoint.BlockHash,
			committee: committee, threshold: 666_667,
			mutate: func(c *SlashStateCheckpoint) { c.StateRoot[0] ^= 1 },
		},
		{
			name: "out of order committee", genesis: checkpoint.Genesis,
			activation: checkpoint.ActivationHeight, parent: checkpoint.BlockHash,
			committee: []crypto.ValidatorPubKey{committee[1], committee[0], committee[2], committee[3]},
			threshold: 666_667,
		},
		{
			name: "non-quorum", genesis: checkpoint.Genesis,
			activation: checkpoint.ActivationHeight, parent: checkpoint.BlockHash,
			committee: committee, threshold: 666_667,
			mutate: func(c *SlashStateCheckpoint) { c.Attestations = c.Attestations[:2] },
		},
		{
			name: "unauthorized signer", genesis: checkpoint.Genesis,
			activation: checkpoint.ActivationHeight, parent: checkpoint.BlockHash,
			committee: committee[:3], threshold: 666_667,
			mutate: func(c *SlashStateCheckpoint) {
				c.Attestations[2].Validator = append(crypto.ValidatorPubKey(nil), committee[3]...)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			candidate := cloneSlashStateCheckpoint(checkpoint)
			if tc.mutate != nil {
				tc.mutate(&candidate)
			}
			if err := VerifySlashStateCheckpoint(candidate, tc.genesis, tc.activation,
				tc.parent, tc.committee, tc.threshold); err == nil {
				t.Fatal("invalid checkpoint accepted")
			}
		})
	}
}

func TestSlashStateCheckpointBinaryRoundTripAndMalformedInputs(t *testing.T) {
	checkpoint, _, committee := slashStateCheckpointFixture(t, 3)
	encoded, err := checkpoint.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeSlashStateCheckpoint(encoded)
	if err != nil {
		t.Fatal(err)
	}
	reencoded, err := decoded.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded, reencoded) {
		t.Fatal("round-trip encoding is not canonical")
	}
	if err := VerifySlashStateCheckpoint(decoded, decoded.Genesis, decoded.ActivationHeight,
		decoded.BlockHash, committee, 666_667); err != nil {
		t.Fatalf("decoded checkpoint does not verify: %v", err)
	}

	for _, malformed := range [][]byte{
		nil,
		encoded[:len(encoded)-1],
		append(append([]byte(nil), encoded...), 0),
	} {
		if _, err := DecodeSlashStateCheckpoint(malformed); err == nil {
			t.Fatalf("malformed encoding accepted: %d bytes", len(malformed))
		}
	}
}

func TestSlashStateCheckpointRequiresExactVersionedSectionSchema(t *testing.T) {
	checkpoint, _, _ := slashStateCheckpointFixture(t, 3)
	sections := SlashStateCheckpointSections()
	sections[0] = "untrusted-missing-domain"
	if got := SlashStateCheckpointSections()[0]; got == sections[0] {
		t.Fatal("mutating returned schema changed consensus schema")
	}

	without := append([]SlashStateSection(nil), checkpoint.Sections[:len(checkpoint.Sections)-1]...)
	if _, err := ComputeSlashStateRoot(without); err == nil {
		t.Fatal("incomplete state schema accepted")
	}
	extra := append(append([]SlashStateSection(nil), checkpoint.Sections...), SlashStateSection{
		Name: "unexpected-domain", Digest: crypto.HashStr("unexpected"),
	})
	if _, err := ComputeSlashStateRoot(extra); err == nil {
		t.Fatal("extended state schema accepted without a version bump")
	}
	reordered := append([]SlashStateSection(nil), checkpoint.Sections...)
	reordered[0], reordered[1] = reordered[1], reordered[0]
	if _, err := ComputeSlashStateRoot(reordered); err == nil {
		t.Fatal("non-canonical section ordering accepted")
	}
	if _, err := SlashStateSectionDigest("unknown-domain", []byte("state")); err == nil {
		t.Fatal("unknown section digest accepted")
	}
}

func TestSlashStateSectionDigestStreamsBoundedPayload(t *testing.T) {
	payload := bytes.Repeat([]byte("state"), 4096)
	want, err := SlashStateSectionDigest("utxo-state", payload)
	if err != nil {
		t.Fatal(err)
	}
	got, err := SlashStateSectionDigestFromReader("utxo-state", uint64(len(payload)), bytes.NewReader(payload))
	if err != nil || got != want {
		t.Fatalf("streaming digest mismatch: got=%x want=%x err=%v", got, want, err)
	}
	writer, finish, err := NewSlashStateSectionDigestWriter("utxo-state", uint64(len(payload)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	streamed, err := finish()
	if err != nil || streamed != want {
		t.Fatalf("streaming writer digest mismatch: got=%x want=%x err=%v", streamed, want, err)
	}
	if _, err := SlashStateSectionDigestFromReader("utxo-state", uint64(len(payload)+1), bytes.NewReader(payload)); err == nil {
		t.Fatal("truncated reader accepted")
	}
	if _, err := SlashStateSectionDigestFromReader("utxo-state", uint64(len(payload)), bytes.NewReader(append(append([]byte(nil), payload...), 0))); err == nil {
		t.Fatal("reader with trailing bytes accepted")
	}
	shortWriter, finishShort, err := NewSlashStateSectionDigestWriter("utxo-state", uint64(len(payload)+1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := shortWriter.Write(payload); err != nil {
		t.Fatal(err)
	}
	if _, err := finishShort(); err == nil {
		t.Fatal("writer that omitted declared bytes finalized")
	}
	if _, err := shortWriter.Write([]byte{0, 1}); err == nil {
		t.Fatal("writer that exceeded declared length accepted")
	}
	if _, err := SlashStateSectionDigestFromReader("utxo-state", ^uint64(0), bytes.NewReader(nil)); err == nil {
		t.Fatal("unrepresentable state length accepted")
	}
}

func cloneSlashStateCheckpoint(checkpoint SlashStateCheckpoint) SlashStateCheckpoint {
	copyOf := checkpoint
	copyOf.Sections = append([]SlashStateSection(nil), checkpoint.Sections...)
	copyOf.Attestations = make([]SlashStateAttestation, len(checkpoint.Attestations))
	for i, attestation := range checkpoint.Attestations {
		copyOf.Attestations[i] = SlashStateAttestation{
			Validator: append(crypto.ValidatorPubKey(nil), attestation.Validator...),
			Signature: append([]byte(nil), attestation.Signature...),
		}
	}
	return copyOf
}
