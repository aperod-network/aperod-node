package core

import (
	"bytes"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func TestSlashBranchBodyChunksRoundTripAndVerifyCandidateIdentity(t *testing.T) {
	var evidenceID crypto.Hash32
	evidenceID[0] = 1
	block := Block{
		Header: BlockHeader{
			Height:     17,
			Timestamp:  1_700_000_000,
			MerkleRoot: crypto.HashStr("candidate merkle root"),
		},
		Txs: []Transaction{{Extra: bytes.Repeat([]byte("evidence-body-test"), 12_000)}},
	}

	chunks, err := SplitSlashBranchBody(evidenceID, block)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) < 2 {
		t.Fatalf("body split into %d chunks, want multiple", len(chunks))
	}

	wireChunks := make([]SlashBranchBodyChunk, len(chunks))
	for i, chunk := range chunks {
		raw, err := chunk.MarshalBinary()
		if err != nil {
			t.Fatalf("marshal chunk %d: %v", i, err)
		}
		wireChunks[i], err = DecodeSlashBranchBodyChunk(raw)
		if err != nil {
			t.Fatalf("decode chunk %d: %v", i, err)
		}
	}

	// Assembly accepts transport reordering but restores the committed order.
	for left, right := 0, len(wireChunks)-1; left < right; left, right = left+1, right-1 {
		wireChunks[left], wireChunks[right] = wireChunks[right], wireChunks[left]
	}
	got, err := AssembleSlashBranchBody(wireChunks)
	if err != nil {
		t.Fatal(err)
	}
	wantRaw, err := MarshalSlashBranchBody(block)
	if err != nil {
		t.Fatal(err)
	}
	gotRaw, err := MarshalSlashBranchBody(got)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotRaw, wantRaw) || got.Hash() != block.Hash() {
		t.Fatal("assembled block differs from the original candidate")
	}
}

func TestSlashBranchBodyRejectsIncompleteDuplicateAndMutatedChunks(t *testing.T) {
	var evidenceID crypto.Hash32
	evidenceID[0] = 2
	block := Block{
		Header: BlockHeader{
			Height:     3,
			Timestamp:  1_700_000_001,
			MerkleRoot: crypto.HashStr("another candidate"),
		},
		Txs: []Transaction{{Extra: bytes.Repeat([]byte{0x5a}, MaxSlashBranchChunkBytes+1)}},
	}
	chunks, err := SplitSlashBranchBody(evidenceID, block)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := AssembleSlashBranchBody(chunks[:len(chunks)-1]); err == nil {
		t.Fatal("incomplete evidence body was accepted")
	}
	duplicate := append([]SlashBranchBodyChunk(nil), chunks...)
	duplicate[1] = duplicate[0]
	if _, err := AssembleSlashBranchBody(duplicate); err == nil {
		t.Fatal("duplicate evidence chunk was accepted")
	}
	mutated := append([]SlashBranchBodyChunk(nil), chunks...)
	mutated[0].Payload = append([]byte(nil), mutated[0].Payload...)
	mutated[0].Payload[0] ^= 1
	if _, err := AssembleSlashBranchBody(mutated); err == nil {
		t.Fatal("mutated evidence body was accepted")
	}
}

func TestSlashBranchBodyRejectsManifestAndWireTampering(t *testing.T) {
	var evidenceID crypto.Hash32
	evidenceID[0] = 3
	block := Block{
		Header: BlockHeader{
			Height:     4,
			Timestamp:  1_700_000_002,
			MerkleRoot: crypto.HashStr("manifest candidate"),
		},
		Txs: []Transaction{{Extra: bytes.Repeat([]byte{0xa5}, MaxSlashBranchChunkBytes+7)}},
	}
	chunks, err := SplitSlashBranchBody(evidenceID, block)
	if err != nil {
		t.Fatal(err)
	}

	mismatched := append([]SlashBranchBodyChunk(nil), chunks...)
	mismatched[1].CandidateHash[0] ^= 1
	if _, err := AssembleSlashBranchBody(mismatched); err == nil {
		t.Fatal("inconsistent candidate manifest was accepted")
	}

	wire, err := chunks[0].MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	wire[len(wire)-1] ^= 1
	changedChunk, err := DecodeSlashBranchBodyChunk(wire)
	if err != nil {
		t.Fatalf("bounded chunk framing should decode before whole-body verification: %v", err)
	}
	changed := append([]SlashBranchBodyChunk(nil), chunks...)
	changed[0] = changedChunk
	if _, err := AssembleSlashBranchBody(changed); err == nil {
		t.Fatal("wire payload tampering was accepted by whole-body verification")
	}
}

func TestSlashBranchBodyRejectsNoncanonicalAndWrongCandidateBody(t *testing.T) {
	var evidenceID crypto.Hash32
	evidenceID[0] = 4
	block := Block{
		Header: BlockHeader{
			Height:     5,
			Timestamp:  1_700_000_003,
			MerkleRoot: crypto.HashStr("canonical candidate"),
		},
	}
	chunks, err := SplitSlashBranchBody(evidenceID, block)
	if err != nil {
		t.Fatal(err)
	}
	chunks[0].CandidateHash[0] ^= 1
	if _, err := AssembleSlashBranchBody(chunks); err == nil {
		t.Fatal("body not matching candidate hash was accepted")
	}
}

func TestSlashBranchBodyRejectsNoncanonicalJSON(t *testing.T) {
	var evidenceID crypto.Hash32
	evidenceID[0] = 5
	block := Block{
		Header: BlockHeader{
			Height:     6,
			Timestamp:  1_700_000_004,
			MerkleRoot: crypto.HashStr("noncanonical candidate"),
		},
	}
	chunks, err := SplitSlashBranchBody(evidenceID, block)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalSlashBranchBody(block)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, ' ')
	chunks[0].TotalBytes = uint32(len(raw))
	chunks[0].BodyHash = slashBranchBodyHash(raw)
	chunks[0].Payload = raw
	if _, err := AssembleSlashBranchBody(chunks); err == nil {
		t.Fatal("noncanonical JSON block body was accepted")
	}
}

func TestAssembleSlashBlockProofBodiesBindsBothSignedCandidates(t *testing.T) {
	_, proof, context := slashBlockFixture(t)
	eventID, err := SlashBlockEventID(
		context.Genesis, proof.First.Height, proof.First.ValidatorPub,
	)
	if err != nil {
		t.Fatal(err)
	}
	firstChunks, err := SplitSlashBranchBody(eventID, Block{Header: copySlashHeader(proof.First)})
	if err != nil {
		t.Fatal(err)
	}
	secondChunks, err := SplitSlashBranchBody(eventID, Block{Header: copySlashHeader(proof.Second)})
	if err != nil {
		t.Fatal(err)
	}
	chunks := append(firstChunks, secondChunks...)
	first, second, err := AssembleSlashBlockProofBodies(context.Genesis, proof, chunks)
	if err != nil {
		t.Fatal(err)
	}
	if !slashHeaderEqual(first.Header, proof.First) ||
		!slashHeaderEqual(second.Header, proof.Second) {
		t.Fatal("assembled candidates differ from the signed proof headers")
	}
	if _, _, err := AssembleSlashBlockProofBodies(context.Genesis, proof, chunks[:len(chunks)-1]); err == nil {
		t.Fatal("proof with one missing candidate body was accepted")
	}
	foreign := append([]SlashBranchBodyChunk(nil), chunks...)
	foreign[0].EvidenceID = crypto.HashStr("foreign slash evidence")
	if _, _, err := AssembleSlashBlockProofBodies(context.Genesis, proof, foreign); err == nil {
		t.Fatal("candidate body chunk bound to another event was accepted")
	}
}

func TestSlashEvidenceChunkTransactionRequiresCanonicalBodyChunk(t *testing.T) {
	tx := Transaction{
		Version: TxVersionSlashEvidenceChunk,
		Inputs:  []RingInput{{}},
		Outputs: []Output{{}},
		Fee:     1,
		Extra:   []byte("not-a-chunk"),
	}
	if err := tx.Validate(); err == nil {
		t.Fatal("slash evidence transaction accepted malformed branch-body chunk")
	}
}
