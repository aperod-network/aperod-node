package core

import (
	"bytes"
	"fmt"

	"github.com/aperod/aperod/crypto"
)

// AssembleSlashBlockProofBodies reconstructs both complete candidate blocks
// referenced by a slash proof. It verifies canonical body encoding, Merkle and
// witness structure, and exact signed-header correspondence. Historical
// consensus replay remains the caller's responsibility.
func AssembleSlashBlockProofBodies(
	genesis crypto.Hash32,
	proof SlashBlockProof,
	chunks []SlashBranchBodyChunk,
) (Block, Block, error) {
	var empty Block
	if err := proof.checkShape(); err != nil {
		return empty, empty, err
	}
	eventID, err := SlashBlockEventID(genesis, proof.First.Height, proof.First.ValidatorPub)
	if err != nil {
		return empty, empty, err
	}
	firstHash, secondHash := proof.First.Hash(), proof.Second.Hash()
	byCandidate := map[crypto.Hash32][]SlashBranchBodyChunk{
		firstHash:  make([]SlashBranchBodyChunk, 0),
		secondHash: make([]SlashBranchBodyChunk, 0),
	}
	var totalDeclared uint64
	for i, chunk := range chunks {
		if err := chunk.validate(); err != nil {
			return empty, empty, fmt.Errorf("slash proof body chunk %d: %w", i, err)
		}
		if chunk.EvidenceID != eventID {
			return empty, empty, fmt.Errorf("slash proof body chunk %d has a different evidence ID", i)
		}
		if _, expected := byCandidate[chunk.CandidateHash]; !expected {
			return empty, empty, fmt.Errorf("slash proof body chunk %d names an unrelated candidate", i)
		}
		totalDeclared += uint64(chunk.TotalBytes)
		if totalDeclared > 2*MaxSlashBranchBodyBytes {
			return empty, empty, fmt.Errorf("slash proof candidate bodies exceed aggregate size limit")
		}
		byCandidate[chunk.CandidateHash] = append(byCandidate[chunk.CandidateHash], chunk)
	}
	firstChunks, secondChunks := byCandidate[firstHash], byCandidate[secondHash]
	if len(firstChunks) == 0 || len(secondChunks) == 0 {
		return empty, empty, fmt.Errorf("slash proof requires body chunks for both candidates")
	}
	first, err := AssembleSlashBranchBody(firstChunks)
	if err != nil {
		return empty, empty, fmt.Errorf("assemble first slash candidate: %w", err)
	}
	second, err := AssembleSlashBranchBody(secondChunks)
	if err != nil {
		return empty, empty, fmt.Errorf("assemble second slash candidate: %w", err)
	}
	if !slashHeaderEqual(first.Header, proof.First) || !slashHeaderEqual(second.Header, proof.Second) {
		return empty, empty, fmt.Errorf("slash proof candidate body header mismatch")
	}
	if err := first.Validate(); err != nil {
		return empty, empty, fmt.Errorf("first slash candidate block invalid: %w", err)
	}
	if err := second.Validate(); err != nil {
		return empty, empty, fmt.Errorf("second slash candidate block invalid: %w", err)
	}
	return first, second, nil
}

func slashHeaderEqual(a, b BlockHeader) bool {
	return a.Version == b.Version && a.WitnessRoot == b.WitnessRoot &&
		a.Height == b.Height && a.PrevHash == b.PrevHash &&
		a.MerkleRoot == b.MerkleRoot && a.Timestamp == b.Timestamp &&
		a.Round == b.Round && bytes.Equal(a.ValidatorPub, b.ValidatorPub) &&
		a.OraclePrice == b.OraclePrice && a.BaseFee == b.BaseFee &&
		bytes.Equal(a.Signature, b.Signature)
}
