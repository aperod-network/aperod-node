package core

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"

	"github.com/aperod/aperod/crypto"
)

const (
	slashBranchBodyMagic = "ASBE"
	// SlashBranchBodyVersion is the canonical binary version for slash branch body chunks.
	SlashBranchBodyVersion = 1

	// MaxSlashBranchChunkBytes caps each chunk so it can be carried by a future
	// fee-bearing, versioned transaction without approaching the current block limit.
	MaxSlashBranchChunkBytes = 48 * 1024
	// MaxSlashBranchBodyBytes is a hard local assembly bound, not a consensus
	// activation or a claim that every historical block fits. Oversized evidence fails closed.
	MaxSlashBranchBodyBytes = 64 * 1024 * 1024

	slashBranchBodyChunkHeaderBytes = 4 + 1 + 32 + 32 + 32 + 4 + 4 + 4 + 4
	// MaxSlashBranchChunkEncodedBytes includes the fixed chunk header.
	MaxSlashBranchChunkEncodedBytes = slashBranchBodyChunkHeaderBytes + MaxSlashBranchChunkBytes
)

// SlashBranchBodyChunk carries one bounded piece of a conflicting block body.
// The bytes are not proof by themselves: callers must assemble the complete
// body, bind its hash to CandidateHash, and replay it against the historical
// parent before accepting slash evidence.
type SlashBranchBodyChunk struct {
	EvidenceID    crypto.Hash32
	CandidateHash crypto.Hash32
	BodyHash      crypto.Hash32
	Index         uint32
	Count         uint32
	TotalBytes    uint32
	Payload       []byte
}

func slashBranchBodyHash(raw []byte) crypto.Hash32 {
	return crypto.HashBytes([]byte("aperod/slash-branch-body/v1"), raw)
}

// MarshalSlashBranchBody returns the same JSON representation used by the
// node's current block store. Canonical re-encoding is required by the decoder.
func MarshalSlashBranchBody(block Block) ([]byte, error) {
	raw, err := json.Marshal(block)
	if err != nil {
		return nil, fmt.Errorf("slash branch body: encode block: %w", err)
	}
	if len(raw) == 0 || len(raw) > MaxSlashBranchBodyBytes {
		return nil, fmt.Errorf("slash branch body: encoded body size %d is outside bounds", len(raw))
	}
	return raw, nil
}

// SplitSlashBranchBody constructs content-addressed, independently owned
// chunks. EvidenceID must be the chain-bound slash event ID.
func SplitSlashBranchBody(evidenceID crypto.Hash32, block Block) ([]SlashBranchBodyChunk, error) {
	if evidenceID == (crypto.Hash32{}) {
		return nil, fmt.Errorf("slash branch body: evidence ID required")
	}
	raw, err := MarshalSlashBranchBody(block)
	if err != nil {
		return nil, err
	}
	candidateHash := block.Hash()
	if candidateHash == (crypto.Hash32{}) {
		return nil, fmt.Errorf("slash branch body: candidate block hash required")
	}
	chunkCount := (len(raw) + MaxSlashBranchChunkBytes - 1) / MaxSlashBranchChunkBytes
	if chunkCount == 0 || uint64(chunkCount) > math.MaxUint32 {
		return nil, fmt.Errorf("slash branch body: invalid chunk count")
	}
	bodyHash := slashBranchBodyHash(raw)
	chunks := make([]SlashBranchBodyChunk, chunkCount)
	for i := range chunks {
		start := i * MaxSlashBranchChunkBytes
		end := start + MaxSlashBranchChunkBytes
		if end > len(raw) {
			end = len(raw)
		}
		chunks[i] = SlashBranchBodyChunk{
			EvidenceID:    evidenceID,
			CandidateHash: candidateHash,
			BodyHash:      bodyHash,
			Index:         uint32(i),          // #nosec G115 -- bounded by chunkCount
			Count:         uint32(chunkCount), // #nosec G115 -- bounded by MaxSlashBranchBodyBytes/MaxSlashBranchChunkBytes
			TotalBytes:    uint32(len(raw)),   // #nosec G115 -- bounded by MaxSlashBranchBodyBytes
			Payload:       append([]byte(nil), raw[start:end]...),
		}
	}
	return chunks, nil
}

func (c SlashBranchBodyChunk) validate() error {
	if c.EvidenceID == (crypto.Hash32{}) || c.CandidateHash == (crypto.Hash32{}) ||
		c.BodyHash == (crypto.Hash32{}) {
		return fmt.Errorf("slash branch chunk: nonzero evidence, candidate and body hashes required")
	}
	if c.TotalBytes == 0 || uint64(c.TotalBytes) > MaxSlashBranchBodyBytes {
		return fmt.Errorf("slash branch chunk: total body size outside bounds")
	}
	if c.Count == 0 || c.Index >= c.Count {
		return fmt.Errorf("slash branch chunk: invalid index or count")
	}
	expectedCount := (uint64(c.TotalBytes) + MaxSlashBranchChunkBytes - 1) / MaxSlashBranchChunkBytes
	if uint64(c.Count) != expectedCount {
		return fmt.Errorf("slash branch chunk: count does not match body size")
	}
	expectedLength := MaxSlashBranchChunkBytes
	if c.Index == c.Count-1 {
		expectedLength = int(uint64(c.TotalBytes) - uint64(c.Index)*MaxSlashBranchChunkBytes)
	}
	if len(c.Payload) != expectedLength {
		return fmt.Errorf("slash branch chunk: payload length %d, want %d", len(c.Payload), expectedLength)
	}
	return nil
}

// MarshalBinary uses a fixed, versioned header and rejects oversized payloads.
func (c SlashBranchBodyChunk) MarshalBinary() ([]byte, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	out := make([]byte, slashBranchBodyChunkHeaderBytes+len(c.Payload))
	copy(out[:4], slashBranchBodyMagic)
	out[4] = SlashBranchBodyVersion
	offset := 5
	copy(out[offset:offset+32], c.EvidenceID[:])
	offset += 32
	copy(out[offset:offset+32], c.CandidateHash[:])
	offset += 32
	copy(out[offset:offset+32], c.BodyHash[:])
	offset += 32
	binary.BigEndian.PutUint32(out[offset:offset+4], c.Index)
	offset += 4
	binary.BigEndian.PutUint32(out[offset:offset+4], c.Count)
	offset += 4
	binary.BigEndian.PutUint32(out[offset:offset+4], c.TotalBytes)
	offset += 4
	binary.BigEndian.PutUint32(out[offset:offset+4], uint32(len(c.Payload))) // #nosec G115 -- len(c.Payload) bounded by MaxSlashBranchChunkBytes
	offset += 4
	copy(out[offset:], c.Payload)
	return out, nil
}

// DecodeSlashBranchBodyChunk accepts exactly one supported canonical chunk.
func DecodeSlashBranchBodyChunk(raw []byte) (SlashBranchBodyChunk, error) {
	var chunk SlashBranchBodyChunk
	if len(raw) < slashBranchBodyChunkHeaderBytes || string(raw[:4]) != slashBranchBodyMagic ||
		raw[4] != SlashBranchBodyVersion {
		return chunk, fmt.Errorf("slash branch chunk: unsupported encoding")
	}
	offset := 5
	copy(chunk.EvidenceID[:], raw[offset:offset+32])
	offset += 32
	copy(chunk.CandidateHash[:], raw[offset:offset+32])
	offset += 32
	copy(chunk.BodyHash[:], raw[offset:offset+32])
	offset += 32
	chunk.Index = binary.BigEndian.Uint32(raw[offset : offset+4])
	offset += 4
	chunk.Count = binary.BigEndian.Uint32(raw[offset : offset+4])
	offset += 4
	chunk.TotalBytes = binary.BigEndian.Uint32(raw[offset : offset+4])
	offset += 4
	payloadLength := binary.BigEndian.Uint32(raw[offset : offset+4])
	offset += 4
	if int(payloadLength) != len(raw)-offset {
		return SlashBranchBodyChunk{}, fmt.Errorf("slash branch chunk: payload length mismatch")
	}
	chunk.Payload = append([]byte(nil), raw[offset:]...)
	if err := chunk.validate(); err != nil {
		return SlashBranchBodyChunk{}, err
	}
	return chunk, nil
}

// AssembleSlashBranchBody verifies complete ordered coverage and content
// identity before returning the candidate block. It does not validate
// consensus, signatures or historical state.
func AssembleSlashBranchBody(chunks []SlashBranchBodyChunk) (Block, error) {
	var zero Block
	if len(chunks) == 0 {
		return zero, fmt.Errorf("slash branch body: no chunks")
	}
	first := chunks[0]
	if err := first.validate(); err != nil {
		return zero, err
	}
	if uint64(len(chunks)) != uint64(first.Count) {
		return zero, fmt.Errorf("slash branch body: incomplete chunk set")
	}
	ordered := make([][]byte, first.Count)
	for _, chunk := range chunks {
		if err := chunk.validate(); err != nil {
			return zero, err
		}
		if chunk.EvidenceID != first.EvidenceID || chunk.CandidateHash != first.CandidateHash ||
			chunk.BodyHash != first.BodyHash || chunk.Count != first.Count ||
			chunk.TotalBytes != first.TotalBytes {
			return zero, fmt.Errorf("slash branch body: inconsistent chunk manifest")
		}
		if ordered[chunk.Index] != nil {
			return zero, fmt.Errorf("slash branch body: duplicate chunk index")
		}
		ordered[chunk.Index] = chunk.Payload
	}
	raw := make([]byte, 0, int(first.TotalBytes))
	for index, payload := range ordered {
		if payload == nil {
			return zero, fmt.Errorf("slash branch body: missing chunk %d", index)
		}
		raw = append(raw, payload...)
	}
	if len(raw) != int(first.TotalBytes) || slashBranchBodyHash(raw) != first.BodyHash {
		return zero, fmt.Errorf("slash branch body: size or content hash mismatch")
	}
	var block Block
	if err := json.Unmarshal(raw, &block); err != nil {
		return zero, fmt.Errorf("slash branch body: decode block: %w", err)
	}
	canonical, err := json.Marshal(block)
	if err != nil || !bytes.Equal(canonical, raw) {
		return zero, fmt.Errorf("slash branch body: noncanonical block encoding")
	}
	if block.Hash() != first.CandidateHash {
		return zero, fmt.Errorf("slash branch body: candidate hash mismatch")
	}
	return block, nil
}
