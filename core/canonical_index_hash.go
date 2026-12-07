package core

import (
	"encoding/binary"

	"github.com/aperod/aperod/crypto"
)

// MatchesCanonicalIndexHash binds a decoded header to its persisted canonical
// block ID. Current IDs match Hash(); pre-field version-zero headers may use
// one of the historical encodings, but only when the canonical ID signature
// verifies under the supplied authority.
func (h *BlockHeader) MatchesCanonicalIndexHash(indexedHash crypto.Hash32, authority crypto.ValidatorPubKey) bool {
	if h == nil {
		return false
	}
	if h.Hash() == indexedHash {
		return true
	}
	if h.Version != 0 {
		return false
	}
	for _, candidate := range HistoricalHeaderHashCandidates(*h) {
		if candidate == indexedHash && authority.Verify(indexedHash, h.Signature) {
			return true
		}
	}
	return false
}

// HistoricalHeaderHashCandidates returns the known pre-field header encodings
// for version-zero blocks, in their historical compatibility order.
func HistoricalHeaderHashCandidates(header BlockHeader) [3]crypto.Hash32 {
	return [3]crypto.Hash32{
		HistoricalHeaderHash(header, false, false),
		HistoricalHeaderHash(header, true, false),
		HistoricalHeaderHash(header, false, true),
	}
}

// CanonicalParentHashCandidates returns known block-ID encodings that a
// following block may reference for this authenticated parent header. During
// historical header-codec transitions, the height index can retain a legacy
// ID while the child PrevHash contains the current header hash.
//
// Callers must authenticate the parent header against its canonical height
// index before accepting one of these references.
func CanonicalParentHashCandidates(header BlockHeader) [4]crypto.Hash32 {
	current := header.Hash()
	candidates := [4]crypto.Hash32{current, current, current, current}
	if header.Version == 0 {
		historical := HistoricalHeaderHashCandidates(header)
		copy(candidates[1:], historical[:])
	}
	return candidates
}

// HistoricalHeaderHash computes a version-zero header ID from the original
// field set, optionally including OraclePrice or BaseFee. It is only for
// validating already-indexed historical records, never for consensus admission.
func HistoricalHeaderHash(header BlockHeader, includeOraclePrice, includeBaseFee bool) crypto.Hash32 {
	var height, timestamp, oraclePrice, baseFee [8]byte
	var round [4]byte
	binary.LittleEndian.PutUint64(height[:], header.Height)
	// #nosec G115 -- preserve the historical signed timestamp's two's-complement wire bits.
	binary.LittleEndian.PutUint64(timestamp[:], uint64(header.Timestamp))
	binary.LittleEndian.PutUint32(round[:], header.Round)

	parts := [][]byte{
		height[:],
		header.PrevHash[:],
		header.MerkleRoot[:],
		timestamp[:],
		round[:],
		header.ValidatorPub,
	}
	if includeOraclePrice {
		binary.LittleEndian.PutUint64(oraclePrice[:], header.OraclePrice)
		parts = append(parts, oraclePrice[:])
	}
	if includeBaseFee {
		binary.LittleEndian.PutUint64(baseFee[:], header.BaseFee)
		parts = append(parts, baseFee[:])
	}
	return crypto.HashBytes(parts...)
}
