package store

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/util"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

const (
	slashBranchBodyChunkPrefix       = "consensus/slash-branch-body/v1/"
	maxSlashBranchCarrierRecordsRead = 8192
)

func slashBranchBodyManifestPrefix(evidenceID, candidateHash crypto.Hash32) []byte {
	key := make([]byte, len(slashBranchBodyChunkPrefix)+64)
	copy(key, slashBranchBodyChunkPrefix)
	copy(key[len(slashBranchBodyChunkPrefix):], evidenceID[:])
	copy(key[len(slashBranchBodyChunkPrefix)+32:], candidateHash[:])
	return key
}

func slashBranchBodyChunkKey(chunk core.SlashBranchBodyChunk, carrierHeight uint64,
	carrierHash crypto.Hash32, txIndex uint32) []byte {
	key := make([]byte, len(slashBranchBodyChunkPrefix)+64+32+4+8+32+4)
	copy(key, slashBranchBodyChunkPrefix)
	offset := len(slashBranchBodyChunkPrefix)
	copy(key[offset:offset+32], chunk.EvidenceID[:])
	offset += 32
	copy(key[offset:offset+32], chunk.CandidateHash[:])
	offset += 32
	copy(key[offset:offset+32], chunk.BodyHash[:])
	offset += 32
	binary.BigEndian.PutUint32(key[offset:offset+4], chunk.Index)
	offset += 4
	binary.BigEndian.PutUint64(key[offset:offset+8], carrierHeight)
	offset += 8
	copy(key[offset:offset+32], carrierHash[:])
	offset += 32
	binary.BigEndian.PutUint32(key[offset:offset+4], txIndex)
	return key
}

type slashBranchChunkCarrierRecord struct {
	Header core.BlockHeader `json:"header"`
	Tx     core.Transaction `json:"tx"`
	Proof  core.MerkleProof `json:"proof"`
}

// appendCanonicalSlashBranchBodyChunks stores chunk carriers in the same
// fsynced batch as their canonical block. Records are keyed by carrier identity
// so a later height-index replacement cannot make an orphaned chunk canonical.
func appendCanonicalSlashBranchBodyChunks(batch *leveldb.Batch, block *core.Block,
	height uint64, hash crypto.Hash32) error {
	if batch == nil || block == nil {
		return fmt.Errorf("slash branch store: canonical batch and block required")
	}
	for i := range block.Txs {
		tx := &block.Txs[i]
		if !tx.IsSlashEvidenceChunk() {
			continue
		}
		if block.Header.Height != height || block.Hash() != hash {
			return fmt.Errorf("slash branch store: carrier block identity mismatch")
		}
		if block.Header.MerkleRoot != core.MerkleRoot(block.Txs) {
			return fmt.Errorf("slash branch store: carrier transaction root mismatch")
		}
		if uint64(i) > uint64(^uint32(0)) {
			return fmt.Errorf("slash branch store: transaction index exceeds wire limit")
		}
		chunk, err := core.DecodeSlashBranchBodyChunk(tx.Extra)
		if err != nil {
			return fmt.Errorf("slash branch store: malformed canonical carrier: %w", err)
		}
		key := slashBranchBodyChunkKey(chunk, height, hash, uint32(i))
		record := slashBranchChunkCarrierRecord{
			Header: block.Header,
			Tx:     *tx,
			Proof:  *core.GenerateMerkleProof(block.Txs, i),
		}
		raw, err := json.Marshal(record)
		if err != nil {
			return fmt.Errorf("slash branch store: encode carrier inclusion proof: %w", err)
		}
		batch.Put(key, raw)
	}
	return nil
}

type slashBranchBodyManifest struct {
	bodyHash crypto.Hash32
	chunks   map[uint32]core.SlashBranchBodyChunk
	invalid  bool
}

func (m *slashBranchBodyManifest) add(chunk core.SlashBranchBodyChunk) {
	if m.chunks == nil {
		m.chunks = make(map[uint32]core.SlashBranchBodyChunk, chunk.Count)
	}
	if prior, exists := m.chunks[chunk.Index]; exists {
		if !bytes.Equal(prior.Payload, chunk.Payload) ||
			prior.Count != chunk.Count || prior.TotalBytes != chunk.TotalBytes {
			m.invalid = true
		}
		return
	}
	m.chunks[chunk.Index] = chunk
}

func (m *slashBranchBodyManifest) assemble() (core.Block, bool) {
	if m.invalid || len(m.chunks) == 0 {
		return core.Block{}, false
	}
	first := m.chunks[0]
	if len(m.chunks) != int(first.Count) {
		return core.Block{}, false
	}
	chunks := make([]core.SlashBranchBodyChunk, 0, len(m.chunks))
	for i := uint32(0); i < first.Count; i++ {
		chunk, ok := m.chunks[i]
		if !ok {
			return core.Block{}, false
		}
		chunks = append(chunks, chunk)
	}
	block, err := core.AssembleSlashBranchBody(chunks)
	return block, err == nil
}

// GetCanonicalSlashBranchBody assembles a body only from chunks whose carrier
// blocks are still canonical at the same LevelDB snapshot. This preserves
// proof availability after ordinary block-body pruning while ignoring orphaned
// carriers. The caller must still replay the candidate against its historical
// parent and compare the returned header with the signed proof.
func (d *DB) GetCanonicalSlashBranchBody(evidenceID, candidateHash crypto.Hash32) (core.Block, error) {
	var zero core.Block
	if evidenceID == (crypto.Hash32{}) || candidateHash == (crypto.Hash32{}) {
		return zero, fmt.Errorf("slash branch store: evidence and candidate hashes required")
	}
	snapshot, err := d.db.GetSnapshot()
	if err != nil {
		return zero, err
	}
	defer snapshot.Release()
	return readCanonicalSlashBranchBody(snapshot, evidenceID, candidateHash)
}

func readCanonicalSlashBranchBody(snapshot *leveldb.Snapshot, evidenceID, candidateHash crypto.Hash32) (core.Block, error) {
	var zero core.Block
	if snapshot == nil || evidenceID == (crypto.Hash32{}) || candidateHash == (crypto.Hash32{}) {
		return zero, fmt.Errorf("slash branch store: snapshot, evidence and candidate hashes required")
	}
	prefix := slashBranchBodyManifestPrefix(evidenceID, candidateHash)
	iter := snapshot.NewIterator(util.BytesPrefix(prefix), nil)
	defer iter.Release()

	var manifest *slashBranchBodyManifest
	var previousBodyHash crypto.Hash32
	var result core.Block
	validManifests := 0
	recordCount := 0
	flush := func() {
		if manifest == nil {
			return
		}
		block, ok := manifest.assemble()
		if ok && block.Hash() == candidateHash {
			validManifests++
			if validManifests == 1 {
				result = block
			}
		}
	}
	for iter.Next() {
		recordCount++
		if recordCount > maxSlashBranchCarrierRecordsRead {
			return zero, fmt.Errorf("slash branch store: canonical carrier record limit exceeded")
		}
		key := iter.Key()
		offset := len(slashBranchBodyChunkPrefix) + 64
		if len(key) != offset+32+4+8+32+4 {
			return zero, fmt.Errorf("slash branch store: malformed carrier key")
		}
		var bodyHash crypto.Hash32
		copy(bodyHash[:], key[offset:offset+32])
		offset += 32
		index := binary.BigEndian.Uint32(key[offset : offset+4])
		offset += 4
		carrierHeight := binary.BigEndian.Uint64(key[offset : offset+8])
		offset += 8
		var carrierHash crypto.Hash32
		copy(carrierHash[:], key[offset:offset+32])

		canonicalHash, getErr := snapshot.Get(heightKey(carrierHeight), nil)
		if getErr == leveldb.ErrNotFound || getErr == nil && !bytes.Equal(canonicalHash, carrierHash[:]) {
			continue
		}
		if getErr != nil {
			return zero, fmt.Errorf("slash branch store: read carrier canonical height: %w", getErr)
		}
		var record slashBranchChunkCarrierRecord
		if decodeErr := json.Unmarshal(iter.Value(), &record); decodeErr != nil {
			return zero, fmt.Errorf("slash branch store: decode canonical carrier receipt: %w", decodeErr)
		}
		canonicalRecord, encodeErr := json.Marshal(record)
		if encodeErr != nil || !bytes.Equal(canonicalRecord, iter.Value()) {
			return zero, fmt.Errorf("slash branch store: noncanonical carrier receipt")
		}
		if record.Header.Height != carrierHeight || record.Header.Hash() != carrierHash ||
			len(record.Proof.Path) > 16 || record.Proof.Leaf != record.Tx.Hash() ||
			!record.Proof.Verify(record.Header.MerkleRoot) || !record.Tx.IsSlashEvidenceChunk() {
			return zero, fmt.Errorf("slash branch store: carrier transaction inclusion proof failed")
		}
		chunk, decodeErr := core.DecodeSlashBranchBodyChunk(record.Tx.Extra)
		if decodeErr != nil {
			return zero, fmt.Errorf("slash branch store: decode canonical carrier: %w", decodeErr)
		}
		if chunk.EvidenceID != evidenceID || chunk.CandidateHash != candidateHash ||
			chunk.BodyHash != bodyHash || chunk.Index != index {
			return zero, fmt.Errorf("slash branch store: carrier key/value mismatch")
		}
		if manifest == nil || bodyHash != previousBodyHash {
			flush()
			if validManifests > 1 {
				return zero, fmt.Errorf("slash branch store: multiple valid candidate bodies")
			}
			manifest = &slashBranchBodyManifest{bodyHash: bodyHash, chunks: make(map[uint32]core.SlashBranchBodyChunk)}
			previousBodyHash = bodyHash
		}
		if manifest.bodyHash != bodyHash {
			return zero, fmt.Errorf("slash branch store: manifest ordering invariant failed")
		}
		manifest.add(chunk)
	}
	if err := iter.Error(); err != nil {
		return zero, fmt.Errorf("slash branch store: iterate canonical carriers: %w", err)
	}
	flush()
	if validManifests > 1 {
		return zero, fmt.Errorf("slash branch store: multiple valid candidate bodies")
	}
	if validManifests == 0 {
		return zero, fmt.Errorf("slash branch store: complete canonical candidate body not found")
	}
	return result, nil
}
