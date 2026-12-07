package main

import (
	"encoding/json"
	"fmt"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

type startupIndexSourceDB interface {
	GetRawBlockByHeight(uint64) ([]byte, error)
	GetBlockHashByHeight(uint64) (crypto.Hash32, error)
	GetTip() (crypto.Hash32, uint64, error)
}

// preflightStartupIndexSource authenticates the source chain before destructive
// index reset, not only after it in runStartupScan. Startup owns the database;
// no consensus writer may run concurrently with this preflight and reset.
// This proves linkage/identity, not full historical consensus validity.
func preflightStartupIndexSource(
	db startupIndexSourceDB,
	tipHeight uint64,
	tipHash, genesisHeaderHash, genesisIndexHash crypto.Hash32,
	authority func(crypto.ValidatorPubKey, uint64) crypto.ValidatorPubKey,
) error {
	if tipHash == (crypto.Hash32{}) || genesisHeaderHash == (crypto.Hash32{}) ||
		genesisIndexHash == (crypto.Hash32{}) || authority == nil {
		return fmt.Errorf("startup index source: explicit tip, genesis anchors and authority required")
	}
	checkTip := func() error {
		hash, height, err := db.GetTip()
		if err != nil {
			return fmt.Errorf("startup index source: read tip: %w", err)
		}
		if hash != tipHash || height != tipHeight {
			return fmt.Errorf("startup index source: stored tip changed or differs from expected tip")
		}
		return nil
	}
	if err := checkTip(); err != nil {
		return err
	}
	var parents [4]crypto.Hash32
	for height := uint64(0); ; height++ {
		raw, err := db.GetRawBlockByHeight(height)
		if err != nil {
			return fmt.Errorf("startup index source: read block %d: %w", height, err)
		}
		if len(raw) == 0 {
			return fmt.Errorf("startup index source: missing block %d", height)
		}
		var block core.Block
		if err := json.Unmarshal(raw, &block); err != nil {
			return fmt.Errorf("startup index source: decode block %d: %w", height, err)
		}
		if block.Header.Height != height {
			return fmt.Errorf("startup index source: height %d contains block height %d", height, block.Header.Height)
		}
		indexedHash, err := db.GetBlockHashByHeight(height)
		if err != nil {
			return fmt.Errorf("startup index source: read index at height %d: %w", height, err)
		}
		if !block.Header.MatchesCanonicalIndexHash(indexedHash, authority(block.Header.ValidatorPub, height)) {
			return fmt.Errorf("startup index source: body/index hash mismatch at height %d", height)
		}
		if height == 0 {
			if block.Header.PrevHash != (crypto.Hash32{}) ||
				block.Hash() != genesisHeaderHash || indexedHash != genesisIndexHash {
				return fmt.Errorf("startup index source: genesis differs from configured chain identity")
			}
		} else {
			matchesParent := false
			for _, parent := range parents {
				if block.Header.PrevHash == parent {
					matchesParent = true
					break
				}
			}
			if !matchesParent {
				return fmt.Errorf("startup index source: canonical parent mismatch at height %d", height)
			}
		}
		if height == tipHeight {
			if indexedHash != tipHash {
				return fmt.Errorf("startup index source: final indexed hash differs from stored tip")
			}
			break // Also avoids wrapping uint64 on a malformed maximum-height input.
		}
		parents = core.CanonicalParentHashCandidates(block.Header)
	}
	return checkTip()
}

// preflightStartupIndexReset proves that the canonical height index and its
// block bodies are present before a strict rebuild clears existing derived
// indexes. This is especially important when migrating a legacy database:
// pruning or an incomplete backup must not erase usable indexes before the
// rebuild discovers that historical blocks are unavailable.
func preflightStartupIndexReset(db *store.DB, tipHeight uint64) error {
	missing, firstMissing, err := db.CountMissingHeights(tipHeight)
	if err != nil {
		return fmt.Errorf("scan canonical height-index coverage: %w", err)
	}
	if missing > 0 {
		return fmt.Errorf(
			"refusing to clear existing indexes: %d canonical height-index entries are missing (first height %d)",
			missing, firstMissing,
		)
	}

	broken, firstBroken, err := db.CheckAllHeightIndex(tipHeight, 0)
	if err != nil {
		return fmt.Errorf("verify canonical height-index block bodies: %w", err)
	}
	if broken > 0 {
		return fmt.Errorf(
			"refusing to clear existing indexes: %d canonical height-index entries are broken (first height %d)",
			broken, firstBroken,
		)
	}
	return nil
}
