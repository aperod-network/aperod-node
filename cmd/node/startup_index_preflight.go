package main

import (
	"fmt"

	"github.com/aperod/aperod/store"
)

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
