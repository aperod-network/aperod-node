package core

import (
	"fmt"

	"github.com/aperod/aperod/crypto"
)

// A collateral migration proves the key image of the original staked output.
// Slash settlement later removes that output from the staked set, so the key
// image is the only durable barrier against spending the source again. It must
// be spent from the migration block onwards, in memory and on disk.

// CollateralMigrationKeyImages returns the source key images that a committed
// migration transaction permanently consumes. Other transactions yield none.
func CollateralMigrationKeyImages(tx Transaction) ([]crypto.KeyImage, error) {
	if !tx.IsStake() {
		return nil, nil
	}
	var lots []StakeCollateralMigrationLotV1
	switch {
	case IsStakeCollateralMigrationExtraV1(tx.Extra):
		a, err := decodeStakeCollateralMigrationTransactionV1(tx)
		if err != nil {
			return nil, err
		}
		lots = a.Lots
	case IsStakeCollateralMigrationExtraV2(tx.Extra):
		a, err := decodeStakeCollateralMigrationTransactionV2(tx)
		if err != nil {
			return nil, err
		}
		lots = a.Lots
	}
	images := make([]crypto.KeyImage, 0, len(lots))
	for _, lot := range lots {
		images = append(images, lot.OwnerKeyImage)
	}
	return images, nil
}

// AffectsValidatorRegistry reports whether a restart must replay the block
// containing tx to rebuild validator state.
func (tx *Transaction) AffectsValidatorRegistry() bool {
	return tx.IsStake() || tx.IsStakeSlashSettlement() || tx.IsStakeSlashSettlementV2() ||
		tx.IsValidatorInactivitySettlement() || tx.IsFinalityParticipation()
}

// markCollateralKeyImage records image as spent and reports whether this call
// inserted it, so that a rollback never removes an earlier spend.
func (s *UTXOSet) markCollateralKeyImage(image crypto.KeyImage) (bool, error) {
	canonical, err := crypto.CanonicalKeyImage(image)
	if err != nil {
		return false, fmt.Errorf("collateral key image: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	spent, err := s.keyImages.lookup(canonical)
	if err != nil {
		return false, fmt.Errorf("collateral key image lookup: %w", err)
	}
	if spent {
		return false, nil
	}
	s.keyImages.insert(canonical)
	return true, nil
}

func (s *UTXOSet) unmarkCollateralKeyImage(image crypto.KeyImage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if canonical, err := crypto.CanonicalKeyImage(image); err == nil {
		s.keyImages.remove(canonical)
	}
}

// burnCollateralKeyImagesLocked spends every image and remembers the new ones
// for the enclosing block's rollback. The caller holds r.mu.
func (r *ValidatorRegistry) burnCollateralKeyImagesLocked(images []crypto.KeyImage) error {
	if r.utxos == nil {
		return nil
	}
	for _, image := range images {
		inserted, err := r.utxos.markCollateralKeyImage(image)
		if err != nil {
			return err
		}
		if inserted {
			r.insertedCollateralImages = append(r.insertedCollateralImages, image)
		}
	}
	return nil
}
