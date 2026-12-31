package store

import (
	"encoding/binary"
	"fmt"
)

const slashReplayArchiveActivationMetaKey = "consensus/slash-replay-archive-activation/v1"

// BindSlashReplayArchiveActivation permanently pins the earliest configured
// validator-penalty activation. The activation must be in the future when it
// is first bound so pruning cannot already have crossed its replay anchor.
// Passing zero is allowed only before a binding exists.
func (d *DB) BindSlashReplayArchiveActivation(activation uint64) error {
	existing, err := d.GetMeta(slashReplayArchiveActivationMetaKey)
	if err != nil {
		return fmt.Errorf("read slash replay archive activation: %w", err)
	}
	if activation == 0 {
		if existing != nil {
			return fmt.Errorf("slash replay archive activation cannot be disabled after binding")
		}
		return nil
	}
	if activation < 2 {
		return fmt.Errorf("slash replay archive activation must leave a prior checkpoint")
	}

	if existing != nil {
		if len(existing) != 8 || binary.LittleEndian.Uint64(existing) != activation {
			return fmt.Errorf("slash replay archive activation conflicts with its durable binding")
		}
		cursor, err := slashReplayPruneCursor(d)
		if err != nil {
			return err
		}
		if cursor >= activation-1 {
			return fmt.Errorf("slash replay pruning already crossed the bound checkpoint")
		}
		return nil
	}

	tipBytes, err := d.GetMeta("tip/height")
	if err != nil {
		return fmt.Errorf("read tip before binding slash replay archive: %w", err)
	}
	if len(tipBytes) != 8 {
		return fmt.Errorf("cannot bind slash replay archive without a valid canonical tip")
	}
	tip := binary.LittleEndian.Uint64(tipBytes)
	if tip == ^uint64(0) || activation <= tip+1 {
		return fmt.Errorf("slash replay archive activation must be beyond the next block")
	}

	cursor, err := slashReplayPruneCursor(d)
	if err != nil {
		return err
	}
	if cursor >= activation-1 {
		return fmt.Errorf("slash replay pruning already crossed the proposed checkpoint")
	}

	var encoded [8]byte
	binary.LittleEndian.PutUint64(encoded[:], activation)
	if err := d.PutMetaSync(slashReplayArchiveActivationMetaKey, encoded[:]); err != nil {
		return fmt.Errorf("persist slash replay archive activation: %w", err)
	}
	return nil
}

func slashReplayPruneCursor(d *DB) (uint64, error) {
	raw, err := d.GetMeta("prune_cursor")
	if err != nil {
		return 0, fmt.Errorf("read pruning cursor for slash replay archive: %w", err)
	}
	if raw == nil {
		return 0, nil
	}
	if len(raw) != 8 {
		return 0, fmt.Errorf("corrupt pruning cursor while binding slash replay archive")
	}
	return binary.LittleEndian.Uint64(raw), nil
}
