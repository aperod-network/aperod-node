package store

import (
	"fmt"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

// SlashReplaySession is a disposable consensus state restored from an
// authenticated full-state checkpoint. It must never write to the canonical
// node database. ApplyCanonicalBlock must perform the full deterministic state
// transition and advance Tip to the supplied canonical block.
type SlashReplaySession interface {
	Tip() (uint64, crypto.Hash32)
	// StateRoot commits to every consensus state domain restored or replayed.
	StateRoot() (crypto.Hash32, error)
	ApplyCanonicalBlock(block core.Block) error
	ForkAtTip() (SlashReplayBranch, error)
	Close() error
}

// SlashReplayBranch is an independent disposable copy of a replayed parent.
// ValidateCandidate must run full consensus validation without committing the
// candidate to canonical storage.
type SlashReplayBranch interface {
	Tip() (uint64, crypto.Hash32)
	// StateRoot must not change during candidate validation.
	StateRoot() (crypto.Hash32, error)
	ValidateCandidate(block core.Block) error
	Close() error
}

// SlashReplayOpen restores a complete isolated state at the exact activation
// parent. The caller must authenticate the checkpoint certificate and all
// state payloads before returning a session.
type SlashReplayOpen func(checkpoint core.SlashStateCheckpoint) (SlashReplaySession, error)

type slashCanonicalReplayBlock struct {
	block      core.Block
	parentHash crypto.Hash32
	hash       crypto.Hash32
}

// replaySlashBranches restores state at activationHeight-1, streams the
// canonical history through the offense parent, and validates both candidates
// against separate forks of that parent. The canonical loader is called once
// per height so history bodies are not accumulated in memory.
func replaySlashBranches(
	checkpoint core.SlashStateCheckpoint,
	offenseHeight uint64,
	parentHash crypto.Hash32,
	authorityFork *core.ValidatorAuthorityFork,
	loadCanonical func(height uint64) (slashCanonicalReplayBlock, error),
	candidates [2]core.Block,
	open SlashReplayOpen,
) (err error) {
	activationHeight := checkpoint.ActivationHeight
	checkpointHeight := checkpoint.Height
	checkpointHash := checkpoint.BlockHash
	if checkpoint.Version != core.SlashStateCheckpointVersion ||
		activationHeight < 2 || checkpointHash == (crypto.Hash32{}) ||
		offenseHeight < activationHeight || parentHash == (crypto.Hash32{}) ||
		checkpoint.StateRoot == (crypto.Hash32{}) || checkpoint.Genesis == (crypto.Hash32{}) ||
		checkpoint.Height != activationHeight-1 ||
		authorityFork == nil || loadCanonical == nil || open == nil {
		return fmt.Errorf("slash replay: authenticated checkpoint, authority, history loader, and replay opener required")
	}

	session, err := open(checkpoint)
	if err != nil {
		return fmt.Errorf("slash replay: restore authenticated checkpoint: %w", err)
	}
	if session == nil {
		return fmt.Errorf("slash replay: checkpoint opener returned no session")
	}
	defer func() {
		if closeErr := session.Close(); closeErr != nil {
			err = joinSlashReplayError(err, fmt.Errorf("slash replay: close restored session: %w", closeErr))
		}
	}()

	height, hash := session.Tip()
	if height != checkpointHeight || hash != checkpointHash {
		return fmt.Errorf("slash replay: restored state tip differs from certified checkpoint")
	}
	checkpointStateRoot, err := session.StateRoot()
	if err != nil || checkpointStateRoot != checkpoint.StateRoot {
		return fmt.Errorf("slash replay: restored payload state differs from certified root: %v", err)
	}
	for replayHeight := activationHeight; replayHeight < offenseHeight; replayHeight++ {
		canonical, loadErr := loadCanonical(replayHeight)
		if loadErr != nil {
			return fmt.Errorf("slash replay: load canonical block %d: %w", replayHeight, loadErr)
		}
		if canonical.hash == (crypto.Hash32{}) || canonical.parentHash != hash ||
			canonical.block.Header.Height != replayHeight ||
			canonical.block.Header.PrevHash != canonical.parentHash {
			return fmt.Errorf("slash replay: canonical parent or height mismatch at %d", replayHeight)
		}
		authority := authorityFork.Authority(
			canonical.block.Header.ValidatorPub, canonical.block.Header.Height)
		if !canonical.block.Header.MatchesCanonicalIndexHash(canonical.hash, authority) {
			return fmt.Errorf("slash replay: canonical block identity mismatch at %d", replayHeight)
		}
		if err := session.ApplyCanonicalBlock(canonical.block); err != nil {
			return fmt.Errorf("slash replay: apply canonical block %d: %w", replayHeight, err)
		}
		gotHeight, gotHash := session.Tip()
		if gotHeight != replayHeight || gotHash != canonical.hash {
			return fmt.Errorf("slash replay: state transition did not reach canonical tip %d", replayHeight)
		}
		hash = canonical.hash
	}
	if height, gotHash := session.Tip(); height != offenseHeight-1 || gotHash != parentHash || hash != parentHash {
		return fmt.Errorf("slash replay: replayed state does not match the exact offense parent")
	}
	parentStateRoot, err := session.StateRoot()
	if err != nil || parentStateRoot == (crypto.Hash32{}) {
		return fmt.Errorf("slash replay: complete offense-parent state root unavailable: %v", err)
	}
	for i, candidate := range candidates {
		if candidate.Header.Height != offenseHeight || candidate.Header.PrevHash != parentHash {
			return fmt.Errorf("slash replay: candidate %d does not extend the offense parent", i)
		}
	}

	var branches [2]SlashReplayBranch
	var branchRoots [2]crypto.Hash32
	defer func() {
		for i := len(branches) - 1; i >= 0; i-- {
			if branches[i] != nil {
				if closeErr := branches[i].Close(); closeErr != nil {
					err = joinSlashReplayError(err, fmt.Errorf("slash replay: close candidate %d state: %w", i, closeErr))
				}
			}
		}
	}()
	for i := range branches {
		branch, forkErr := session.ForkAtTip()
		if forkErr != nil {
			branches[i] = branch
			return fmt.Errorf("slash replay: fork candidate %d state: %w", i, forkErr)
		}
		if branch == nil {
			return fmt.Errorf("slash replay: candidate %d fork is nil", i)
		}
		branches[i] = branch
	}

	for i, branch := range branches {
		height, hash := branch.Tip()
		if height != offenseHeight-1 || hash != parentHash {
			return fmt.Errorf("slash replay: candidate %d fork is not at the exact offense parent", i)
		}
		stateRoot, err := branch.StateRoot()
		if err != nil || stateRoot != parentStateRoot {
			return fmt.Errorf("slash replay: candidate %d fork state differs from the common parent: %v", i, err)
		}
		branchRoots[i] = stateRoot
	}
	if branchRoots[0] != branchRoots[1] {
		return fmt.Errorf("slash replay: candidate branches do not start from identical consensus state")
	}
	for i, branch := range branches {
		if err := branch.ValidateCandidate(candidates[i]); err != nil {
			return fmt.Errorf("slash replay: candidate %d failed full historical validation: %w", i, err)
		}
		stateRoot, err := branch.StateRoot()
		if err != nil || stateRoot != branchRoots[i] {
			return fmt.Errorf("slash replay: candidate %d validation mutated historical state: %v", i, err)
		}
	}
	return nil
}

func joinSlashReplayError(current, next error) error {
	if current == nil {
		return next
	}
	return fmt.Errorf("%w; %v", current, next)
}
