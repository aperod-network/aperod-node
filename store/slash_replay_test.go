package store

import (
	"fmt"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

type replayTrace struct {
	applied []uint64
	forks   int
	checked []crypto.Hash32
}

type tracedReplaySession struct {
	height       uint64
	hash         crypto.Hash32
	trace        *replayTrace
	rootOverride crypto.Hash32
}

func (s *tracedReplaySession) Tip() (uint64, crypto.Hash32) { return s.height, s.hash }

func (s *tracedReplaySession) StateRoot() (crypto.Hash32, error) {
	if s.rootOverride != (crypto.Hash32{}) {
		return s.rootOverride, nil
	}
	return crypto.HashBytes([]byte("traced replay state"), s.hash[:]), nil
}

func (s *tracedReplaySession) ApplyCanonicalBlock(block core.Block) error {
	if block.Header.Height != s.height+1 || block.Header.PrevHash != s.hash {
		return fmt.Errorf("non-extending canonical block")
	}
	s.height, s.hash = block.Header.Height, block.Hash()
	s.rootOverride = crypto.Hash32{}
	s.trace.applied = append(s.trace.applied, s.height)
	return nil
}

func (s *tracedReplaySession) ForkAtTip() (SlashReplayBranch, error) {
	s.trace.forks++
	return &tracedReplayBranch{
		height: s.height, hash: s.hash, trace: s.trace, rootOverride: s.rootOverride,
	}, nil
}

func (s *tracedReplaySession) Close() error { return nil }

type tracedReplayBranch struct {
	height       uint64
	hash         crypto.Hash32
	trace        *replayTrace
	rootOverride crypto.Hash32
}

func (b *tracedReplayBranch) Tip() (uint64, crypto.Hash32) { return b.height, b.hash }

func (b *tracedReplayBranch) StateRoot() (crypto.Hash32, error) {
	if b.rootOverride != (crypto.Hash32{}) {
		return b.rootOverride, nil
	}
	return crypto.HashBytes([]byte("traced replay state"), b.hash[:]), nil
}

func (b *tracedReplayBranch) ValidateCandidate(block core.Block) error {
	if block.Header.Height != b.height+1 || block.Header.PrevHash != b.hash {
		return fmt.Errorf("candidate does not extend replayed tip")
	}
	b.trace.checked = append(b.trace.checked, block.Hash())
	return nil
}

func (b *tracedReplayBranch) Close() error { return nil }

func TestReplaySlashBranchesReplaysCanonicalPathThenForksBothCandidates(t *testing.T) {
	private, public, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	blocks := make([]core.Block, 4)
	for height := range blocks {
		blocks[height].Header = core.BlockHeader{
			Height: uint64(height), Round: uint32(height), Timestamp: int64(height + 1),
			ValidatorPub: public, MerkleRoot: core.MerkleRoot(nil),
		}
		if height > 0 {
			blocks[height].Header.PrevHash = blocks[height-1].Hash()
		}
		if err := blocks[height].Header.Sign(private); err != nil {
			t.Fatal(err)
		}
	}
	_, unrelatedIdentity, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	replacementKey, replacement, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	authorityFork := &core.ValidatorAuthorityFork{
		Version: 1, Genesis: blocks[0].Hash(), Height: 2, Parent: blocks[1].Hash(),
		Identity: unrelatedIdentity, Replacement: replacement,
		RegistrySHA256: crypto.HashBytes([]byte("replay registry")),
	}
	authorityFork.Possession, err = replacementKey.Sign(authorityFork.Message())
	if err != nil {
		t.Fatal(err)
	}

	first := core.Block{Header: core.BlockHeader{
		Height: 4, Round: 4, Timestamp: 5, PrevHash: blocks[3].Hash(),
		ValidatorPub: public, MerkleRoot: crypto.HashBytes([]byte("first")),
	}}
	if err := first.Header.Sign(private); err != nil {
		t.Fatal(err)
	}
	second := first
	second.Header.Timestamp++
	if err := second.Header.Sign(private); err != nil {
		t.Fatal(err)
	}

	trace := &replayTrace{}
	canonicalAt := func(height uint64) (slashCanonicalReplayBlock, error) {
		if height < 2 || height > 3 {
			return slashCanonicalReplayBlock{}, fmt.Errorf("unexpected height %d", height)
		}
		block := blocks[height]
		return slashCanonicalReplayBlock{
			block: block, parentHash: block.Header.PrevHash, hash: block.Hash(),
		}, nil
	}
	checkpoint := testSlashStateCheckpoint(blocks[0].Hash(), 2, 1, blocks[1].Hash())
	open := func(got core.SlashStateCheckpoint) (SlashReplaySession, error) {
		if got.Height != 1 || got.BlockHash != blocks[1].Hash() ||
			got.ActivationHeight != 2 || got.StateRoot != checkpoint.StateRoot {
			return nil, fmt.Errorf("checkpoint boundary mismatch")
		}
		return &tracedReplaySession{
			height: 1, hash: blocks[1].Hash(), trace: trace,
			rootOverride: checkpoint.StateRoot,
		}, nil
	}
	if err := replaySlashBranches(
		checkpoint, 4, blocks[3].Hash(), authorityFork, canonicalAt,
		[2]core.Block{first, second}, open,
	); err != nil {
		t.Fatal(err)
	}
	if len(trace.applied) != 2 || trace.applied[0] != 2 || trace.applied[1] != 3 {
		t.Fatalf("canonical history replay heights=%v", trace.applied)
	}
	if trace.forks != 2 {
		t.Fatalf("branch forks=%d, want two independent branches", trace.forks)
	}
	if len(trace.checked) != 2 || trace.checked[0] != first.Hash() || trace.checked[1] != second.Hash() {
		t.Fatalf("candidate branches validated=%x", trace.checked)
	}
}

func TestReplaySlashBranchesRejectsCandidateValidationThatMutatesState(t *testing.T) {
	private, public, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	parent := core.Block{Header: core.BlockHeader{
		Height: 1, Round: 1, Timestamp: 2, ValidatorPub: public, MerkleRoot: core.MerkleRoot(nil),
	}}
	first := core.Block{Header: core.BlockHeader{
		Height: 2, Round: 2, Timestamp: 3, PrevHash: parent.Hash(),
		ValidatorPub: public, MerkleRoot: crypto.HashBytes([]byte("first")),
	}}
	second := first
	second.Header.Timestamp++
	if err := first.Header.Sign(private); err != nil {
		t.Fatal(err)
	}
	if err := second.Header.Sign(private); err != nil {
		t.Fatal(err)
	}
	_, identity, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	replacementKey, replacement, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	fork := &core.ValidatorAuthorityFork{
		Version: 1, Genesis: crypto.HashBytes([]byte("genesis")),
		Height: 2, Parent: parent.Hash(), Identity: identity,
		Replacement: replacement, RegistrySHA256: crypto.HashBytes([]byte("registry")),
	}
	fork.Possession, err = replacementKey.Sign(fork.Message())
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := testSlashStateCheckpoint(fork.Genesis, 2, 1, parent.Hash())
	open := func(got core.SlashStateCheckpoint) (SlashReplaySession, error) {
		if got.StateRoot != checkpoint.StateRoot {
			return nil, fmt.Errorf("wrong checkpoint root")
		}
		return &testSlashReplaySession{
			height: 1, hash: parent.Hash(), mutateAfterValidation: true,
			rootOverride: checkpoint.StateRoot,
		}, nil
	}
	err = replaySlashBranches(
		checkpoint, 2, parent.Hash(), fork,
		func(uint64) (slashCanonicalReplayBlock, error) {
			return slashCanonicalReplayBlock{}, fmt.Errorf("no replay blocks expected")
		},
		[2]core.Block{first, second}, open,
	)
	if err == nil {
		t.Fatal("mutating candidate validation was accepted")
	}
}

func TestReplaySlashBranchesFailsClosedOnIncompleteOrMismatchedHistory(t *testing.T) {
	private, public, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	parent := core.Block{Header: core.BlockHeader{
		Height: 1, Round: 1, Timestamp: 2, ValidatorPub: public, MerkleRoot: core.MerkleRoot(nil),
	}}
	anchor := core.Block{Header: core.BlockHeader{
		Height: 2, Round: 2, Timestamp: 3, PrevHash: parent.Hash(),
		ValidatorPub: public, MerkleRoot: core.MerkleRoot(nil),
	}}
	if err := anchor.Header.Sign(private); err != nil {
		t.Fatal(err)
	}
	next := core.Block{Header: core.BlockHeader{
		Height: 3, Round: 3, Timestamp: 4, PrevHash: anchor.Hash(),
		ValidatorPub: public, MerkleRoot: core.MerkleRoot(nil),
	}}
	if err := next.Header.Sign(private); err != nil {
		t.Fatal(err)
	}
	candidate := core.Block{Header: core.BlockHeader{
		Height: 4, Round: 4, Timestamp: 5, PrevHash: next.Hash(),
		ValidatorPub: public, MerkleRoot: core.MerkleRoot(nil),
	}}
	if err := candidate.Header.Sign(private); err != nil {
		t.Fatal(err)
	}
	_, identity, _ := crypto.GenerateValidatorKey()
	replacementKey, replacement, _ := crypto.GenerateValidatorKey()
	fork := &core.ValidatorAuthorityFork{
		Version: 1, Genesis: crypto.HashBytes([]byte("genesis")),
		Height: 2, Parent: parent.Hash(), Identity: identity,
		Replacement: replacement, RegistrySHA256: crypto.HashBytes([]byte("registry")),
	}
	fork.Possession, err = replacementKey.Sign(fork.Message())
	if err != nil {
		t.Fatal(err)
	}
	validCanonical := func(height uint64) (slashCanonicalReplayBlock, error) {
		if height == 2 {
			return slashCanonicalReplayBlock{
				block: anchor, parentHash: anchor.Header.PrevHash, hash: anchor.Hash(),
			}, nil
		}
		if height != 3 {
			return slashCanonicalReplayBlock{}, fmt.Errorf("missing block")
		}
		return slashCanonicalReplayBlock{
			block: next, parentHash: next.Header.PrevHash, hash: next.Hash(),
		}, nil
	}
	for _, tc := range []struct {
		name        string
		cpHeight    uint64
		cpHash      crypto.Hash32
		sessionHash crypto.Hash32
		parent      crypto.Hash32
		load        func(uint64) (slashCanonicalReplayBlock, error)
	}{
		{name: "wrong-restored-tip", cpHeight: 1, cpHash: parent.Hash(),
			sessionHash: crypto.HashBytes([]byte("wrong checkpoint")), parent: next.Hash(), load: validCanonical},
		{name: "wrong-canonical-parent", cpHeight: 1, cpHash: parent.Hash(),
			sessionHash: parent.Hash(), parent: next.Hash(), load: func(height uint64) (slashCanonicalReplayBlock, error) {
				if height != 2 {
					return validCanonical(height)
				}
				return slashCanonicalReplayBlock{
					block: anchor, parentHash: crypto.HashBytes([]byte("wrong parent")), hash: anchor.Hash(),
				}, nil
			}},
		{name: "missing-canonical-body", cpHeight: 1, cpHash: parent.Hash(),
			sessionHash: parent.Hash(), parent: next.Hash(), load: func(uint64) (slashCanonicalReplayBlock, error) {
				return slashCanonicalReplayBlock{}, fmt.Errorf("body unavailable")
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkpoint := testSlashStateCheckpoint(fork.Genesis, 2, 1, tc.cpHash)
			sessionOpen := func(got core.SlashStateCheckpoint) (SlashReplaySession, error) {
				return &testSlashReplaySession{
					height: tc.cpHeight, hash: tc.sessionHash,
					rootOverride: got.StateRoot,
				}, nil
			}
			if err := replaySlashBranches(
				checkpoint, 4, tc.parent, fork, tc.load,
				[2]core.Block{candidate, candidate}, sessionOpen,
			); err == nil {
				t.Fatal("incomplete or mismatched replay authorized candidates")
			}
		})
	}
}
