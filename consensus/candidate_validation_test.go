package consensus

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"testing"

	"github.com/aperod/aperod/avm"
	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/internal/testutil"
	"github.com/aperod/aperod/store"
)

type candidateReplaySession struct {
	engine *Engine
	root   crypto.Hash32
}

func (s *candidateReplaySession) Tip() (uint64, crypto.Hash32) {
	tip := s.engine.chain.Tip()
	return tip.Header.Height, tip.Hash()
}

func (s *candidateReplaySession) StateRoot() (crypto.Hash32, error) { return s.root, nil }

func (s *candidateReplaySession) ApplyCanonicalBlock(core.Block) error {
	return fmt.Errorf("candidate fixture has no post-checkpoint canonical blocks")
}

func (s *candidateReplaySession) ForkAtTip() (store.SlashReplayBranch, error) {
	return &candidateReplayBranch{engine: s.engine, root: s.root}, nil
}

func (s *candidateReplaySession) Close() error { return nil }

type candidateReplayBranch struct {
	engine *Engine
	root   crypto.Hash32
}

func (b *candidateReplayBranch) Tip() (uint64, crypto.Hash32) {
	tip := b.engine.chain.Tip()
	return tip.Header.Height, tip.Hash()
}

func (b *candidateReplayBranch) StateRoot() (crypto.Hash32, error) { return b.root, nil }

func (b *candidateReplayBranch) ValidateCandidate(block core.Block) error {
	return b.engine.ValidateBlockCandidateAtTip(block.Header.PrevHash, &block)
}

func (b *candidateReplayBranch) Close() error { return nil }

func candidateReplayCheckpoint(genesis, parent crypto.Hash32) core.SlashStateCheckpoint {
	sections := make([]core.SlashStateSection, 0, len(core.SlashStateCheckpointSections()))
	for _, name := range core.SlashStateCheckpointSections() {
		sections = append(sections, core.SlashStateSection{
			Name: name, Digest: crypto.HashBytes([]byte("candidate fixture state"), []byte(name)),
		})
	}
	root, _ := core.ComputeSlashStateRoot(sections)
	return core.SlashStateCheckpoint{
		Version: core.SlashStateCheckpointVersion, Genesis: genesis,
		ActivationHeight: 2, Height: 1, BlockHash: parent,
		StateRoot: root, Sections: sections,
	}
}

// The historical engine is frozen at the parent. The separate evidence database
// holds both branch bodies and the canonical anchor. Only isolated fixture
// issuance is used; this is not production history or a monetary slash.
func fundedCandidateFixture(t *testing.T) (*Engine, *store.DB, crypto.ValidatorPrivKey, core.SlashBlockProof, store.SlashBlockRules) {
	t.Helper()
	private, public, err := crypto.GenerateValidatorKey()
	testutil.NoError(t, err)
	owner, err := crypto.GenerateWalletKeys()
	testutil.NoError(t, err)
	address := crypto.AddressFromKeys(crypto.MainnetByte, owner)
	genesis := &core.Block{Header: core.BlockHeader{
		Height: 0, Timestamp: 1, OraclePrice: 1_000_000, MerkleRoot: core.MerkleRoot(nil), ValidatorPub: public,
	}}
	testutil.NoError(t, genesis.Header.Sign(private))
	funding, err := core.BuildMintTx(address, 1_000*core.BaseUnitsPerAPR, 1)
	testutil.NoError(t, err)
	parent := &core.Block{Header: core.BlockHeader{
		Height: 1, Round: 1, Timestamp: 2, OraclePrice: 1_000_000,
		PrevHash: genesis.Hash(), MerkleRoot: core.MerkleRoot([]core.Transaction{*funding}), ValidatorPub: public,
	}, Txs: []core.Transaction{*funding}}
	testutil.NoError(t, parent.Header.Sign(private))
	chain := core.NewChain()
	testutil.NoError(t, chain.SetGenesis(genesis))
	testutil.NoError(t, chain.AddBlock(parent))
	utxos := core.NewUTXOSet()
	testutil.NoError(t, utxos.ApplyBlock(parent))
	registry := core.NewValidatorRegistry()
	registry.InitFromGenesis([]crypto.ValidatorPubKey{public}, core.MinStakeNAPR)
	registry.SetUTXOSet(utxos)
	engine := NewEngine(Config{
		Validators: []crypto.ValidatorPubKey{public}, Registry: registry,
		SecurityHardeningActivationHeight: 2, RingCTV4ActivationHeight: 2,
		RewardAuthorizationActivationHeight: ^uint64(0),
		OnCanonicalBlock: func(_ *core.Block, _ *avm.PreparedBlock) error {
			t.Error("validation invoked canonical persistence")
			return fmt.Errorf("validation must not commit")
		},
	}, chain, core.NewMempool(core.DefaultMempoolConfig()), slog.New(slog.NewTextHandler(io.Discard, nil)))
	engine.SetTxVerifier(core.NewTxVerifier(utxos), utxos)
	// Transparent mint outputs use spendPub + height*G, not the regular
	// stealth scanner relation. Supply their actual, verified opening.
	blind, err := crypto.DeterministicMintBlindV2(owner.Spend.Public, 1_000*core.BaseUnitsPerAPR, 1)
	testutil.NoError(t, err)
	u := utxos.Get(funding.Hash(), 0)
	if u == nil {
		t.Fatal("funded fixture has no spendable source")
		return nil, nil, crypto.ValidatorPrivKey{}, core.SlashBlockProof{}, store.SlashBlockRules{}
	}
	opening, err := crypto.Commit(1_000*core.BaseUnitsPerAPR, blind)
	testutil.NoError(t, err)
	if opening != u.AmountCommit {
		t.Fatal("fixture funding commitment does not match its opening")
	}
	owned := []core.OwnedUTXO{{UTXO: *u, Amount: 1_000 * core.BaseUnitsPerAPR,
		Blind: blind, HsScalar: crypto.ScalarFromUint64(1)}}
	blocks := make([]core.Block, 2)
	for i := range blocks {
		recipient, err := crypto.GenerateWalletKeys()
		testutil.NoError(t, err)
		built, err := core.NewTxBuilder(owner.Spend.Private, owner.View.Private, owner.Spend.Public,
			owned, core.InitialBaseFeePerByte).WithDecoySet(utxos).
			Build(10*core.BaseUnitsPerAPR, crypto.AddressFromKeys(crypto.MainnetByte, recipient), address)
		testutil.NoError(t, err)
		blocks[i] = core.Block{Header: core.BlockHeader{
			Height: 2, Round: 2, Timestamp: 3, PrevHash: parent.Hash(), ValidatorPub: public,
			OraclePrice: 1_000_000, BaseFee: core.InitialBaseFeePerByte,
			MerkleRoot: core.MerkleRoot([]core.Transaction{built.Tx}),
		}, Txs: []core.Transaction{built.Tx}}
		testutil.NoError(t, blocks[i].Header.Sign(private))
		testutil.NoError(t, engine.ValidateBlockCandidateAtTip(parent.Hash(), &blocks[i]))
	}
	db, err := store.Open(t.TempDir())
	testutil.NoError(t, err)
	t.Cleanup(func() { testutil.CleanupClose(t, db) })
	// Store the conflict first and canonical block last at height 2 so the
	// canonical height index remains bound to blocks[0].
	for _, block := range []*core.Block{genesis, parent, &blocks[1], &blocks[0]} {
		raw, err := json.Marshal(block)
		testutil.NoError(t, err)
		testutil.NoError(t, db.PutRawBlock(block.Hash(), block.Header.Height, raw))
	}
	testutil.NoError(t, db.PutTip(blocks[0].Hash(), 2))
	testutil.NoError(t, db.SaveFinalityCommitteeSnapshot(store.FinalityCommitteeSnapshot{
		Version: 1, Epoch: 0, Validators: []crypto.ValidatorPubKey{public}, BFTThresholdPPM: 667000,
	}))
	_, forkIdentity, err := crypto.GenerateValidatorKey()
	testutil.NoError(t, err)
	forkReplacementKey, forkReplacement, err := crypto.GenerateValidatorKey()
	testutil.NoError(t, err)
	authorityFork := &core.ValidatorAuthorityFork{
		Version: 1, Genesis: genesis.Hash(), Height: 2, Parent: parent.Hash(),
		Identity: forkIdentity, Replacement: forkReplacement,
		RegistrySHA256: crypto.HashBytes([]byte("candidate fixture registry")),
	}
	authorityFork.Possession, err = forkReplacementKey.Sign(authorityFork.Message())
	testutil.NoError(t, err)
	checkpoint := candidateReplayCheckpoint(genesis.Hash(), parent.Hash())
	rules := store.SlashBlockRules{Genesis: genesis.Hash(), ActivationHeight: 2, Retention: core.SlashBlockUntilCollateralReturn,
		AuthorityFork: authorityFork,
		// This fixture funds branch transfers, not staking/slashing. Retention
		// is an explicit boundary stub and does not establish slashable money.
		ValidateRetainedCollateral: func(hash crypto.Hash32, height uint64, validator crypto.ValidatorPubKey, offense uint64) error {
			if hash != blocks[0].Hash() || height != 2 || offense != 2 || !reflect.DeepEqual(validator, public) {
				return fmt.Errorf("wrong inclusion collateral context")
			}
			return nil
		},
		AuthenticateStateCheckpoint: func(height uint64, hash crypto.Hash32, activation uint64) (core.SlashStateCheckpoint, error) {
			if height != 1 || hash != parent.Hash() || activation != 2 {
				return core.SlashStateCheckpoint{}, fmt.Errorf("wrong replay checkpoint")
			}
			return checkpoint, nil
		},
		OpenSlashReplay: func(got core.SlashStateCheckpoint) (store.SlashReplaySession, error) {
			if got.StateRoot != checkpoint.StateRoot {
				return nil, fmt.Errorf("wrong replay root")
			}
			return &candidateReplaySession{engine: engine, root: checkpoint.StateRoot}, nil
		},
	}
	return engine, db, private, core.SlashBlockProof{First: blocks[0].Header, Second: blocks[1].Header}, rules
}

func TestCandidateValidationFundedBranchesDoNotApplyOrSpend(t *testing.T) {
	e, db, _, proof, rules := fundedCandidateFixture(t)
	tip := e.chain.Tip().Hash()
	beforeUTXOs := e.utxos.TakeSnapshot()
	beforeRegistry := e.cfg.Registry.TakeSnapshot()
	beforeFee := e.expectedBaseFee()
	beforePool := e.StakingPoolRemaining()
	if proof.First.Hash() == proof.Second.Hash() {
		t.Fatal("fixture did not build distinct, fully signed transfer branches")
	}
	ref, err := db.SavePendingSlashBlockProof(proof, rules)
	testutil.NoError(t, err)
	if ref.EventID == (crypto.Hash32{}) {
		t.Fatal("valid funded controls did not authenticate block evidence")
	}
	// The first candidate must not spend its input or make the second fail.
	verified, err := db.LoadPendingSlashBlockProof(ref, rules)
	if err != nil {
		t.Fatalf("repeat validation of sibling branches failed: %v", err)
	}
	if verified == nil || !verified.FullBodiesVerified() {
		t.Fatal("replayed candidate bodies did not produce full-proof authorization")
	}
	if e.chain.Tip().Hash() != tip ||
		!reflect.DeepEqual(e.utxos.TakeSnapshot(), beforeUTXOs) ||
		!reflect.DeepEqual(e.cfg.Registry.TakeSnapshot(), beforeRegistry) ||
		e.expectedBaseFee() != beforeFee || e.StakingPoolRemaining() != beforePool {
		t.Fatal("candidate validation changed chain, UTXOs, registry, fees or reward budget")
	}
}

func TestCandidateValidationRejectsResignedInvalidTransferBeforeEvidence(t *testing.T) {
	e, db, private, proof, rules := fundedCandidateFixture(t)
	raw, err := db.GetRawBlock(proof.Second.Hash())
	testutil.NoError(t, err)
	var block core.Block
	testutil.NoError(t, json.Unmarshal(raw, &block))
	// Modify a funded transfer's fee without renewing its transaction signature,
	// then correctly re-sign the complete block and its new transaction root.
	// Header-only verification would accept this attack.
	block.Txs[0].Fee++
	block.Header.MerkleRoot = core.MerkleRoot(block.Txs)
	testutil.NoError(t, block.Header.Sign(private))
	raw, err = json.Marshal(block)
	testutil.NoError(t, err)
	testutil.NoError(t, db.PutRawBlock(block.Hash(), 2, raw))
	// Restore the canonical height index after adding the alternate body.
	canonicalRaw, err := db.GetRawBlock(proof.First.Hash())
	testutil.NoError(t, err)
	testutil.NoError(t, db.PutRawBlock(proof.First.Hash(), 2, canonicalRaw))
	proof.Second = block.Header
	before := e.utxos.TakeSnapshot()
	ref, err := db.SavePendingSlashBlockProof(proof, rules)
	if err == nil || ref != (store.PendingSlashBlockRef{}) {
		t.Fatal("re-signed block with invalid funded transfer authorized evidence")
	}
	if !reflect.DeepEqual(e.utxos.TakeSnapshot(), before) || e.chain.Tip().Header.Height != 1 {
		t.Fatal("rejected evidence changed parent state")
	}
}

func TestIncomingInvalidConflictingCandidateIsNotRecordedAsSlashEvidence(t *testing.T) {
	e, db, private, proof, _ := fundedCandidateFixture(t)
	e.cfg.OnCanonicalBlock = func(_ *core.Block, _ *avm.PreparedBlock) error { return nil }
	genesis, err := db.GetBlockHashByHeight(0)
	testutil.NoError(t, err)
	e.cfg.Store = db
	e.cfg.StakeSlashSettlementV2ActivationHeight = proof.First.Height
	e.cfg.SlashBlockProofVerifier = db.SlashHeaderVerifier(genesis, proof.First.Height, nil)

	raw, err := db.GetRawBlock(proof.First.Hash())
	testutil.NoError(t, err)
	var accepted core.Block
	testutil.NoError(t, json.Unmarshal(raw, &accepted))
	if err := e.handleIncomingBlock(&accepted); err != nil {
		t.Fatalf("accept valid canonical block: %v", err)
	}
	if tip := e.chain.Tip(); tip == nil || tip.Hash() != accepted.Hash() {
		t.Fatal("valid block did not become the canonical tip")
	}

	// Make a distinct, validly signed header for the same proposal slot, but
	// leave the transaction invalid. A header-only signature check must not
	// persist it as financial evidence before full candidate validation.
	raw, err = db.GetRawBlock(proof.Second.Hash())
	testutil.NoError(t, err)
	var rejected core.Block
	testutil.NoError(t, json.Unmarshal(raw, &rejected))
	rejected.Txs[0].Fee++
	rejected.Header.MerkleRoot = core.MerkleRoot(rejected.Txs)
	testutil.NoError(t, rejected.Header.Sign(private))
	if rejected.Hash() == accepted.Hash() {
		t.Fatal("conflicting candidate did not produce a distinct header hash")
	}
	if err := e.handleIncomingBlock(&rejected); err == nil {
		t.Fatal("invalid conflicting candidate was accepted")
	}
	if ids, _, err := db.ListSlashHeaderEvidence(); err != nil || len(ids) != 0 {
		t.Fatalf("header-only invalid candidate was persisted as slash evidence: count=%d err=%v", len(ids), err)
	}

	if tip := e.chain.Tip(); tip == nil || tip.Hash() != accepted.Hash() {
		t.Fatal("rejected conflict changed the canonical tip")
	}
	e.slashing.mu.Lock()
	defer e.slashing.mu.Unlock()
	key := evidenceKey{
		height: accepted.Header.Height, round: accepted.Header.Round,
		parentHash: accepted.Header.PrevHash, pubHex: accepted.Header.ValidatorPub.ID(),
	}
	slot, ok := e.slashing.seen[key]
	if !ok || slot.hash != accepted.Hash() || len(e.slashing.seen) != 1 {
		t.Fatal("rejected candidate changed the accepted slash-evidence slot")
	}
}

func TestCandidateValidationRefusesWrongStateAndLegacyOracle(t *testing.T) {
	e, db, _, proof, _ := fundedCandidateFixture(t)
	raw, err := db.GetRawBlock(proof.First.Hash())
	testutil.NoError(t, err)
	var block core.Block
	testutil.NoError(t, json.Unmarshal(raw, &block))
	if err := e.ValidateBlockCandidateAtTip(crypto.HashStr("wrong-parent"), &block); err == nil {
		t.Fatal("validation silently used a different historical state")
	}
	e.cfg.SecurityHardeningActivationHeight = 0
	if err := e.ValidateBlockCandidateAtTip(e.chain.Tip().Hash(), &block); err == nil {
		t.Fatal("historical validation consulted a legacy external-oracle policy")
	}
}
