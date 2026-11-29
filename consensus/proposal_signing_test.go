package consensus

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aperod/aperod/avm"
	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

func proposalSigningEngine(t *testing.T, db *store.DB, private crypto.ValidatorPrivKey,
	genesis *core.Block, persist func(*core.Block, *avm.PreparedBlock) error) *Engine {
	t.Helper()
	key, err := crypto.NewLockedValidatorKey(private.Bytes(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	chain := core.NewChain()
	if err := chain.SetGenesis(genesis); err != nil {
		t.Fatal(err)
	}
	engine := NewEngine(Config{
		Validators: []crypto.ValidatorPubKey{private.Public()}, MyKey: key,
		Store: db, RequireDurableProposalSigning: true, OnCanonicalBlock: persist,
		RingCTV4ActivationHeight: ^uint64(0),
	}, chain, core.NewMempool(core.DefaultMempoolConfig()),
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	utxos := core.NewUTXOSet()
	engine.SetTxVerifier(core.NewTxVerifier(utxos), utxos)
	return engine
}

func TestLocalProposalFencePrecedesSigningAndSurvivesFailedCommitRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "db")
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	private, public, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	genesis := &core.Block{Header: core.BlockHeader{Timestamp: 1, ValidatorPub: public,
		MerkleRoot: core.MerkleRoot(nil)}}
	raw, err := json.Marshal(genesis)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.PutRawBlock(genesis.Hash(), 0, raw); err != nil {
		t.Fatal(err)
	}
	if err := db.PutTip(genesis.Hash(), 0); err != nil {
		t.Fatal(err)
	}
	commitFailure := errors.New("injected canonical write failure")
	var signed *core.Block
	engine := proposalSigningEngine(t, db, private, genesis,
		func(block *core.Block, _ *avm.PreparedBlock) error {
			signed = block
			fence, err := db.LoadLocalProposal(public)
			if err != nil || fence == nil || fence.BlockHash != block.Hash() {
				t.Fatal("signature exposed without matching durable reservation", err)
			}
			if !block.Header.VerifySignature(public) {
				t.Fatal("valid signed control missing")
			}
			return commitFailure
		})
	if err := engine.tick(); !errors.Is(err, commitFailure) {
		t.Fatalf("wrong commit failure: %v", err)
	}
	if signed == nil || !engine.halted.Load() || engine.chain.Height() != 0 {
		t.Fatal("failed signed transition was not rolled back and halted")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	called := false
	restarted := proposalSigningEngine(t, db, private, genesis,
		func(_ *core.Block, _ *avm.PreparedBlock) error { called = true; return nil })
	if err := restarted.tick(); err == nil || !strings.Contains(err.Error(), "conflicting reservation") {
		t.Fatalf("restart did not reject a new header at the signed height: %v", err)
	}
	if called || !restarted.halted.Load() || restarted.chain.Height() != 0 {
		t.Fatal("conflicting restart proposal reached commit")
	}
	fence, err := db.LoadLocalProposal(public)
	if err != nil || fence == nil || fence.BlockHash != signed.Hash() {
		t.Fatal("failed restart replaced the original fence", err)
	}
}

func TestLocalProposalInvalidPreflightDoesNotReserveSlot(t *testing.T) {
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	private, public, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	genesis := &core.Block{Header: core.BlockHeader{Timestamp: 1, ValidatorPub: public,
		MerkleRoot: core.MerkleRoot(nil)}}
	called := false
	engine := proposalSigningEngine(t, db, private, genesis,
		func(_ *core.Block, _ *avm.PreparedBlock) error { called = true; return nil })
	engine.txVerifier = nil
	if err := engine.tick(); err == nil || !strings.Contains(err.Error(), "transaction verifier") {
		t.Fatalf("wrong preflight rejection: %v", err)
	}
	fence, err := db.LoadLocalProposal(public)
	if err != nil || fence != nil || engine.halted.Load() || called {
		t.Fatal("preflight failure reserved a height or reached commit", err)
	}
	utxos := core.NewUTXOSet()
	engine.SetTxVerifier(core.NewTxVerifier(utxos), utxos)
	if err := engine.tick(); err != nil {
		t.Fatalf("valid control could not use the unreserved slot: %v", err)
	}
	if !called || engine.chain.Height() != 1 {
		t.Fatal("valid control did not advance")
	}
}

func TestLocalProposalProductionModeRequiresDurableStore(t *testing.T) {
	private, public, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	genesis := &core.Block{Header: core.BlockHeader{Timestamp: 1, ValidatorPub: public,
		MerkleRoot: core.MerkleRoot(nil)}}
	called := false
	engine := proposalSigningEngine(t, nil, private, genesis,
		func(_ *core.Block, _ *avm.PreparedBlock) error { called = true; return nil })
	if err := engine.tick(); err == nil || !strings.Contains(err.Error(), "durable signing store") {
		t.Fatalf("missing store did not fail closed: %v", err)
	}
	if called || !engine.halted.Load() || engine.chain.Height() != 0 {
		t.Fatal("production mode signed without durable storage")
	}
}

func TestLocalProposalRejectsConflictingRewardBeforeReservingAndCanRetry(t *testing.T) {
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	private, public, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	genesis := &core.Block{Header: core.BlockHeader{Timestamp: 1, ValidatorPub: public,
		OraclePrice: 1_000_000, MerkleRoot: core.MerkleRoot(nil)}}
	recipient, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	address := crypto.AddressFromKeys(crypto.MainnetByte, recipient)
	reward, err := core.BuildMintTx(address, DefaultBlockRewardNAPR, 1)
	if err != nil {
		t.Fatal(err)
	}
	var committed *core.Block
	engine := proposalSigningEngine(t, db, private, genesis,
		func(block *core.Block, _ *avm.PreparedBlock) error { committed = block; return nil })
	engine.cfg.RewardAddress = string(address)
	engine.cfg.BlockRewardNAPR = DefaultBlockRewardNAPR
	engine.cfg.SecurityHardeningActivationHeight = 1
	engine.cfg.RewardAuthorizationActivationHeight = ^uint64(0)
	atomic.StoreUint64(&engine.cachedOraclePrice, genesis.Header.OraclePrice)
	engine.SetTxVerifier(core.NewTxVerifier(engine.utxos), engine.utxos)
	collision := crypto.HashStr("retained-valid-reward-output")
	engine.utxos.Add(&core.UTXO{TxHash: collision,
		OneTimePub: reward.Outputs[0].OneTimePub, AmountCommit: reward.Outputs[0].AmountCommit})
	if err := engine.tick(); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("wrong duplicate-output rejection: %v", err)
	}
	fence, err := db.LoadLocalProposal(public)
	if err != nil || fence != nil || engine.halted.Load() || committed != nil {
		t.Fatal("invalid reward candidate consumed a signing slot", err)
	}
	// Valid control: only remove the deliberate collision, keeping the same
	// key, height, oracle, reward, verifier and real store.
	engine.utxos.Remove(collision, 0)
	if err := engine.tick(); err != nil {
		t.Fatalf("valid reward control rejected: %v", err)
	}
	if committed == nil || !committed.Header.VerifySignature(public) || len(committed.Txs) != 1 {
		t.Fatal("valid signed reward block missing")
	}
	fence, err = db.LoadLocalProposal(public)
	if err != nil || fence == nil || fence.BlockHash != committed.Hash() {
		t.Fatal("valid control missing durable fence", err)
	}
}
