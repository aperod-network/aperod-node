// Package node ties all subsystems together into a single runnable node.
package node

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aperod/aperod/config"
	"github.com/aperod/aperod/consensus"
	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/p2p"
	"github.com/aperod/aperod/store"
)

// Node is the complete Aperod node: chain + consensus + p2p + API.
type Node struct {
	cfg             *Config
	log             *slog.Logger
	chain           *core.Chain
	utxos           *core.UTXOSet
	txVerifier      *core.TxVerifier
	mempool         *core.Mempool
	verifier        *core.BlockVerifier
	engine          *consensus.Engine
	host            *p2p.Host
	db              *store.DB
	stop            chan struct{}
	voteBroadcastCh chan consensus.FinalizeMsg
}

// Config holds all node configuration.
type Config struct {
	DataDir                                       string
	Network                                       string
	LogLevel                                      string
	GenesisFile                                   string
	ValidatorKeyFile                              string
	P2PAddr                                       string
	Bootnodes                                     []string
	MaxPeers                                      int
	MinPeers                                      int
	BlockTime                                     time.Duration
	APIAddr                                       string
	APIEnabled                                    bool
	StakedCollateralRingExclusionActivationHeight uint64
	SecurityHardeningActivationHeight             uint64
	WitnessActivationHeight                       uint64
}

// New creates a fully initialized (but not yet started) node.
func New(cfg *Config, log *slog.Logger) (*Node, error) {
	// Reject unsupported or unilateral schedules before opening any storage.
	witnessActivation, err := config.ResolveWitnessActivationHeight(config.Network(cfg.Network), cfg.WitnessActivationHeight)
	if err != nil {
		return nil, err
	}
	// ── Storage ───────────────────────────────────────────────────────────────
	if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	db, err := store.Open(cfg.DataDir + "/chain.db")
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}

	// ── Chain state ───────────────────────────────────────────────────────────
	chain := core.NewChain()
	utxos := core.NewUTXOSetWithDB(db)
	utxos.OnUTXODeleted = func(txHash crypto.Hash32, outIdx uint32) error {
		return db.DeleteUTXO(txHash, outIdx)
	}
	mempoolCfg := core.DefaultMempoolConfig()
	mempoolCfg.Network = cfg.Network
	mempoolCfg.OutputKeyUniquenessActivationHeight = cfg.SecurityHardeningActivationHeight
	mempoolCfg.CurrentHeight = chain.Height
	mempool := core.NewMempool(mempoolCfg)

	// ── Genesis ───────────────────────────────────────────────────────────────
	genesisCfg, err := core.LoadGenesis(cfg.GenesisFile)
	if err != nil {
		return nil, fmt.Errorf("load genesis: %w", err)
	}

	tipHash, tipHeight, err := db.GetTip()
	if err != nil {
		return nil, fmt.Errorf("get tip: %w", err)
	}

	if tipHash == (crypto.Hash32{}) {
		if err := config.ValidateChainBootstrap(config.Network(cfg.Network), false); err != nil {
			return nil, err
		}
		// First start: create and persist genesis block.
		validatorPriv, _, err := crypto.GenerateValidatorKey()
		if err != nil {
			return nil, fmt.Errorf("genesis validator key: %w", err)
		}
		genesis, err := core.CreateGenesisBlock(genesisCfg, validatorPriv)
		if err != nil {
			return nil, fmt.Errorf("create genesis: %w", err)
		}
		if err := chain.SetGenesis(genesis); err != nil {
			return nil, err
		}
		if err := persistBlockToDB(db, genesis); err != nil {
			return nil, fmt.Errorf("persist genesis: %w", err)
		}
		// Apply genesis outputs to in-memory UTXO set (no inputs, so
		// no double-spend risk; this is safe to call before the engine starts).
		if err := utxos.ApplyBlock(genesis); err != nil {
			return nil, fmt.Errorf("apply genesis to utxo set: %w", err)
		}
		genesisHash := genesis.Hash()
		log.Info("genesis block created",
			"chain_id", genesisCfg.ChainID,
			"hash", fmt.Sprintf("%x", genesisHash[:8]),
		)
	} else {
		// Subsequent start: restore in-memory chain + UTXO set from LevelDB.
		log.Info("resuming chain", "height", tipHeight, "tip", fmt.Sprintf("%x", tipHash[:8]))
		if err := restoreChain(db, chain, utxos, tipHeight, log); err != nil {
			return nil, fmt.Errorf("restore chain: %w", err)
		}
	}
	if genesis := chain.Genesis(); genesis == nil {
		return nil, fmt.Errorf("guardian fund startup validation requires canonical genesis")
	} else if err := db.BindGuardianFundConfig(0, genesis.Hash()); err != nil {
		// This legacy node constructor has no Guardian activation fields. It
		// must not open a database already bound to an activated configuration
		// and silently run with the feature disabled.
		return nil, err
	}

	// ── Block/Tx verifiers ────────────────────────────────────────────────────
	txV := core.NewTxVerifier(utxos)
	txV.SetStakedCollateralRingExclusionActivationHeight(cfg.StakedCollateralRingExclusionActivationHeight)
	// Wire vesting enforcement using the actual genesis block timestamp.
	// chain.Genesis() is always non-nil here because both fresh-start and resume
	// paths above call chain.SetGenesis before this point.
	// Use Header.Timestamp / 1e9 (nanoseconds → seconds) to get Unix seconds.
	if genesisBlock := chain.Genesis(); genesisBlock != nil {
		genesisTimeSec := genesisBlock.Header.Timestamp / 1e9
		vl, vlErr := core.BuildVestingLock(genesisCfg, genesisTimeSec)
		if vlErr != nil {
			// A BuildVestingLock failure means the genesis config is
			// malformed (e.g. duplicate spend keys).  Starting with
			// enforcement disabled would be a silent security bypass —
			// return a hard error so the caller rejects startup.
			return nil, fmt.Errorf("vesting lock build failed — refusing to start without enforcement: %w", vlErr)
		}
		txV.SetVestingLock(vl)
		log.Info("vesting lock loaded", "locked_allocs", vl.LockedAllocsCount())
	}
	// Wire the verifier into the mempool so P2P-submitted transactions are
	// fully verified (ring sigs, range proofs, vesting locks) before entering.
	mempool.SetVerifier(txV)
	blockVerifierConfig := core.DefaultBlockVerifierConfig()
	blockVerifierConfig.SecurityHardeningActivationHeight = cfg.SecurityHardeningActivationHeight
	blockV := core.NewBlockVerifier(blockVerifierConfig, chain, txV)

	// ── Validator key ─────────────────────────────────────────────────────────
	var myKey *crypto.LockedValidatorKey
	if cfg.ValidatorKeyFile != "" {
		raw, err := os.ReadFile(cfg.ValidatorKeyFile)
		if err != nil {
			return nil, fmt.Errorf("read validator key: %w", err)
		}
		lk, err := crypto.NewLockedValidatorKey(raw, func(mlockErr error) {
			log.Warn("mlock validator key bytes failed (non-fatal)", "err", mlockErr)
		})
		crypto.ZeroBytes(raw) // zero transient bytes after key derivation
		if err != nil {
			return nil, fmt.Errorf("parse validator key: %w", err)
		}
		myKey = lk
		log.Info("loaded validator key", "pub", lk.Public().ID())
	}

	// ── Validator set from genesis ────────────────────────────────────────────
	validators := make([]crypto.ValidatorPubKey, 0, len(genesisCfg.Validators))
	for _, hexKey := range genesisCfg.Validators {
		b := mustHexDecode(hexKey)
		if b == nil || allZero(b) {
			continue // skip placeholder keys
		}
		pub, err := crypto.ValidatorPubKeyFromBytes(b)
		if err != nil {
			return nil, fmt.Errorf("invalid validator key %s: %w", hexKey[:8], err)
		}
		validators = append(validators, pub)
	}

	// ── Consensus engine ──────────────────────────────────────────────────────
	voteBroadcastCh := make(chan consensus.FinalizeMsg, 16)
	engine := consensus.NewEngine(consensus.Config{
		BlockTime:                         cfg.BlockTime,
		SecurityHardeningActivationHeight: cfg.SecurityHardeningActivationHeight,
		WitnessActivationHeight:           witnessActivation,
		BFTThreshold:                      genesisCfg.BFTThreshold,
		Validators:                        validators,
		MyKey:                             myKey,
		Store:                             db,
		// Persist every self-produced block synchronously inside tick()
		// so the produced-block channel is only used for P2P broadcast.
		OnBlockProduced: func(b *core.Block) error {
			// UTXO state is already updated by engine.tick() before this
			// callback fires. persistBlockToDB is DB-only — no ApplyBlock.
			if err := persistBlockToDB(db, b); err != nil {
				log.Error("persist produced block failed", "height", b.Header.Height, "err", err)
				return err
			}
			return nil
		},
		OnVoteCast: func(vote consensus.FinalizeMsg) {
			select {
			case voteBroadcastCh <- vote:
			default:
				log.Warn("finality vote outbound queue full; periodic durable retry will recover",
					"height", vote.Height)
			}
		},
	}, chain, mempool, log)

	// ── P2P host ──────────────────────────────────────────────────────────────
	p2pHandler := &p2pAdapter{
		chain:   chain,
		mempool: mempool,
		engine:  engine,
		blockV:  blockV,
		utxos:   utxos,
		log:     log,
	}
	host := p2p.NewHost(p2p.Config{
		ListenAddr: cfg.P2PAddr,
		Bootnodes:  cfg.Bootnodes,
		MaxPeers:   cfg.MaxPeers,
		MinPeers:   cfg.MinPeers,
		NodeID:     "aperod-node-v0.1",
		UserAgent:  "Aperod/0.1.0",
	}, p2pHandler, log)

	return &Node{
		cfg:             cfg,
		log:             log,
		chain:           chain,
		utxos:           utxos,
		txVerifier:      txV,
		mempool:         mempool,
		verifier:        blockV,
		engine:          engine,
		host:            host,
		db:              db,
		stop:            make(chan struct{}),
		voteBroadcastCh: voteBroadcastCh,
	}, nil
}

// Start launches all subsystems. Blocks until SIGINT/SIGTERM.
func (n *Node) Start() error {
	n.log.Info("starting Aperod node",
		"network", n.cfg.Network,
		"data_dir", n.cfg.DataDir,
		"p2p", n.cfg.P2PAddr,
	)

	// Start P2P
	if err := n.host.Start(); err != nil {
		return fmt.Errorf("p2p start: %w", err)
	}

	// Wire TxVerifier BEFORE starting the engine goroutine so that
	// handleIncomingBlock never runs with e.txVerifier == nil (fail-closed).
	n.engine.SetTxVerifier(n.txVerifier, n.utxos)

	// Start consensus loop
	go n.engine.Run(n.stop)

	// Wire consensus → p2p: broadcast produced blocks and votes
	go n.broadcastLoop()

	n.log.Info("node running",
		"chain_height", n.chain.Height(),
		"peers", n.host.PeerCount(),
	)

	// Wait for shutdown
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig

	return n.Stop()
}

// Stop shuts down all subsystems gracefully.
func (n *Node) Stop() error {
	n.log.Info("shutting down node...")
	close(n.stop)
	n.host.Stop()
	if err := n.db.Close(); err != nil {
		return fmt.Errorf("close node database: %w", err)
	}
	n.log.Info("node stopped")
	return nil
}

// broadcastLoop reads produced blocks from consensus and broadcasts them to peers.
// Block persistence is handled synchronously in the OnBlockProduced callback
// inside tick(), so this loop is solely responsible for P2P propagation.
func (n *Node) broadcastLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	broadcastVote := func(vote consensus.FinalizeMsg) {
		n.host.BroadcastVote(p2p.VoteMsg{
			BlockHash: vote.BlockHash, Height: vote.Height, Version: vote.Version,
			ValidatorPub: append([]byte(nil), vote.ValidatorPub[:]...),
			Signature:    append([]byte(nil), vote.Signature...),
		})
	}
	for {
		select {
		case <-n.stop:
			return
		case block := <-n.engine.ProducedCh():
			n.host.BroadcastBlock(block)
		case vote := <-n.voteBroadcastCh:
			broadcastVote(vote)
		case <-ticker.C:
			if vote, ok := n.engine.LatestLocalVote(); ok {
				broadcastVote(vote)
			}
		}
	}
}

// persistBlockToDB serializes block → LevelDB and persists UTXO/key-image
// indexes for future startup restores.  It does NOT mutate the in-memory
// UTXOSet — that state transition is owned by the consensus engine (tick /
// handleIncomingBlock) which calls utxos.ApplyBlock before calling this.
// Calling ApplyBlock here a second time would cause a double-apply error for
// any block that spends inputs.
func persistBlockToDB(db *store.DB, block *core.Block) error {
	// 1. Serialize the full block as JSON.
	data, err := json.Marshal(block)
	if err != nil {
		return fmt.Errorf("marshal block: %w", err)
	}
	blockHash := block.Hash()
	if err := db.PutRawBlock(blockHash, block.Header.Height, data); err != nil {
		return fmt.Errorf("put raw block: %w", err)
	}

	// 2. Persist key images and UTXOs to the LevelDB indexes so that
	//    restoreChain can reconstruct in-memory state on next startup.
	for _, tx := range block.Txs {
		txHash := tx.Hash()
		for _, inp := range tx.Inputs {
			if err := db.MarkKeyImageSpent(inp.KeyImage); err != nil {
				return fmt.Errorf("mark key image spent: %w", err)
			}
		}
		if tx.IsStake() && len(tx.Extra) == core.StakePayloadSizeV4 {
			_, _, _, _, _, _, _, keyImage, _, decodeErr := core.DecodeStakeExtraV4(tx.Extra)
			if decodeErr != nil {
				return fmt.Errorf("decode stake key image: %w", decodeErr)
			}
			if err := db.MarkKeyImageSpent(keyImage); err != nil {
				return fmt.Errorf("mark stake key image spent: %w", err)
			}
		}
		images, imagesErr := core.CollateralMigrationKeyImages(tx)
		if imagesErr != nil {
			return fmt.Errorf("decode collateral key images: %w", imagesErr)
		}
		for _, image := range images {
			if err := db.MarkKeyImageSpent(image); err != nil {
				return fmt.Errorf("mark collateral key image spent: %w", err)
			}
		}
		for i, out := range tx.Outputs {
			su := &store.StoredUTXO{
				TxHash:         txHash,
				OutputIndex:    uint32(i),
				OneTimePub:     out.OneTimePub,
				TxPubKey:       out.TxPubKey,
				AmountCommit:   out.AmountCommit,
				EncAmount:      out.EncAmount,
				BlockHeight:    block.Header.Height,
				ProtocolLocked: tx.IsGuardianFund(),
			}
			if err := db.PutUTXO(txHash, uint32(i), su); err != nil {
				return fmt.Errorf("put utxo: %w", err)
			}
		}
	}

	// 3. Index stake-bearing blocks for the db-index fast-path startup scan.
	for _, tx := range block.Txs {
		if tx.AffectsValidatorRegistry() {
			if sbErr := db.PutStakeBlockHeight(block.Header.Height); sbErr != nil {
				return fmt.Errorf("put stake block height: %w", sbErr)
			}
			break
		}
	}

	// 4. Update chain tip pointer.
	if err := db.PutTip(blockHash, block.Header.Height); err != nil {
		return fmt.Errorf("put tip: %w", err)
	}
	return nil
}

// restoreChain rebuilds the in-memory chain and UTXO set from LevelDB.
// Reads blocks sequentially from height 0 to tipHeight, then restores UTXOs
// and spent key images from their respective DB namespaces.
func restoreChain(db *store.DB, chain *core.Chain, utxos *core.UTXOSet, tipHeight uint64, log *slog.Logger) error {
	// ── Restore canonical chain ────────────────────────────────────────────────
	for h := uint64(0); h <= tipHeight; h++ {
		data, err := db.GetRawBlockByHeight(h)
		if err != nil {
			return fmt.Errorf("get block at height %d: %w", h, err)
		}
		if data == nil {
			return fmt.Errorf("missing block at height %d in DB", h)
		}
		var block core.Block
		if err := json.Unmarshal(data, &block); err != nil {
			return fmt.Errorf("unmarshal block at height %d: %w", h, err)
		}
		if h == 0 {
			if err := chain.SetGenesis(&block); err != nil {
				return fmt.Errorf("set genesis from DB: %w", err)
			}
		} else {
			if err := chain.AddBlock(&block); err != nil {
				return fmt.Errorf("add block %d from DB: %w", h, err)
			}
		}
	}
	log.Info("chain restored", "height", tipHeight)

	// ── Restore UTXO set from persisted UTXOs ────────────────────────────────
	utxoCount := 0
	if err := db.IterUTXOs(func(su *store.StoredUTXO) error {
		utxos.Add(&core.UTXO{
			TxHash:         su.TxHash,
			OutputIndex:    su.OutputIndex,
			OneTimePub:     su.OneTimePub,
			TxPubKey:       su.TxPubKey,
			AmountCommit:   su.AmountCommit,
			EncAmount:      su.EncAmount,
			BlockHeight:    su.BlockHeight,
			ProtocolLocked: su.ProtocolLocked,
		})
		utxoCount++
		return nil
	}); err != nil {
		return fmt.Errorf("iter utxos: %w", err)
	}
	log.Info("UTXOs restored", "count", utxoCount)

	// ── Restore spent key images ──────────────────────────────────────────────
	kiCount := 0
	if err := db.IterKeyImages(func(ki crypto.KeyImage) error {
		utxos.MarkSpent(ki)
		kiCount++
		return nil
	}); err != nil {
		return fmt.Errorf("iter key images: %w", err)
	}
	log.Info("key images restored", "count", kiCount)

	// ── Rebuild Phase 2 spent-decoy pool ─────────────────────────────────────
	// Re-iterate all canonical blocks and call ApplyBlockForSpentDecoys for
	// each one.  This reconstructs the spentPubKeys pool that was populated at
	// runtime by ApplyBlock — without it SampleDecoys returns nothing after a
	// restart and wallet sends silently fall back to Phase 1 random keys.
	//
	// The block data is already persisted in LevelDB from the first loop above;
	// this second pass reads only the block JSON, which is cheap relative to the
	// full chain replay done by the consensus layer.
	for h := uint64(0); h <= tipHeight; h++ {
		data, err := db.GetRawBlockByHeight(h)
		if err != nil {
			return fmt.Errorf("get block at height %d for decoy rebuild: %w", h, err)
		}
		if data == nil {
			return fmt.Errorf("missing block at height %d during decoy rebuild", h)
		}
		var block core.Block
		if err := json.Unmarshal(data, &block); err != nil {
			return fmt.Errorf("unmarshal block at height %d for decoy rebuild: %w", h, err)
		}
		utxos.ApplyBlockForSpentDecoys(&block)
	}
	log.Info("spent decoy pool rebuilt", "size", utxos.SpentDecoyCount())
	return nil
}

// Chain returns the node's chain (for API use).
func (n *Node) Chain() *Chain { return n.chain }

// Mempool returns the node's mempool (for API use).
func (n *Node) Mempool() *Mempool { return n.mempool }

// ─── p2p adapter ──────────────────────────────────────────────────────────────

type p2pAdapter struct {
	chain   *core.Chain
	mempool *core.Mempool
	engine  *consensus.Engine
	blockV  *core.BlockVerifier
	utxos   *core.UTXOSet
	log     *slog.Logger
}

func (a *p2pAdapter) OnBlock(block *core.Block) {
	if err := a.blockV.VerifyBlock(block); err != nil {
		a.log.Warn("p2p: invalid block rejected", "height", block.Header.Height, "err", err)
		return
	}
	if err := a.OnBlockWithResult(block); err != nil {
		a.log.Warn("p2p: consensus rejected incoming block", "height", block.Header.Height, "err", err)
	}
}

// OnBlockWithResult lets the sync loop distinguish consensus acceptance from
// merely queueing a block. The host uses this acknowledgement before clearing
// its outstanding request or relaying the block.
func (a *p2pAdapter) OnBlockWithResult(block *core.Block) error {
	return a.engine.SubmitIncomingBlock(block)
}

func (a *p2pAdapter) ValidateBlock(block *core.Block) error {
	return a.blockV.VerifyBlock(block)
}

func (a *p2pAdapter) ValidateSyncHeader(header core.BlockHeader) error {
	registry := a.engine.Registry()
	if registry == nil || !registry.IsActive(header.ValidatorPub) {
		return fmt.Errorf("sync header author not active")
	}
	authority := header.ValidatorPub
	if resolver, ok := any(registry).(interface {
		SignatureAuthority(crypto.ValidatorPubKey, uint64) crypto.ValidatorPubKey
	}); ok {
		authority = resolver.SignatureAuthority(header.ValidatorPub, header.Height)
	}
	signature := header.Signature
	header.Signature = nil
	if !authority.Verify(header.Hash(), signature) {
		return fmt.Errorf("sync header signature invalid")
	}
	return nil
}

func (a *p2pAdapter) OnTransaction(tx *core.Transaction) {
	if err := a.AdmitTransaction(tx); err != nil {
		a.log.Debug("p2p: tx rejected", "err", err)
	}
}

// AdmitTransaction is called by P2P before gossip relay. A transaction is
// forwarded only after the mempool has accepted it.
func (a *p2pAdapter) AdmitTransaction(tx *core.Transaction) error {
	hash := tx.Hash()
	if _, alreadyAccepted := a.mempool.Get(hash); alreadyAccepted {
		return nil
	}
	if err := a.mempool.Add(*tx); err != nil {
		// Resolve a concurrent admission race: a duplicate is safe to relay
		// only if the exact transaction is now already present in the pool.
		if _, alreadyAccepted := a.mempool.Get(hash); alreadyAccepted {
			return nil
		}
		return err
	}
	return nil
}

func (a *p2pAdapter) OnVote(vote p2p.VoteMsg) {
	pub, err := crypto.ValidatorPubKeyFromBytes(vote.ValidatorPub)
	if err != nil {
		a.log.Warn("p2p: invalid vote pub key", "err", err)
		return
	}
	if !a.engine.SubmitVote(consensus.FinalizeMsg{
		BlockHash:    vote.BlockHash,
		Height:       vote.Height,
		Version:      vote.Version,
		ValidatorPub: pub,
		Signature:    vote.Signature,
	}) {
		a.log.Warn("p2p: vote rejected because consensus engine stopped", "height", vote.Height)
	}
}

func (a *p2pAdapter) CurrentHeight() uint64 { return a.chain.Height() }

func (a *p2pAdapter) CurrentTailHashes(n int) []crypto.Hash32 {
	return a.chain.TailHashes(n)
}

func (a *p2pAdapter) GetBlock(hash crypto.Hash32) *core.Block {
	return a.chain.GetByHash(hash)
}

// ─── Type aliases for node package ───────────────────────────────────────────

// Block aliases the core block type for node-package users.
type Block = core.Block

// Transaction aliases the core transaction type for node-package users.
type Transaction = core.Transaction

// Mempool aliases the core mempool type for node-package users.
type Mempool = core.Mempool

// Chain aliases the core chain type for node-package users.
type Chain = core.Chain

// ─── Helpers ──────────────────────────────────────────────────────────────────

func mustHexDecode(s string) []byte {
	if len(s)%2 != 0 {
		return nil
	}
	b := make([]byte, len(s)/2)
	for i := 0; i < len(s)/2; i++ {
		var v byte
		if _, err := fmt.Sscanf(s[i*2:i*2+2], "%02x", &v); err != nil {
			return nil
		}
		b[i] = v
	}
	return b
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
