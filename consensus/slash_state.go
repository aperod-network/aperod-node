package consensus

// Node-side exporter and disposable restorer for the slash-replay checkpoint.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"

	"github.com/aperod/aperod/avm"
	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

// SlashStateRules is the canonical encoding of every consensus setting that
// changes how a block is validated. Validators with different settings produce
// different checkpoint roots, and a replay under other rules is refused.
// extra carries settings applied outside Config (for example the vesting lock).
func SlashStateRules(cfg Config, stakeKeyImageV4Height uint64, extra []byte) ([]byte, error) {
	rules := map[string]any{
		"stake_collateral_migration_v1":   cfg.StakeCollateralMigrationV1ActivationHeight,
		"stake_slash_settlement_v1":       cfg.StakeSlashSettlementV1ActivationHeight,
		"validator_penalty_v2":            cfg.ValidatorPenaltyV2ActivationHeight,
		"stake_slash_settlement_v2":       cfg.StakeSlashSettlementV2ActivationHeight,
		"stake_key_image_v4":              stakeKeyImageV4Height,
		"view_change":                     cfg.ViewChangeActivationHeight,
		"lpod_daily_upgrade":              cfg.LPoDDailyUpgradeHeight,
		"lpod_validator_daily_upgrade":    cfg.LPoDValidatorDailyUpgradeHeight,
		"lpod_beneficiary":                cfg.LPoDBeneficiaryActivationHeight,
		"lpod_recovery":                   cfg.LPoDRecoveryActivationHeight,
		"lpod_network":                    cfg.LPoDBeneficiaryNetwork,
		"ringct_v4":                       cfg.RingCTV4ActivationHeight,
		"ringct_clsag":                    cfg.RingCTCLSAGActivationHeight,
		"ringct_amount_binding":           cfg.RingCTAmountBindingActivationHeight,
		"staked_ring_exclusion":           cfg.StakedCollateralRingExclusionActivationHeight,
		"avm":                             cfg.AVMActivationHeight,
		"avm_gas_burn":                    cfg.AVMGasBurnActivationHeight,
		"reward_authorization":            cfg.RewardAuthorizationActivationHeight,
		"security_hardening":              cfg.SecurityHardeningActivationHeight,
		"witness":                         cfg.WitnessActivationHeight,
		"finality_vote_v2":                cfg.FinalityVoteV2ActivationHeight,
		"explicit_finality_vote_schedule": cfg.ExplicitFinalityVoteSchedule,
		"guardian_fund":                   cfg.GuardianFundActivationHeight,
		"genesis_vesting":                 cfg.GenesisVestingActivationHeight,
		"block_reward":                    cfg.BlockRewardNAPR,
		"staking_pool":                    cfg.StakingPoolNAPR,
		"tail_reward":                     cfg.TailRewardNAPR,
		"bft_threshold":                   cfg.BFTThreshold,
		"validators":                      cfg.Validators,
		"extra":                           extra,
	}
	if cfg.GuardianFundChainAnchor != (crypto.Hash32{}) {
		rules["guardian_fund_anchor"] = cfg.GuardianFundChainAnchor
	}
	if cfg.LPoDMigration != nil {
		rules["lpod_migration_root"] = cfg.LPoDMigration.Root()
	}
	if cfg.GenesisVestingFunding != nil {
		rules["genesis_vesting_funding"] = cfg.GenesisVestingFunding.Message()
	}
	if cfg.SaleMigration != nil {
		rules["sale_checkpoint"] = cfg.SaleMigration.Checkpoint
		rules["sale_reconciliation"] = cfg.SaleMigration.Reconciliation
	}
	if cfg.ValidatorAuthorityFork != nil {
		rules["validator_authority_fork"] = cfg.ValidatorAuthorityFork
	}
	if cfg.FinalityMigration != nil {
		rules["finality_migration"] = cfg.FinalityMigration
	}
	return json.Marshal(rules)
}

// slashStateRulesForFutureV2Activation binds a checkpoint at activation-1 to
// the exact rules that will run at activation, while leaving the live engine
// configuration and state untouched.
func slashStateRulesForFutureV2Activation(
	cfg Config, activationHeight, stakeKeyImageV4Height uint64, extra []byte,
) ([]byte, error) {
	if activationHeight < 2 || activationHeight%core.EpochLength != 0 {
		return nil, fmt.Errorf("slash state checkpoint: future V2 activation must be an epoch boundary")
	}
	for _, rule := range []struct {
		name       string
		configured uint64
	}{
		{name: "validator penalty v2", configured: cfg.ValidatorPenaltyV2ActivationHeight},
		{name: "stake slash settlement v2", configured: cfg.StakeSlashSettlementV2ActivationHeight},
	} {
		if rule.configured != 0 && rule.configured != activationHeight {
			return nil, fmt.Errorf(
				"slash state checkpoint: %s activation %d differs from requested height %d",
				rule.name, rule.configured, activationHeight)
		}
	}
	cfg.ValidatorPenaltyV2ActivationHeight = activationHeight
	cfg.StakeSlashSettlementV2ActivationHeight = activationHeight
	return SlashStateRules(cfg, stakeKeyImageV4Height, extra)
}

// CaptureSlashState pins the database, registry and UTXO set at the current
// tip. It takes the production lock, so it must not be called from engine
// callbacks; use CaptureSlashStateInCallback there.
func (e *Engine) CaptureSlashState(stakeKeyImageV4Height uint64, extra []byte) (*store.SlashStateCapture, error) {
	e.productionMu.Lock()
	defer e.productionMu.Unlock()
	return e.CaptureSlashStateInCallback(stakeKeyImageV4Height, extra)
}

// CaptureSlashStateInCallback is for OnBlockAccepted, which already runs under
// the production lock. The returned capture can be exported in the background.
func (e *Engine) CaptureSlashStateInCallback(stakeKeyImageV4Height uint64, extra []byte) (*store.SlashStateCapture, error) {
	rules, err := SlashStateRules(e.cfg, stakeKeyImageV4Height, extra)
	if err != nil {
		return nil, fmt.Errorf("slash state export: encode rules: %w", err)
	}
	return e.captureSlashStateWithRulesInCallback(rules)
}

// CaptureSlashStateForActivationInCallback captures the exact activation
// parent and commits the future V2 schedule into the archive. Monetary rules
// stay disabled in this engine until the activation block is accepted.
func (e *Engine) CaptureSlashStateForActivationInCallback(
	activationHeight, stakeKeyImageV4Height uint64, extra []byte,
) (*store.SlashStateCapture, error) {
	if activationHeight < 2 || activationHeight%core.EpochLength != 0 {
		return nil, fmt.Errorf("slash state export: V2 activation must be an epoch boundary")
	}
	if e == nil || e.chain == nil {
		return nil, fmt.Errorf("slash state export: engine and chain are required")
	}
	tip := e.chain.Tip()
	if tip == nil || tip.Header.Height == math.MaxUint64 ||
		tip.Header.Height+1 != activationHeight {
		return nil, fmt.Errorf("slash state export: tip is not the requested activation parent")
	}
	rules, err := slashStateRulesForFutureV2Activation(
		e.cfg, activationHeight, stakeKeyImageV4Height, extra,
	)
	if err != nil {
		return nil, err
	}
	return e.captureSlashStateWithRulesInCallback(rules)
}

func (e *Engine) captureSlashStateWithRulesInCallback(rules []byte) (*store.SlashStateCapture, error) {
	if e.halted.Load() || e.store == nil || e.utxos == nil || e.cfg.Registry == nil {
		return nil, fmt.Errorf("slash state export: running engine with store, UTXO set and registry required")
	}
	e.mu.Lock()
	baseFee := e.baseFee
	e.mu.Unlock()
	capture, err := e.store.CaptureSlashState(store.SlashStateMemory{
		Registry: e.cfg.Registry.TakeSnapshot(), UTXOs: e.utxos.TakeSnapshotView(),
		Rules: rules, NextBaseFee: baseFee,
	})
	if err != nil {
		return nil, err
	}
	tip := e.chain.Tip()
	if tip == nil || tip.Hash() != capture.Hash || tip.Header.Height != capture.Height {
		capture.Release()
		return nil, fmt.Errorf("slash state export: memory and database are at different tips")
	}
	return capture, nil
}

// SlashStateExtraHeights lists rule-specific bodies the replay re-reads.
func SlashStateExtraHeights(cfg Config) []uint64 {
	heights := []uint64{}
	if cfg.GuardianFundActivationHeight != 0 {
		heights = append(heights, cfg.GuardianFundActivationHeight)
	}
	return heights
}

// SlashStateRestorer rebuilds a disposable engine from a verified archive.
type SlashStateRestorer struct {
	// Rules are the replay consensus settings. Signing keys, stores, registry,
	// executors and every outward callback are replaced during restore.
	Rules                 Config
	StakeKeyImageV4Height uint64
	Extra                 []byte
	// ConfigureVerifier applies settings the node sets on its TxVerifier.
	ConfigureVerifier func(*core.TxVerifier) error
	// FullSlashBlockProofVerifier is required when replay rules enable monetary
	// V2 settlement. A header-only detector cannot validate prior settlements.
	FullSlashBlockProofVerifier func(core.SlashBlockProof, uint64) (core.VerifiedSlashBlockProof, error)
	// WorkDir holds the disposable databases; it must not contain live data.
	WorkDir string
	// Guard, when set, is polled between blocks and during state export and
	// import; its error stops the replay. See store.SlashReplayWorker.
	Guard func() error
}

func (r SlashStateRestorer) check() error {
	if r.Guard == nil {
		return nil
	}
	return r.Guard()
}

// Restore implements store.SlashStateArchiveRestorer.
func (r SlashStateRestorer) Restore(archive *store.SlashStateCheckpointArchive) (store.SlashReplaySession, error) {
	if archive == nil {
		return nil, fmt.Errorf("slash state restore: archive required")
	}
	s, err := r.open(func(name string) (io.Reader, error) {
		at, size, err := archive.Section(name)
		if err != nil {
			return nil, err
		}
		return io.NewSectionReader(at, 0, size), nil
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (r SlashStateRestorer) open(source func(string) (io.Reader, error)) (*slashStateSession, error) {
	return r.start(func(dbPath string) (*store.DB, store.SlashStateMemory, error) {
		return store.ImportSlashState(dbPath, func(name string) (io.Reader, error) {
			reader, err := source(name)
			if err != nil {
				return nil, err
			}
			return store.GuardSlashReplayReader(reader, r.Guard), nil
		})
	})
}

// start builds a disposable engine over the database and memory state that
// load places at dbPath.
func (r SlashStateRestorer) start(load func(dbPath string) (*store.DB, store.SlashStateMemory, error)) (_ *slashStateSession, err error) {
	if r.Rules.StakeSlashSettlementV2ActivationHeight != 0 &&
		r.FullSlashBlockProofVerifier == nil {
		return nil, fmt.Errorf("slash state restore: full-state slash proof verifier required for V2 replay")
	}
	if err := r.check(); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(r.WorkDir, "slash-replay-")
	if err != nil {
		return nil, fmt.Errorf("slash state restore: work directory: %w", err)
	}
	s := &slashStateSession{restorer: r, dir: dir}
	defer func() {
		if err != nil {
			err = errors.Join(err, s.Close())
		}
	}()
	db, memory, err := load(filepath.Join(dir, "db"))
	if err != nil {
		return nil, err
	}
	s.db = db

	cfg := r.Rules
	rules, err := SlashStateRules(cfg, r.StakeKeyImageV4Height, r.Extra)
	if err != nil || string(rules) != string(memory.Rules) {
		return nil, fmt.Errorf("slash state restore: replay rules differ from the certified chain rules: %v", err)
	}
	tipHash, tipHeight, err := db.GetTip()
	if err != nil {
		return nil, err
	}
	chain := core.NewChain()
	loadBlock := func(height uint64) (*core.Block, error) {
		raw, err := db.GetRawBlockByHeight(height)
		if err != nil {
			return nil, err
		}
		var block core.Block
		if err := json.Unmarshal(raw, &block); err != nil {
			return nil, fmt.Errorf("slash state restore: block %d: %w", height, err)
		}
		return &block, nil
	}
	genesis, err := loadBlock(0)
	if err != nil {
		return nil, err
	}
	if err := chain.SetGenesis(genesis); err != nil {
		return nil, err
	}
	if tipHeight > 0 {
		tip, err := loadBlock(tipHeight)
		if err != nil || tip.Hash() != tipHash {
			return nil, fmt.Errorf("slash state restore: tip body mismatch: %v", err)
		}
		chain.FastForward([]*core.Block{tip})
	}

	utxos := core.NewUTXOSetWithDB(db)
	var indexErr error
	utxos.OnUTXOSpent = func(hash crypto.Hash32, index uint32) {
		indexErr = errors.Join(indexErr, db.MarkUTXOSpent(hash, index))
	}
	utxos.OnUTXORestored = db.UnmarkUTXOSpent
	utxos.OnUTXODeleted = db.DeleteUTXO
	utxos.RestoreFromSnapshot(memory.UTXOs)

	registry := core.NewValidatorRegistry()
	registry.RestoreFromSnapshot(memory.Registry)
	registry.SetUTXOSet(utxos)
	if r.StakeKeyImageV4Height != 0 {
		if err := registry.ConfigureStakeKeyImageV4(r.StakeKeyImageV4Height); err != nil {
			return nil, err
		}
	}
	if cfg.ValidatorAuthorityFork != nil {
		if tipHeight == math.MaxUint64 {
			return nil, fmt.Errorf("slash state restore: tip height overflow")
		}
		if err := registry.ConfigureSignatureAuthority(cfg.ValidatorAuthorityFork, tipHeight+1); err != nil {
			return nil, err
		}
	}

	cfg.Store, cfg.Registry, cfg.MyKey, cfg.AdminMintStore = db, registry, nil, nil
	cfg.OracleURL, cfg.RequireDurableProposalSigning = "", false
	cfg.OnVoteCast, cfg.OnBlockProduced, cfg.OnTimestampBan, cfg.SaleTransactions = nil, nil, nil, nil
	cfg.AVMExecutor = avm.NewBlockExecutorWithSecurityHardening(
		avm.LevelStore{DB: db}, cfg.SecurityHardeningActivationHeight)
	cfg.SlashBlockProofVerifier = r.FullSlashBlockProofVerifier
	cfg.OnCanonicalBlock = func(block *core.Block, prepared *avm.PreparedBlock) error {
		raw, err := json.Marshal(block)
		if err != nil {
			return err
		}
		if err := avm.CommitCanonicalBlock(db, block, raw, prepared); err != nil {
			return err
		}
		if err := db.StoreBlockIndexes(block); err != nil {
			return err
		}
		for _, tx := range block.Txs {
			if tx.AffectsValidatorRegistry() {
				return db.PutStakeBlockHeight(block.Header.Height)
			}
		}
		return indexErr
	}
	var engine *Engine
	cfg.OnBlockAccepted = func(block *core.Block) { engine.DecrementPool(block.Header.Height) }

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	pool := core.NewMempool(core.DefaultMempoolConfig(), log)
	engine = NewEngine(cfg, chain, pool, log)
	if err := engine.StartupError(); err != nil {
		return nil, fmt.Errorf("slash state restore: engine: %w", err)
	}
	verifier := core.NewTxVerifier(utxos)
	daily := cfg.LPoDDailyUpgradeHeight
	if v := cfg.LPoDValidatorDailyUpgradeHeight; daily == 0 || (v > 0 && v < daily) {
		daily = v
	}
	verifier.SetLPoDDailyUpgradeHeight(daily)
	if r.ConfigureVerifier != nil {
		if err := r.ConfigureVerifier(verifier); err != nil {
			return nil, err
		}
	}
	engine.SetTxVerifier(verifier, utxos)
	engine.baseFee = memory.NextBaseFee
	pool.SetBaseFee(memory.NextBaseFee)
	s.engine, s.indexErr = engine, &indexErr
	return s, nil
}

type slashStateSession struct {
	restorer SlashStateRestorer
	engine   *Engine
	db       *store.DB
	dir      string
	indexErr *error
	scratch  int
}

func (s *slashStateSession) Tip() (uint64, crypto.Hash32) {
	tip := s.engine.chain.Tip()
	return tip.Header.Height, tip.Hash()
}

// export serializes the disposable state with the same code as a live node.
func (s *slashStateSession) export() (*store.SlashStateExport, string, error) {
	if *s.indexErr != nil {
		return nil, "", *s.indexErr
	}
	r := s.restorer
	capture, err := s.engine.CaptureSlashState(r.StakeKeyImageV4Height, r.Extra)
	if err != nil {
		return nil, "", err
	}
	defer capture.Release()
	capture.Guard = r.Guard
	s.scratch++
	dir := filepath.Join(s.dir, fmt.Sprintf("export-%d", s.scratch))
	export, err := capture.Export(dir, SlashStateExtraHeights(r.Rules)...)
	return export, dir, err
}

func (s *slashStateSession) StateRoot() (crypto.Hash32, error) {
	export, dir, err := s.export()
	if err != nil {
		return crypto.Hash32{}, err
	}
	root, err := core.ComputeSlashStateRoot(export.Sections)
	return root, errors.Join(err, os.RemoveAll(dir))
}

func (s *slashStateSession) ensureReplayFinalityCommittee(height uint64) error {
	if height == 0 || height%core.EpochLength != 0 {
		return nil
	}
	s.engine.mu.Lock()
	_, err := s.engine.finalityCommitteeLocked(height, true)
	s.engine.mu.Unlock()
	if err != nil {
		return fmt.Errorf("slash state replay: finality committee at epoch boundary %d: %w", height, err)
	}
	return nil
}

func (s *slashStateSession) ApplyCanonicalBlock(block core.Block) error {
	if err := s.restorer.check(); err != nil {
		return err
	}
	committeeErr := s.ensureReplayFinalityCommittee(block.Header.Height)
	if committeeErr != nil {
		return errors.Join(committeeErr, *s.indexErr)
	}
	return errors.Join(s.engine.handleIncomingBlock(&block), *s.indexErr)
}

// ForkAtTip copies the disposable state without serializing it: the database
// is hard-linked and the immutable output records are shared in memory.
func (s *slashStateSession) ForkAtTip() (store.SlashReplayBranch, error) {
	if *s.indexErr != nil {
		return nil, *s.indexErr
	}
	r := s.restorer
	rules, err := SlashStateRules(r.Rules, r.StakeKeyImageV4Height, r.Extra)
	if err != nil {
		return nil, fmt.Errorf("slash state fork: encode rules: %w", err)
	}
	s.engine.mu.Lock()
	baseFee := s.engine.baseFee
	s.engine.mu.Unlock()
	// The same domains an export carries, in the order an import restores them.
	view := s.engine.utxos.TakeSnapshotView()
	memory := store.SlashStateMemory{
		Registry: s.engine.cfg.Registry.TakeSnapshot(),
		UTXOs: core.UTXOSnapshot{
			ActiveUTXOs: store.SortedSlashStateUTXOs(view.ActiveUTXOs),
			StakedUTXOs: store.SortedSlashStateUTXOs(view.StakedUTXOs),
		},
		Rules: rules, NextBaseFee: baseFee,
	}
	r.WorkDir = s.dir
	branch, err := r.start(func(dbPath string) (*store.DB, store.SlashStateMemory, error) {
		db, err := s.db.CloneDisposable(dbPath)
		return db, memory, err
	})
	if err != nil {
		return nil, err
	}
	height, hash := s.Tip()
	if gotHeight, gotHash := branch.Tip(); gotHeight != height || gotHash != hash {
		return nil, errors.Join(fmt.Errorf("slash state restore: fork tip mismatch"), branch.Close())
	}
	return branch, nil
}

func (s *slashStateSession) ValidateCandidate(block core.Block) error {
	if err := s.restorer.check(); err != nil {
		return err
	}
	_, parent := s.Tip()
	return s.engine.ValidateBlockCandidateAtTip(parent, &block)
}

func (s *slashStateSession) Close() error {
	var err error
	if s.db != nil {
		err = s.db.Close()
		s.db = nil
	}
	return errors.Join(err, os.RemoveAll(s.dir))
}

// SlashStateRestorer returns a restorer bound to this engine's consensus rules.
func (e *Engine) SlashStateRestorer(workDir string, stakeKeyImageV4Height uint64, extra []byte) SlashStateRestorer {
	return SlashStateRestorer{Rules: e.cfg, StakeKeyImageV4Height: stakeKeyImageV4Height, Extra: extra, WorkDir: workDir}
}

// RestoreDir restores an unsigned export directory for rehearsals. Unlike
// Restore it authenticates nothing; callers must compare the recomputed root.
func (r SlashStateRestorer) RestoreDir(stateDir string) (_ store.SlashReplaySession, err error) {
	var files []*os.File
	defer func() {
		for _, file := range files {
			err = errors.Join(err, file.Close())
		}
	}()
	s, err := r.open(func(name string) (io.Reader, error) {
		file, err := os.Open(filepath.Join(stateDir, name+".bin")) // #nosec G304 -- fixed schema names
		if err != nil {
			return nil, err
		}
		files = append(files, file)
		return file, nil
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

// ExportState writes the replayed state so that two derivations of one height
// can be compared domain by domain.
func (s *slashStateSession) ExportState(dir string) (*store.SlashStateExport, error) {
	capture, err := s.engine.CaptureSlashState(s.restorer.StakeKeyImageV4Height, s.restorer.Extra)
	if err != nil {
		return nil, err
	}
	defer capture.Release()
	capture.Guard = s.restorer.Guard
	return capture.Export(dir, SlashStateExtraHeights(s.restorer.Rules)...)
}
