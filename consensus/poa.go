// Package consensus implements Aperod's Proof of Authority (PoA) consensus engine.
// Validators are a hardcoded list from genesis. Block production uses round-robin
// slot assignment. Finalization requires 2/3 of validators to sign (BFT threshold).
package consensus

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aperod/aperod/avm"
	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/internal/checkedio"
	"github.com/aperod/aperod/store"
)

// AdminMintRecordStore persists the idempotency state machine for admin mints.
// It is separate from the concrete Store so tests and alternate durable stores
// can precisely control these state transitions without affecting staking data.
type AdminMintRecordStore interface {
	StoreAdminMintRecord(idempotencyKey string, record store.AdminMintRecord) error
	LoadAdminMintRecord(idempotencyKey string) (record store.AdminMintRecord, found bool, err error)
}

// AdminMintRecordLister exposes persisted administrative mint records.
type AdminMintRecordLister interface {
	ListAdminMintRecords() ([]store.AdminMintRecordEntry, error)
}

// Config holds PoA consensus parameters.
type Config struct {
	// ValidatorAuthorityFork separates collateral identity from future signing
	// authority. Nil preserves the deployed protocol without any change.
	ValidatorAuthorityFork *core.ValidatorAuthorityFork
	// FinalityMigration is an explicitly signed, one-certificate historical
	// committee attestation. It never manufactures votes or changes the quorum.
	FinalityMigration *store.FinalityCommitteeMigration
	// FinalityMigrationTrustAuthorities are operator-pinned validator identities
	// authorized to sign the migration, independent of genesis validators.
	FinalityMigrationTrustAuthorities []crypto.ValidatorPubKey
	LPoDMigration                     *store.LPoDMigration
	// LPoDDailyUpgradeHeight is a coordinated fork gate for top-ups and daily
	// Guardian-position settlement. Zero keeps the feature disabled.
	LPoDDailyUpgradeHeight uint64
	// LPoDValidatorDailyUpgradeHeight activates the coordinated daily
	// validator-reward settlement. Zero preserves historical per-block payouts.
	LPoDValidatorDailyUpgradeHeight            uint64
	StakeCollateralMigrationV1ActivationHeight uint64
	StakeSlashSettlementV1ActivationHeight     uint64
	ValidatorPenaltyV2ActivationHeight         uint64
	StakeSlashSettlementV2ActivationHeight     uint64
	SlashBlockProofVerifier                    func(core.SlashBlockProof, uint64) (core.VerifiedSlashBlockProof, error)
	ViewChangeActivationHeight                 uint64
	SaleMigration                              *store.SaleMigration
	// Approved durable purchase intents are built at the real slot and parent.
	// Nil never enables the legacy admin-mint path.
	SaleTransactions func(height uint64, parent crypto.Hash32) ([]core.Transaction, error)
	BlockTime        time.Duration
	BFTThreshold     float64 // fraction of validators needed to finalize (e.g. 0.667)
	// Validators is the bootstrap list from genesis (used to seed the Registry).
	// After startup the active set is managed by Registry.
	Validators []crypto.ValidatorPubKey
	// Registry is the live stake-based validator registry.
	// If nil the engine falls back to the static Validators list.
	Registry *core.ValidatorRegistry
	// MyKey is this node's validator key (nil if not a validator).
	MyKey *crypto.LockedValidatorKey
	// RequireDurableProposalSigning forbids ephemeral signing when Store is nil.
	// The node executable always enables it. Store-backed engines always reserve
	// before signing; legacy in-memory library fixtures can leave it false.
	RequireDurableProposalSigning bool
	// OnBlockProduced is an optional callback called after each block is added
	// to the chain locally. Use it for source-specific notification such as
	// gossip; canonical persistence belongs in OnCanonicalBlock.
	OnBlockProduced func(block *core.Block) error
	// OnVoteCast is called after this node's vote has been processed locally.
	// It must be nonblocking; production wiring should enqueue for asynchronous
	// P2P dissemination.
	OnVoteCast func(vote FinalizeMsg)
	// OnCanonicalBlock is the required durability boundary for every accepted
	// block, local or P2P. The prepared AVM write set must be committed in the
	// same atomic batch as block, height index and tip.
	OnCanonicalBlock func(block *core.Block, prepared *avm.PreparedBlock) error
	// OnBlockAccepted is an optional callback called after every canonical
	// block is committed — whether produced locally by this node or received
	// from a P2P peer.  Use it for work that must run regardless of the
	// block source (e.g. periodic snapshots).
	OnBlockAccepted func(block *core.Block)
	// RewardAddress is the APRO wallet address that receives block rewards.
	// If empty, no coinbase transaction is added to produced blocks.
	RewardAddress string
	// StopProducingAtHeight is an operator safety barrier. When nonzero, tick
	// will not propose a block whose height is at or above this value.
	StopProducingAtHeight uint64
	// BlockRewardNAPR is the block reward in base units (nAPRO).
	// In pool mode the deployed value is 300_000_000 nAPRO = 3 APRO.
	BlockRewardNAPR uint64
	// OracleURL is the producer's HTTP endpoint for fetching APRO/USD before
	// embedding it in a block header. Post-hardening validation does not fetch it.
	// Expected response: JSON object with a numeric "price_usd" field.
	// If empty, a producer emits OraclePrice = 0, which is rejected after the fork.
	OracleURL string
	// OracleMaxDeviation is the legacy pre-hardening fractional deviation against
	// a node's local feed. Post-hardening consensus uses a fixed 5% parent-price
	// limit so configuration and feed availability cannot change validation.
	OracleMaxDeviation float64

	// TimestampBanThreshold is the number of future-timestamped blocks that
	// must be received from the same validator public key before OnTimestampBan
	// is called.  0 disables per-validator ban tracking (the global
	// TimestampRejectedCount counter is always incremented regardless).
	// Default when left at 0: ban callback is never invoked.
	// Recommended production value: 5.
	TimestampBanThreshold int
	// OnTimestampBan, when non-nil, is called the first time a validator's
	// per-validator timestamp-rejection count crosses TimestampBanThreshold,
	// and again on every subsequent rejection from the same validator.
	// pub identifies the offending block signer; count is the total number
	// of future-timestamped blocks received from that validator since start.
	// The callback is invoked from the engine goroutine; it must not block.
	// Typical implementation: disconnect and ban the peer by source IP.
	OnTimestampBan func(pub crypto.ValidatorPubKey, count int)

	// StakingPoolNAPR is the total pre-allocated validator reward pool in nAPRO.
	// When > 0, block rewards are drawn from this pool rather than minted as new
	// tokens, keeping Total Supply at 10 B (deflationary from day 1).
	// After exhaustion, TailRewardNAPR is minted per block instead.
	// Set to 0 to disable pool-based rewards.
	StakingPoolNAPR uint64

	// TailRewardNAPR is the per-block mint in nAPRO once the pool is exhausted.
	// 0 defaults to defaultTailRewardNAPR (100_000_000 = 1 APRO/block).
	TailRewardNAPR uint64

	// Store is the LevelDB store used to persist the pool balance across restarts.
	// When nil the pool state is held in memory only (lost on restart).
	Store *store.DB
	// AdminMintStore optionally overrides Store for durable admin-mint
	// idempotency records. When nil, Store is used.
	AdminMintStore AdminMintRecordStore
	// RingCTV4ActivationHeight is the first height at which v4 RingCT
	// transactions are accepted. Zero means active from genesis.
	RingCTV4ActivationHeight uint64
	// RingCTCLSAGActivationHeight is the first height requiring v5; zero
	// disables activation to avoid an accidental uncoordinated fork.
	RingCTCLSAGActivationHeight uint64
	// RingCTAmountBindingActivationHeight is the first height requiring
	// publicly verifiable encrypted-amount proofs in transaction versions 13/14.
	RingCTAmountBindingActivationHeight uint64
	// StakedCollateralRingExclusionActivationHeight is the first height at which
	// CLSAG rings must exclude staked collateral. Zero disables this fork.
	StakedCollateralRingExclusionActivationHeight uint64
	// AVMActivationHeight is the first height accepting v6 AVM transactions.
	// Zero disables AVM consensus.
	AVMActivationHeight uint64
	// AVMGasBurnActivationHeight is the first height at which mandatory AVM
	// gas fees are burned instead of counted as validator priority tips.
	// Zero preserves the historical fee policy and disables this rule. Every
	// validator must use the same coordinated future activation height.
	AVMGasBurnActivationHeight uint64
	// AVMExecutor performs deterministic block preparation. It is mandatory
	// once AVMActivationHeight is reached.
	AVMExecutor *avm.BlockExecutor
	// RewardAuthorizationActivationHeight optionally overrides the first height
	// at which rewards require on-chain authorization. Zero uses the security
	// hardening activation height.
	RewardAuthorizationActivationHeight uint64
	// SecurityHardeningActivationHeight is the shared height for deterministic
	// validator tie-breaking, output-key uniqueness, block limits, and oracle
	// checks that depend only on the canonical parent block.
	SecurityHardeningActivationHeight uint64
	// LPoDBeneficiaryActivationHeight is a separately coordinated future rule.
	// Zero disables it. The network must be pinned when it is enabled.
	LPoDBeneficiaryActivationHeight uint64
	LPoDBeneficiaryNetwork          string
	// LPoDRecoveryActivationHeight independently activates full owner recovery.
	// Zero disables the new transaction format, regardless of the address policy.
	LPoDRecoveryActivationHeight uint64
	// WitnessActivationHeight requires a signed full-witness commitment.
	// Zero keeps legacy headers. Mainnet receives the compiled network boundary.
	WitnessActivationHeight uint64
	// FinalityVoteV2ActivationHeight is supplied by the network profile,
	// never by an operator override. An explicit zero leaves v2 disabled.
	FinalityVoteV2ActivationHeight uint64
	// ExplicitFinalityVoteSchedule distinguishes an explicit zero from
	// an unset schedule in legacy engine callers.
	ExplicitFinalityVoteSchedule bool
	// RehearsalFinalityV2Height changes only the vote-version boundary, and
	// must never be used with a local signing key.
	RehearsalFinalityV2Height uint64
	// GuardianFundActivationHeight and GuardianFundChainAnchor gate the
	// consensus-synthesized, protocol-locked 1B APRO allocation. ChainAnchor
	// is always the canonical genesis block hash, never the activation parent.
	GuardianFundActivationHeight uint64
	GuardianFundChainAnchor      crypto.Hash32
	// A coordinated future fork earmarks the annual Development Fund reserve.
	GenesisVestingActivationHeight uint64
	GenesisVestingFunding          *store.GenesisVestingFunding
}

// FinalizeMsg is a vote by a validator to finalize a block.
type FinalizeMsg struct {
	BlockHash    crypto.Hash32
	Height       uint64
	Version      uint8
	ValidatorPub crypto.ValidatorPubKey
	Signature    []byte
}

type voteSlot struct {
	hash      crypto.Hash32
	signature []byte
	version   uint8
}

type finalityCommittee struct {
	validators   []crypto.ValidatorPubKey
	thresholdPPM uint32
}

func (e *Engine) expectedFinalityVoteVersion(height uint64) uint8 {
	activation := e.cfg.FinalityVoteV2ActivationHeight
	if activation == 0 && !e.cfg.ExplicitFinalityVoteSchedule {
		activation = e.cfg.SecurityHardeningActivationHeight
	}
	if e.cfg.RehearsalFinalityV2Height != 0 {
		activation = e.cfg.RehearsalFinalityV2Height
	}
	return crypto.FinalityVoteVersionAt(height, activation)
}

// finalityCommitteeLocked returns the immutable committee snapshot for the
// epoch containing height. Callers hold e.mu.
func (e *Engine) finalityCommitteeLocked(height uint64, persist bool) (finalityCommittee, error) {
	epoch := height / core.EpochLength
	if e.voteCommittees == nil {
		e.voteCommittees = make(map[uint64]finalityCommittee)
	}
	if snapshot, ok := e.voteCommittees[epoch]; ok {
		return snapshot, nil
	}
	if e.cfg.Store != nil {
		persisted, err := e.cfg.Store.LoadFinalityCommitteeSnapshot(epoch)
		if err != nil {
			return finalityCommittee{}, err
		}
		if persisted != nil {
			snapshot := finalityCommittee{
				validators: persisted.Validators, thresholdPPM: persisted.BFTThresholdPPM,
			}
			e.voteCommittees[epoch] = snapshot
			return snapshot, nil
		}
	}

	validators := append([]crypto.ValidatorPubKey(nil), e.activeValidators()...)
	if len(validators) == 0 {
		return finalityCommittee{}, fmt.Errorf("finality: no active validators for epoch %d", epoch)
	}
	sort.Slice(validators, func(i, j int) bool {
		return bytes.Compare(validators[i], validators[j]) < 0
	})
	thresholdPPM := uint32(math.Round(e.cfg.BFTThreshold * 1_000_000))
	if thresholdPPM == 0 || thresholdPPM > 1_000_000 {
		return finalityCommittee{}, fmt.Errorf("finality: invalid BFT threshold %v", e.cfg.BFTThreshold)
	}
	snapshot := finalityCommittee{validators: validators, thresholdPPM: thresholdPPM}
	if persist && e.cfg.Store != nil {
		if err := e.cfg.Store.SaveFinalityCommitteeSnapshot(store.FinalityCommitteeSnapshot{
			Version: 1, Epoch: epoch, Validators: validators, BFTThresholdPPM: thresholdPPM,
		}); err != nil {
			return finalityCommittee{}, err
		}
	}
	if persist {
		e.voteCommittees[epoch] = snapshot
	}
	return snapshot, nil
}

func finalityCommitteeContains(committee finalityCommittee, validator crypto.ValidatorPubKey) bool {
	for _, member := range committee.validators {
		if member.Equals(validator) {
			return true
		}
	}
	return false
}

func finalityQuorumSize(committee finalityCommittee) int {
	required, err := core.RequiredFinalityVotes(len(committee.validators), committee.thresholdPPM)
	if err != nil {
		// An invalid persisted/internal committee must never become a
		// nonpositive quorum through integer wrapping.
		panic(fmt.Errorf("consensus finality committee: %w", err))
	}
	return required
}

const candidateVoteLimit = 4096

type futureVoteKey struct {
	height uint64
	hash   crypto.Hash32
	pub    string
}

const (
	futureVoteWindow = uint64(2)
	futureVoteLimit  = 256
)

// Engine is the PoA consensus engine.
type incomingBlockSubmission struct {
	block  *core.Block
	result chan error
}

// Engine coordinates block production, verification and finality.
type Engine struct {
	lpodFinalizedHashes map[uint64]crypto.Hash32
	cfg                 Config
	chain               *core.Chain
	pool                *core.Mempool
	log                 *slog.Logger

	mu sync.Mutex
	// productionMu serializes complete production attempts, including the
	// tip/barrier check, so concurrent tick calls cannot race past the barrier.
	productionMu  sync.Mutex
	barrierLogged bool
	// votes collected for each block hash: pubkey hex → signature
	votes map[crypto.Hash32]map[string][]byte
	// votesByHeight retains the first authenticated vote from each validator
	// at a height so conflicting hashes cannot both contribute to quorum.
	votesByHeight  map[uint64]map[string]voteSlot
	voteCommittees map[uint64]finalityCommittee
	// candidateVotesByHeight holds authenticated, non-canonical vote candidates
	// separately so they can prove equivocation without blocking canonical votes.
	candidateVotesByHeight map[uint64]map[string]voteSlot
	// finalized tracks which heights have been finalized
	finalized map[uint64]bool
	// slashing detector for double-sign evidence
	slashing *slashingDetector
	// baseFee is the current EIP-1559 base fee per byte (nAPRO/byte).
	// Updated after every accepted block; embedded in every produced block header.
	baseFee uint64
	// halted is set when startup verification or a consensus transition
	// cannot complete safely. At runtime the
	// process stays available for diagnostics but refuses all further consensus
	// transitions until an operator restarts it after repairing storage.
	halted     atomic.Bool
	startupErr error // set during construction, before the engine is shared
	// txVerifier performs full cryptographic verification of incoming block txs.
	// If nil, cryptographic verification is skipped (dev/test only — never in production).
	txVerifier *core.TxVerifier
	// utxos is the live UTXO set kept in sync with the chain.
	// Required for double-spend detection via txVerifier.
	utxos *core.UTXOSet
	// pendingVoteHeight maps block hash → height for blocks with pending (non-finalized)
	// votes. Used to prune the votes map by height to prevent unbounded growth.
	pendingVoteHeight map[crypto.Hash32]uint64
	futureVotes       map[futureVoteKey]FinalizeMsg
	latestLocalVote   *FinalizeMsg

	// staking pool state ─────────────────────────────────────────────────────
	// stakingPoolInit is the initial pool size in nAPRO (0 = pool disabled).
	stakingPoolInit uint64
	// stakingPoolRemaining is the current pool balance in nAPRO.
	// Updated atomically; -1 means "pool disabled" (stakingPoolInit == 0).
	stakingPoolRemaining int64
	// tailRewardNAPR is the per-block mint once the pool is exhausted.
	tailRewardNAPR uint64
	// store is the LevelDB backing for pool persistence across restarts.
	store *store.DB
	// adminMintStore is the durable idempotency store for admin mints.
	adminMintStore AdminMintRecordStore

	// timestampRejected counts how many incoming P2P blocks have been rejected by
	// the timejacking guard since node start.  Incremented atomically; safe to
	// read from outside the engine goroutine (e.g. the API server).
	timestampRejected int64

	// tsMu guards tsPerValidator so concurrent reads (API) cannot race the
	// engine goroutine's writes inside handleIncomingBlock.
	tsMu sync.Mutex
	// tsPerValidator tracks how many future-timestamped blocks the engine has
	// received per block signer (keyed by hex-encoded ValidatorPub ID).
	// Only populated when cfg.TimestampBanThreshold > 0.
	tsPerValidator map[string]int

	// oracleConsecFails is the number of consecutive oracle fetch failures.
	// Incremented atomically on each failure in fetchOraclePrice; reset to 0 on
	// success.  When it exceeds oracleErrorThreshold the log level escalates from
	// Warn to Error so the alert reaches the Telegram admin notification channel.
	oracleConsecFails int64

	// cachedOraclePrice holds the last successfully fetched oracle price in
	// fixed-point units (price_usd × oraclePriceScale).  Updated by the
	// background oracle fetcher goroutine; read atomically by produceBlock so
	// block production is never gated on oracle HTTP latency.  0 means the price
	// is unavailable (oracle down or not yet fetched).
	cachedOraclePrice uint64

	// Channels for external events
	newBlockCh       chan *core.Block // incoming blocks from legacy/internal callers
	submittedBlockCh chan incomingBlockSubmission
	newVoteCh        chan FinalizeMsg // incoming finalization votes
	producedCh       chan *core.Block // blocks produced by this node (for broadcast)
	done             chan struct{}
	doneOnce         sync.Once

	// ── Admin mint scheduling ────────────────────────────────────────────────
	// Admin mints must be built at block-production time so the one-time pub
	// is spend_pub + height*G with the REAL inclusion height.  The legacy path
	// (BuildMintTx with height=0 via the mempool) gave every mint to the same
	// address the same one-time pub — and therefore the same key image — so a
	// single spent/phantom key-image entry permanently blocked all future
	// mints to that address.
	mintMu       sync.Mutex
	mintQueue    []*adminMintReq // waiting to be included in a produced block
	mintInFlight []*adminMintReq // included in a produced-but-not-yet-committed block
	mintByKey    map[string]*adminMintReq
}

// rollbackUnpersistedBlock reverses the in-memory parts of a canonical
// transition when the atomic durability callback rejects the block. The engine
// still halts after a persistence error, but API readers must never observe a
// chain/UTXO/stake state that the database did not commit.
func (e *Engine) rollbackUnpersistedBlock(block *core.Block, stakeRollback func()) error {
	var rollbackErrors []error
	if err := e.chain.RollbackLastBlock(block); err != nil {
		rollbackErrors = append(rollbackErrors, fmt.Errorf("chain rollback: %w", err))
	}
	if e.utxos != nil {
		if err := e.utxos.RollbackBlock(block); err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("UTXO rollback: %w", err))
		}
	}
	if stakeRollback != nil {
		stakeRollback()
	}
	return errors.Join(rollbackErrors...)
}

func (e *Engine) failCanonicalPersistence(
	block *core.Block,
	stakeRollback func(),
	persistErr error,
) error {
	rollbackErr := e.rollbackUnpersistedBlock(block, stakeRollback)
	e.resolveAdminMintsPersistenceFailed(persistErr)
	e.halted.Store(true)
	if rollbackErr != nil {
		return fmt.Errorf("%w; fatal in-memory rollback failure: %v", persistErr, rollbackErr)
	}
	return persistErr
}

// adminMintOutcome is delivered on adminMintReq.result once the mint's block
// is committed to the chain (or the build failed).
type adminMintOutcome struct {
	txHash crypto.Hash32
	height uint64
	err    error
}

// adminMintReq is one queued admin mint. ready is closed after outcome is set,
// allowing any number of callers sharing the key to observe the same result.
type adminMintReq struct {
	key     string
	addr    string
	amount  uint64
	ready   chan struct{}
	outcome adminMintOutcome
	done    bool
	txHash  crypto.Hash32
	height  uint64
}

// defaultTailRewardNAPR is the per-block mint once the staking pool is exhausted.
// 1 APRO = 100_000_000 nAPRO.  Chosen as a minimal tail emission that keeps
// validators incentivised without significant inflationary pressure once
// EIP-1559 fee burns are non-trivial.
const defaultTailRewardNAPR uint64 = 100_000_000

// DefaultPoolBlockRewardNAPR is the deployed pool-phase reward:
// 3 APRO per block, drawn from the pre-allocated 2B APRO staking pool.
const DefaultPoolBlockRewardNAPR uint64 = 300_000_000

// StartupError reports a failed authority or durable finality check. A node
// must not publish readiness or start networking when this check fails.
func (e *Engine) StartupError() error { return e.startupErr }

// NewEngine creates a new PoA consensus engine.
func NewEngine(cfg Config, chain *core.Chain, pool *core.Mempool, log *slog.Logger) *Engine {
	// Validate before registering hooks or loading a persistent monetary pool.
	initialPoolBalance := checkedPoolBalance(cfg.StakingPoolNAPR)
	var collateralMigrationSetupErr error
	if cfg.StakeCollateralMigrationV1ActivationHeight != 0 &&
		(cfg.Registry == nil || cfg.LPoDMigration == nil || cfg.LPoDMigration.PositionLifecycleVersion != 1) {
		collateralMigrationSetupErr = errors.New("stake collateral migration requires a registry and v1 LPoD lifecycle witness")
	}
	cfg.ValidatorAuthorityFork = cfg.ValidatorAuthorityFork.Clone()
	if cfg.Registry != nil {
		cfg.Registry.SetSecurityHardeningActivationHeight(cfg.SecurityHardeningActivationHeight)
	}
	if cfg.ValidatorPenaltyV2ActivationHeight != 0 {
		if cfg.Registry == nil || cfg.LPoDMigration == nil ||
			cfg.LPoDMigration.PositionLifecycleVersion != 1 ||
			cfg.StakeCollateralMigrationV1ActivationHeight == 0 ||
			cfg.ValidatorPenaltyV2ActivationHeight < cfg.StakeCollateralMigrationV1ActivationHeight {
			collateralMigrationSetupErr = errors.Join(collateralMigrationSetupErr,
				errors.New("validator penalty v2 requires registry, canonical LPoD lifecycle, and earlier collateral migration"))
		} else if err := cfg.Registry.ConfigureValidatorPenaltyV2(cfg.ValidatorPenaltyV2ActivationHeight); err != nil {
			collateralMigrationSetupErr = errors.Join(collateralMigrationSetupErr, err)
		}
	}
	if cfg.StakeSlashSettlementV2ActivationHeight != 0 {
		if cfg.Registry == nil || cfg.LPoDMigration == nil ||
			cfg.LPoDMigration.PositionLifecycleVersion != 1 ||
			cfg.StakeCollateralMigrationV1ActivationHeight == 0 ||
			cfg.StakeSlashSettlementV2ActivationHeight < cfg.StakeCollateralMigrationV1ActivationHeight ||
			cfg.SlashBlockProofVerifier == nil {
			collateralMigrationSetupErr = errors.Join(collateralMigrationSetupErr,
				errors.New("validator slash settlement v2 requires migrated collateral and a trusted historical proof verifier"))
		} else {
			if err := cfg.Registry.ConfigureStakeSlashSettlementV2(
				cfg.StakeSlashSettlementV2ActivationHeight,
			); err != nil {
				collateralMigrationSetupErr = errors.Join(collateralMigrationSetupErr, err)
			}
			cfg.Registry.SetSlashProofVerifier(cfg.SlashBlockProofVerifier)
		}
	}
	if cfg.SaleMigration != nil && cfg.ValidatorAuthorityFork != nil && cfg.SaleMigration.AuthorityFork == nil {
		m := *cfg.SaleMigration
		m.AuthorityFork = cfg.ValidatorAuthorityFork.Clone()
		cfg.SaleMigration = &m
	}
	if cfg.SaleTransactions == nil && cfg.SaleMigration != nil && cfg.Store != nil && cfg.MyKey != nil {
		saleMig := cfg.SaleMigration
		cfg.SaleTransactions = func(height uint64, parent crypto.Hash32) ([]core.Transaction, error) {
			if !cfg.MyKey.Public().Equals(saleMig.EffectiveSaleAuthority(height)) {
				return nil, nil
			}
			return cfg.Store.PendingPaidSales(saleMig.Checkpoint.Genesis, height, parent,
				saleMig.Checkpoint.Network, cfg.MyKey)
		}
	}
	if cfg.LPoDMigration != nil {
		m := *cfg.LPoDMigration
		switch m.Version {
		case 1:
			// Preserve the legacy v1 trust behavior exactly.
			m.TrustedValidators = append([]crypto.ValidatorPubKey(nil), cfg.Validators...)
		case 2, 3:
			// Trusted checkpoint authority is configured separately from consensus.
			// Never replace it with the effective consensus validator set.
			m.TrustedValidators = append([]crypto.ValidatorPubKey(nil), m.TrustedValidators...)
		}
		cfg.LPoDMigration = &m
		if cfg.Registry != nil && m.PositionLifecycleVersion == 1 {
			if err := cfg.Registry.ConfigureStakeWithdrawalV2(m.Genesis, m.Height); err != nil {
				log.Error("stake withdrawal v2 activation binding failed", "err", err)
			}
		}
		if cfg.Registry != nil && cfg.StakeCollateralMigrationV1ActivationHeight != 0 {
			if err := cfg.Registry.ConfigureStakeCollateralMigrationV1(
				m.Genesis, cfg.StakeCollateralMigrationV1ActivationHeight,
			); err != nil {
				collateralMigrationSetupErr = errors.Join(collateralMigrationSetupErr, err)
				log.Error("stake collateral migration v1 activation binding failed", "err", err)
			}
		}
		if cfg.Registry != nil && cfg.StakeSlashSettlementV1ActivationHeight != 0 {
			if err := cfg.Registry.ConfigureStakeSlashSettlementV1(
				m.Genesis, cfg.StakeSlashSettlementV1ActivationHeight,
			); err != nil {
				collateralMigrationSetupErr = errors.Join(collateralMigrationSetupErr, err)
				log.Error("stake slash settlement v1 activation binding failed", "err", err)
			}
		}
		if cfg.Registry != nil && (cfg.ValidatorPenaltyV2ActivationHeight != 0 ||
			cfg.StakeSlashSettlementV2ActivationHeight != 0) {
			if err := cfg.Registry.ConfigureValidatorPenaltyV2Genesis(m.Genesis); err != nil {
				collateralMigrationSetupErr = errors.Join(collateralMigrationSetupErr, err)
				log.Error("validator penalty v2 genesis binding failed", "err", err)
			}
		}
	}
	adminMintStore := cfg.AdminMintStore
	if adminMintStore == nil && cfg.Store != nil {
		adminMintStore = cfg.Store
	}
	e := &Engine{
		cfg:                    cfg,
		chain:                  chain,
		pool:                   pool,
		log:                    log,
		votes:                  make(map[crypto.Hash32]map[string][]byte),
		votesByHeight:          make(map[uint64]map[string]voteSlot),
		voteCommittees:         make(map[uint64]finalityCommittee),
		candidateVotesByHeight: make(map[uint64]map[string]voteSlot),
		finalized:              make(map[uint64]bool),
		pendingVoteHeight:      make(map[crypto.Hash32]uint64),
		futureVotes:            make(map[futureVoteKey]FinalizeMsg),
		slashing:               newSlashingDetector(),
		baseFee:                core.InitialBaseFeePerByte,
		done:                   make(chan struct{}),
		newBlockCh:             make(chan *core.Block, 600),
		submittedBlockCh:       make(chan incomingBlockSubmission, 600),
		newVoteCh:              make(chan FinalizeMsg, 256),
		producedCh:             make(chan *core.Block, 64),
		tsPerValidator:         make(map[string]int),
		mintByKey:              make(map[string]*adminMintReq),
		store:                  cfg.Store,
		adminMintStore:         adminMintStore,
	}
	if collateralMigrationSetupErr != nil {
		e.halted.Store(true)
		e.startupErr = collateralMigrationSetupErr
		e.log.Error("stake collateral migration configuration invalid; consensus halted", "err", collateralMigrationSetupErr)
		return e
	}
	if cfg.RehearsalFinalityV2Height != 0 && cfg.MyKey != nil {
		e.halted.Store(true)
		e.startupErr = errors.New("rehearsal finality vote schedule cannot be used by a signer")
		return e
	}
	if err := e.validateAuthorityFork(); err != nil {
		e.halted.Store(true)
		e.startupErr = fmt.Errorf("validator authority fork: %w", err)
		e.log.Error("validator authority fork invalid; consensus halted", "err", err)
		return e
	}
	// Seed only a fresh registry. A restored snapshot is authoritative: adding
	// missing static fallback keys after restore would invent active validators
	// (notably the placeholder genesis key on a non-validator node) and turn
	// an authentic historical quorum certificate into an apparent shortfall.
	if cfg.Registry != nil && len(cfg.Validators) > 0 &&
		len(cfg.Registry.TakeSnapshot().Validators) == 0 {
		genesisStake := core.MinStakeNAPR * 10 // genesis validators credited 10× min
		cfg.Registry.InitFromGenesis(cfg.Validators, genesisStake)
	}
	if err := e.restoreFinalityCertificate(); err != nil {
		e.halted.Store(true)
		e.startupErr = errors.Join(e.startupErr, fmt.Errorf("restore finality certificate: %w", err))
		log.Warn("finality certificate not restored; finality remains fail-closed", "err", err)
	}
	if err := e.restoreFinalityVotes(); err != nil {
		e.halted.Store(true)
		e.startupErr = errors.Join(e.startupErr, fmt.Errorf("restore finality vote journal: %w", err))
		log.Warn("persisted finality votes could not be restored; consensus halted", "err", err)
	}
	if err := e.restoreLocalFinalityVote(); err != nil {
		e.halted.Store(true)
		e.startupErr = errors.Join(e.startupErr, fmt.Errorf("restore local finality vote: %w", err))
		log.Warn("local finality vote lacks canonical durable ancestry; consensus halted",
			"err", err)
	}
	// ── Staking pool initialisation ──────────────────────────────────────────
	if cfg.StakingPoolNAPR > 0 {
		e.stakingPoolInit = cfg.StakingPoolNAPR
		e.tailRewardNAPR = cfg.TailRewardNAPR
		if e.tailRewardNAPR == 0 {
			e.tailRewardNAPR = defaultTailRewardNAPR
		}
		// Try to restore persisted pool balance from LevelDB so restarts
		// do not re-initialize to the full 2 B.
		if cfg.Store != nil {
			if rem, found, err := cfg.Store.LoadStakingPoolRemaining(); err != nil {
				panic(fmt.Errorf("staking pool: cannot safely restore persisted balance: %w", err))
			} else if found {
				atomic.StoreInt64(&e.stakingPoolRemaining, checkedPoolBalance(rem))
				log.Info("staking pool: restored from store",
					"remaining_napro", rem,
					"remaining_apro", float64(rem)/1e8,
				)
			} else {
				// First boot with pool enabled — persist initial balance.
				if err := cfg.Store.StoreStakingPoolRemaining(cfg.StakingPoolNAPR); err != nil {
					panic(fmt.Errorf("staking pool: cannot persist initial balance: %w", err))
				}
				atomic.StoreInt64(&e.stakingPoolRemaining, initialPoolBalance)
				log.Info("staking pool: initialized",
					"total_napro", cfg.StakingPoolNAPR,
					"total_apro", float64(cfg.StakingPoolNAPR)/1e8,
				)
			}
		} else {
			atomic.StoreInt64(&e.stakingPoolRemaining, initialPoolBalance)
		}
	} else {
		// Pool disabled — -1 signals legacy mint behavior.
		atomic.StoreInt64(&e.stakingPoolRemaining, -1)
	}
	// Reconstruct the fee expected for the block after the current tip.  Without
	// this restart path every node would reset to the genesis fee and could
	// disagree with peers that stayed online.
	if chain != nil {
		if tip := chain.Tip(); tip != nil && tip.Header.Height > 0 {
			tipBaseFee := tip.Header.BaseFee
			if tipBaseFee == 0 {
				tipBaseFee = core.InitialBaseFeePerByte
			}
			e.baseFee = nextBaseFee(tipBaseFee, tip.Size())
		}
	}
	if pool != nil {
		pool.SetBaseFee(e.baseFee)
	}
	return e
}

// ─── Staking pool accessors ───────────────────────────────────────────────────

// StakingPoolRemaining returns the current pool balance in nAPRO.
// Returns math.MaxUint64 when the pool is disabled (legacy mint mode).
func (e *Engine) StakingPoolRemaining() uint64 {
	v := atomic.LoadInt64(&e.stakingPoolRemaining)
	if v < 0 {
		return math.MaxUint64
	}
	return uint64(v)
}

// StakingPoolInit returns the initial pool size in nAPRO (0 if disabled).
func (e *Engine) StakingPoolInit() uint64 { return e.stakingPoolInit }

// RewardMode returns "pool" when drawing from the pre-allocated staking pool,
// "tail_emission" when the pool is exhausted and rewards are minted, or
// "legacy_mint" when the pool feature is disabled entirely.
func (e *Engine) RewardMode() string {
	v := atomic.LoadInt64(&e.stakingPoolRemaining)
	switch {
	case v < 0:
		return "legacy_mint"
	case v == 0:
		return "tail_emission"
	default:
		return "pool"
	}
}

// CurrentBlockRewardNAPR returns the base reward for the next block.
// The authorized reward is a protocol amount, independent of the legacy
// staking-pool and tail-emission configuration.
func (e *Engine) CurrentBlockRewardNAPR() uint64 {
	height := e.chain.Height() + 1
	if activation := e.rewardAuthorizationActivationHeight(); activation > 0 &&
		height >= activation && !e.lpodActive(height) {
		if e.usesHistoricalMainnetReward(height) {
			return DefaultPoolBlockRewardNAPR
		}
		return blockRewardAtHeight(AuthorizedBlockRewardNAPR, height)
	}
	return e.blockRewardNAPRAt(height)
}

func (e *Engine) rewardAuthorizationActivationHeight() uint64 {
	if e.cfg.RewardAuthorizationActivationHeight > 0 {
		return e.cfg.RewardAuthorizationActivationHeight
	}
	return e.cfg.SecurityHardeningActivationHeight
}

func (e *Engine) blockRewardNAPRAt(height uint64) uint64 {
	base := e.cfg.BlockRewardNAPR
	if base == 0 {
		if e.stakingPoolInit > 0 {
			base = DefaultPoolBlockRewardNAPR
		} else {
			base = defaultBlockRewardNAPR
		}
	}
	if e.stakingPoolInit > 0 && atomic.LoadInt64(&e.stakingPoolRemaining) == 0 {
		return e.tailRewardNAPR
	}
	if e.stakingPoolInit > 0 {
		remaining := atomic.LoadInt64(&e.stakingPoolRemaining)
		if remaining > 0 && uint64(remaining) < base {
			return uint64(remaining)
		}
		return base
	}
	return blockRewardAtHeight(base, height)
}

// DecrementPool draws one block-reward from the staking pool.
// Must be called exactly once per accepted block (in OnBlockAccepted) so that
// the pool balance tracks the real chain state regardless of whether the block
// was produced locally or received from a peer.
// Safe to call concurrently; uses atomic CAS.  Does nothing when pool is disabled.
func (e *Engine) DecrementPool(height uint64) {
	if e.lpodActive(height) && e.store != nil {
		// The validator debit and LPoD credit already committed in the same
		// block batch. Refresh RAM only; never deduct the reward a second time.
		if c, err := e.store.LoadLPoDCheckpoint(); err == nil && c != nil && c.Allocation != nil {
			atomic.StoreInt64(&e.stakingPoolRemaining, checkedPoolBalance(c.Allocation.ValidatorRemaining))
		}
		return
	}
	if e.stakingPoolInit == 0 {
		return // pool disabled
	}
	if activation := e.rewardAuthorizationActivationHeight(); activation > 0 && height >= activation {
		return // legacy local pool accounting is not consensus state in the authorization era
	}
	baseReward := e.cfg.BlockRewardNAPR
	if baseReward == 0 {
		baseReward = DefaultPoolBlockRewardNAPR
	}
	amount := baseReward
	if amount == 0 {
		return
	}
	for {
		cur := atomic.LoadInt64(&e.stakingPoolRemaining)
		if cur <= 0 {
			return // already exhausted
		}
		deduct := amount
		if uint64(cur) < deduct {
			deduct = uint64(cur) // clamp to remaining
		}
		remaining := uint64(cur) - deduct
		next := checkedPoolBalance(remaining)
		if atomic.CompareAndSwapInt64(&e.stakingPoolRemaining, cur, next) {
			if e.store != nil {
				if err := e.store.StoreStakingPoolRemaining(remaining); err != nil {
					e.log.Warn("staking pool: failed to persist remaining", "height", height, "err", err)
				}
			}
			if next == 0 {
				e.log.Info("staking pool exhausted — tail emission now active",
					"height", height,
					"tail_reward_napro", e.tailRewardNAPR,
					"tail_reward_apro", float64(e.tailRewardNAPR)/1e8,
				)
			}
			return
		}
	}
}

// TimestampRejectedCount returns the total number of incoming P2P blocks rejected
// by the timejacking guard since this node started.  Safe to call from any goroutine.
func (e *Engine) TimestampRejectedCount() int64 {
	return atomic.LoadInt64(&e.timestampRejected)
}

// SetTxVerifier attaches a full cryptographic transaction verifier to the engine.
// Must be called before Run() in production deployments so that incoming P2P
// blocks are validated before being accepted into the chain.
// utxos must be the same UTXOSet passed to the verifier so it stays in sync.
func (e *Engine) SetTxVerifier(v *core.TxVerifier, utxos *core.UTXOSet) {
	e.txVerifier = v
	e.utxos = utxos
	if v != nil {
		v.SetSecurityHardeningActivationHeight(e.cfg.SecurityHardeningActivationHeight)
		v.SetLPoDBeneficiaryActivationHeight(e.cfg.LPoDBeneficiaryActivationHeight, e.cfg.LPoDBeneficiaryNetwork)
		v.SetLPoDRecoveryActivationHeight(e.cfg.LPoDRecoveryActivationHeight, e.cfg.LPoDBeneficiaryNetwork)
		v.SetWitnessActivationHeight(e.cfg.WitnessActivationHeight)
		v.SetStakedCollateralRingExclusionActivationHeight(e.cfg.StakedCollateralRingExclusionActivationHeight)
		dailyPositionHeight := e.cfg.LPoDDailyUpgradeHeight
		if dailyPositionHeight == 0 ||
			(e.cfg.LPoDValidatorDailyUpgradeHeight > 0 &&
				e.cfg.LPoDValidatorDailyUpgradeHeight < dailyPositionHeight) {
			dailyPositionHeight = e.cfg.LPoDValidatorDailyUpgradeHeight
		}
		v.SetLPoDDailyUpgradeHeight(dailyPositionHeight)
	}
}

// activeValidators returns the current active validator set.
// Reads from the Registry if available; falls back to the static genesis list.
func (e *Engine) activeValidators() []crypto.ValidatorPubKey {
	if e.cfg.Registry != nil {
		vs := e.cfg.Registry.GetActiveValidators()
		// An existing registry with no active members is not an invitation
		// to re-authorize static fallback keys (including exited validators).
		if len(vs) > 0 || len(e.cfg.Registry.TakeSnapshot().Validators) > 0 {
			return vs
		}
	}
	return e.cfg.Validators
}

// runOracleFetcher is a background goroutine that polls fetchOraclePrice() once
// per BlockTime and stores the result in cachedOraclePrice atomically.
// This decouples oracle HTTP latency from block production: produceBlock reads
// the cached value instantly instead of making a blocking HTTP call.
// Stops when stop is closed.
func (e *Engine) runOracleFetcher(stop <-chan struct{}) {
	// Fetch immediately on startup so the first produced block has a price.
	atomic.StoreUint64(&e.cachedOraclePrice, e.fetchOraclePrice())

	ticker := time.NewTicker(e.cfg.BlockTime)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			atomic.StoreUint64(&e.cachedOraclePrice, e.fetchOraclePrice())
		}
	}
}

// Run starts the consensus loop. Blocks until ctx is done.
func (e *Engine) Run(stop <-chan struct{}) {
	defer e.doneOnce.Do(func() { close(e.done) })
	ticker := time.NewTicker(e.cfg.BlockTime)
	defer ticker.Stop()

	// Start background oracle price fetcher so produceBlock never blocks on
	// oracle HTTP latency.  Only started when an oracle URL is configured.
	if e.cfg.OracleURL != "" {
		go e.runOracleFetcher(stop)
	}

	e.log.Info("consensus engine started",
		"validators", len(e.cfg.Validators),
		"block_time", e.cfg.BlockTime,
		"bft_threshold", e.cfg.BFTThreshold,
		"stop_producing_at_height", e.cfg.StopProducingAtHeight,
	)
	e.rebroadcastRestoredLocalVote()

	for {
		select {
		case <-stop:
			e.log.Info("consensus engine stopped")
			return

		case <-ticker.C:
			if err := e.tick(); err != nil {
				e.log.Warn("consensus tick error", "err", err)
			}

		case block := <-e.newBlockCh:
			if err := e.handleIncomingBlock(block); err != nil {
				e.log.Warn("incoming block rejected", "height", block.Header.Height, "err", err)
			}

		case submission := <-e.submittedBlockCh:
			err := e.handleIncomingBlock(submission.block)
			if err != nil {
				e.log.Warn("incoming block rejected", "height", submission.block.Header.Height, "err", err)
			}
			submission.result <- err

		case vote := <-e.newVoteCh:
			if err := e.handleVote(vote); err != nil {
				e.log.Warn("vote rejected", "height", vote.Height, "err", err)
			}
		}
	}
}

// SubmitVote applies backpressure instead of dropping an authenticated peer
// vote when the shared engine queue is full. It returns false only after the
// consensus loop has stopped.
func (e *Engine) SubmitVote(vote FinalizeMsg) bool {
	select {
	case e.newVoteCh <- vote:
		return true
	case <-e.done:
		return false
	}
}

func (e *Engine) rebroadcastRestoredLocalVote() {
	if e.cfg.OnVoteCast == nil {
		return
	}
	e.mu.Lock()
	if e.latestLocalVote == nil || e.finalized[e.latestLocalVote.Height] {
		e.mu.Unlock()
		return
	}
	vote := cloneFinalizeMsg(*e.latestLocalVote)
	tip := e.chain.Tip()
	e.mu.Unlock()
	if tip == nil || tip.Header.Height < vote.Height || tip.Header.Height-vote.Height >= 256 {
		return
	}
	// Re-emit the exact persisted signature. Never sign again for a historical
	// height; the ancestry check ran when the vote was restored.
	e.cfg.OnVoteCast(vote)
}

// tick is called once per block slot.
func (e *Engine) tick() error {
	e.productionMu.Lock()
	defer e.productionMu.Unlock()
	// Never draft a different proposal after an error following reservation.
	proposalReserved, canonicalCommitted := false, false
	defer func() {
		if proposalReserved && !canonicalCommitted {
			e.halted.Store(true)
		}
	}()

	if e.halted.Load() {
		return fmt.Errorf("consensus engine halted after persistent rollback failure")
	}
	tip := e.chain.Tip()
	if tip == nil {
		return fmt.Errorf("no genesis block")
	}

	nextHeight := tip.Header.Height + 1
	nextRound := tip.Header.Round + 1
	if e.cfg.StopProducingAtHeight > 0 && nextHeight >= e.cfg.StopProducingAtHeight {
		if !e.barrierLogged {
			e.log.Warn("block production paused by configured height barrier",
				"next_height", nextHeight,
				"stop_producing_at_height", e.cfg.StopProducingAtHeight)
			e.barrierLogged = true
		}
		return nil
	}

	// Check if it's our turn to propose
	if e.cfg.Registry != nil {
		e.cfg.Registry.SetSignatureAdmissionHeight(nextHeight)
	}
	proposer := e.proposerAt(nextRound)
	if e.cfg.MyKey == nil || !proposer.Equals(e.localIdentity(nextHeight)) ||
		!e.authority(proposer, nextHeight).Equals(e.cfg.MyKey.Public()) {
		return nil // not our slot
	}
	if err := e.checkAuthorityParent(core.BlockHeader{Height: nextHeight, PrevHash: tip.Hash()}); err != nil {
		e.halted.Store(true)
		return err
	}

	e.log.Info("producing block", "height", nextHeight, "round", nextRound)
	block, err := e.buildUnsignedBlock(nextHeight, uint64(nextRound), tip)
	if err != nil {
		return fmt.Errorf("produce block: %w", err)
	}

	// Sanity-check the block we just produced against the same coinbase policy
	// that peer blocks must satisfy.  Should always pass for engine-produced
	// blocks; a failure here indicates a bug in produceBlock itself.
	if err := e.validateCoinbasePolicy(block); err != nil {
		return fmt.Errorf("self-produced block %d failed coinbase policy (bug in produceBlock): %w",
			block.Header.Height, err)
	}
	if err := e.validateBlockEconomics(block); err != nil {
		return fmt.Errorf("self-produced block %d failed fee policy: %w",
			block.Header.Height, err)
	}
	if err := e.validateRingCTV4Activation(block); err != nil {
		return fmt.Errorf("self-produced block %d failed RingCT activation policy: %w",
			block.Header.Height, err)
	}

	// Fast pre-check: detect invalid stake txs (bad sig, missing UTXO, duplicate
	// burn UTXO, below-minimum, etc.) before touching any state.  If validation
	// fails, evict ALL stake txs from this block so the next produced block does
	// not re-select them and cause an infinite production failure.
	if e.cfg.Registry != nil {
		if err := e.cfg.Registry.ValidateBlockStakeTxs(block.Txs, block.Header.Height); err != nil {
			e.log.Warn("self-produced block contains invalid stake tx(s); evicting all stake txs from mempool",
				"height", block.Header.Height, "err", err)
			for _, tx := range block.Txs {
				if tx.IsStake() {
					e.pool.Remove(tx.Hash())
				}
			}
			return fmt.Errorf("self-produced block %d: invalid stake tx (all stake txs evicted): %w",
				block.Header.Height, err)
		}
	}

	// Peer-received blocks pass these same block-wide checks before any UTXO,
	// stake, or chain state is mutated. Self-produced blocks must not bypass
	// them: per-transaction screening cannot detect collisions between outputs
	// in different transactions or keys already present in retained history.
	if err := e.validateSelfProducedBlock(block); err != nil {
		return fmt.Errorf("self-produced block %d failed block verification: %w",
			block.Header.Height, err)
	}

	var preparedAVM *avm.PreparedBlock
	for {
		preparedAVM, err = e.prepareAVMBlock(block)
		if err == nil {
			break
		}
		var txErr *avm.TransactionError
		if !errors.As(err, &txErr) || txErr.Index < 0 || txErr.Index >= len(block.Txs) {
			return fmt.Errorf("self-produced block %d AVM execution failed: %w", block.Header.Height, err)
		}
		if !txErr.Deterministic {
			return fmt.Errorf("self-produced block %d AVM transaction could not be safely classified for eviction: %w",
				block.Header.Height, err)
		}
		failedTx := block.Txs[txErr.Index]
		hash := failedTx.Hash()
		if !failedTx.IsAVM() {
			return fmt.Errorf("self-produced block %d AVM error points to non-AVM tx[%d]: %w",
				block.Header.Height, txErr.Index, err)
		}
		if _, pending := e.pool.Get(hash); !pending {
			return fmt.Errorf("self-produced block %d protocol AVM tx[%d] failed execution: %w",
				block.Header.Height, txErr.Index, err)
		}
		e.log.Warn("produceBlock: removing only AVM transaction that fails against earlier same-block state",
			"height", block.Header.Height, "index", txErr.Index, "hash", hash, "err", err)
		e.pool.Remove(hash)
		block.Txs = append(block.Txs[:txErr.Index], block.Txs[txErr.Index+1:]...)
		block.Header.MerkleRoot = core.MerkleRoot(block.Txs)
		if block.Header.Version == core.WitnessHeaderVersion {
			block.Header.WitnessRoot = core.WitnessRootV1(block.Txs)
		}
		if err := e.validateCoinbasePolicy(block); err != nil {
			return fmt.Errorf("self-produced block %d after AVM filtering failed coinbase policy: %w",
				block.Header.Height, err)
		}
		if err := e.validateBlockEconomics(block); err != nil {
			return fmt.Errorf("self-produced block %d after AVM filtering failed fee policy: %w",
				block.Header.Height, err)
		}
		if err := e.validateRingCTV4Activation(block); err != nil {
			return fmt.Errorf("self-produced block %d after AVM filtering failed RingCT policy: %w",
				block.Header.Height, err)
		}
		if err := e.validateSelfProducedBlock(block); err != nil {
			return fmt.Errorf("self-produced block %d after AVM filtering failed block verification: %w",
				block.Header.Height, err)
		}
	}

	// All deterministic preflight and AVM execution have succeeded. Fsync the
	// signing fence BEFORE using the private key, never after a signature escapes.
	if e.cfg.Store != nil {
		genesis := e.chain.Genesis()
		if genesis == nil {
			return fmt.Errorf("local proposal: canonical genesis missing")
		}
		if err := e.cfg.Store.ReserveLocalProposal(genesis.Hash(), block.Header, e.cfg.MyKey.Public()); err != nil {
			e.halted.Store(true)
			return fmt.Errorf("reserve local proposal: %w", err)
		}
	} else if e.cfg.RequireDurableProposalSigning {
		e.halted.Store(true)
		return fmt.Errorf("local proposal: durable signing store is required")
	}
	proposalReserved = true
	if err := block.Header.Sign(e.cfg.MyKey.PrivKey()); err != nil {
		return fmt.Errorf("sign validated local proposal: %w", err)
	}

	// Apply UTXO outputs BEFORE stake application and chain insertion.
	if e.utxos != nil {
		if err := e.utxos.ApplyBlock(block); err != nil {
			return fmt.Errorf("utxo apply failed for self-produced block: %w", err)
		}
	}

	// Atomically apply stake txs (registry + UTXO staking) BEFORE AddBlock so
	// that any application failure prevents chain insertion — no post-insertion
	// error swallowing.  ApplyBlockStakeTxs holds r.mu for the whole batch so
	// a concurrent oracle UpdateMinStake cannot change effectiveMin mid-apply.
	var stakeRollback func()
	if e.cfg.Registry != nil {
		var applyErr error
		stakeRollback, applyErr = e.cfg.Registry.ApplyBlockStakeTxs(block.Txs, block.Header.Height)
		if applyErr != nil {
			// Rollback UTXO outputs; stake registry was not mutated on error.
			if e.utxos != nil {
				if rbErr := e.utxos.RollbackBlock(block); rbErr != nil {
					e.log.Error("UTXO rollback failed after ApplyBlockStakeTxs error (self-produced)",
						"height", block.Header.Height, "err", rbErr)
					e.halted.Store(true)
					return fmt.Errorf("fatal persistent UTXO rollback failure at self-produced block %d: %w",
						block.Header.Height, rbErr)
				}
			}
			// Evict the offending stake txs so they are not re-selected.
			for _, tx := range block.Txs {
				if tx.IsStake() {
					e.pool.Remove(tx.Hash())
				}
			}
			return fmt.Errorf("self-produced block %d: stake apply failed (txs evicted): %w",
				block.Header.Height, applyErr)
		}
	}

	// Add to canonical chain.  On failure, rollback BOTH UTXO outputs and stake state.
	if err := e.chain.AddBlock(block); err != nil {
		var rollbackErr error
		if e.utxos != nil {
			if rbErr := e.utxos.RollbackBlock(block); rbErr != nil {
				rollbackErr = rbErr
				e.log.Error("UTXO rollback failed after chain.AddBlock error (self-produced)",
					"height", block.Header.Height,
					"chain_err", err, "rollback_err", rbErr)
			}
		}
		if stakeRollback != nil {
			stakeRollback()
		}
		if rollbackErr != nil {
			e.halted.Store(true)
			return fmt.Errorf("fatal persistent UTXO rollback failure at self-produced block %d: %w",
				block.Header.Height, rollbackErr)
		}
		return fmt.Errorf("add produced block: %w", err)
	}

	// Persist the just-added block and prepared AVM state before exposing any
	// commit side effects. This callback is shared with incoming P2P blocks.
	if e.cfg.OnCanonicalBlock != nil {
		if err := e.cfg.OnCanonicalBlock(block, preparedAVM); err != nil {
			persistErr := fmt.Errorf("persist canonical block %d: %w", block.Header.Height, err)
			return e.failCanonicalPersistence(block, stakeRollback, persistErr)
		}
	} else {
		persistErr := fmt.Errorf("persist canonical block %d: OnCanonicalBlock is required", block.Header.Height)
		return e.failCanonicalPersistence(block, stakeRollback, persistErr)
	}
	canonicalCommitted = true
	if ev := e.slashing.RecordAcceptedBlock(
		block.Header.Height, block.Header.Round, block.Header.PrevHash,
		block.Header.ValidatorPub, block.Hash(), block.Header.Signature,
	); ev != nil {
		e.halted.Store(true)
		return fmt.Errorf("fatal slashing detector conflict after canonical persistence: %s", ev.String())
	}

	// Notify local-producer listeners after the canonical durability boundary.
	// A failure leaves the durable admin-mint records prepared and stops this
	// engine: continuing would advance an in-memory-only chain.
	//
	// Deprecated for persistence: use OnCanonicalBlock.
	if e.cfg.OnBlockProduced != nil {
		if err := e.cfg.OnBlockProduced(block); err != nil {
			persistErr := fmt.Errorf("persist produced block %d: %w", block.Header.Height, err)
			e.resolveAdminMintsPersistenceFailed(persistErr)
			e.halted.Store(true)
			return persistErr
		}
	}

	// Advance the fee state for locally produced blocks exactly as for peer
	// blocks.  Omitting this transition makes a consecutive local proposal
	// reuse the previous fee and diverge from validating peers.
	blockBaseFee := block.Header.BaseFee
	if blockBaseFee == 0 {
		blockBaseFee = e.expectedBaseFeeAt(block.Header.Height)
	}
	newFee := nextBaseFee(blockBaseFee, block.Size())
	e.mu.Lock()
	e.baseFee = newFee
	e.mu.Unlock()
	// Remove included txs before applying the new fee so they are not counted
	// as underpriced evictions after they have already been mined.
	e.pool.RemoveBlock(block)
	e.pool.SetBaseFee(newFee)

	// Stake changes were already applied above.
	if e.cfg.Registry != nil {
		e.cfg.Registry.SetSignatureAdmissionHeight(block.Header.Height + 1)
	}
	if e.cfg.Registry != nil && block.Header.Height%core.EpochLength == 0 {
		newSet := e.cfg.Registry.UpdateEpoch(block.Header.Height)
		e.log.Info("epoch updated (self-produced)",
			"height", block.Header.Height,
			"epoch", block.Header.Height/core.EpochLength,
			"active_validators", len(newSet),
		)
	}

	// Notify any block-source-agnostic listeners (e.g. periodic snapshotting).
	if e.cfg.OnBlockAccepted != nil {
		e.cfg.OnBlockAccepted(block)
	}
	// Votes may race a locally proposed block just as they may race a peer
	// block. Replay only after the local canonical durability boundary.
	e.replayFutureVotes(block)

	// The proposal identity was durably prepared before AddBlock.  Run block
	// persistence callbacks before publishing the completed mint outcome so a
	// successful response is never emitted ahead of the configured chain
	// durability boundary.
	e.resolveAdminMintsCommitted(block.Header.Height)

	// Broadcast to P2P
	select {
	case e.producedCh <- block:
	default:
		e.log.Warn("produced block channel full")
	}

	// Cast our own finalization vote
	if err := e.castVote(block); err != nil {
		e.log.Warn("failed to cast own vote", "err", err)
	}

	return nil
}

// DefaultBlockRewardNAPR is the legacy fallback used only when neither an
// explicit block reward nor staking-pool economics are configured.
const DefaultBlockRewardNAPR uint64 = 500_000_000

// AuthorizedBlockRewardNAPR preserves the observed 0.1 APRO legacy era so
// already-signed blocks remain verifiable. It is not the approved forward
// staking-pool reward: LPoD activation switches to the configured 3 APRO
// pool reward (and later the 1 APRO tail reward).
// Historical authorized mainnet blocks before the cutover paid 3 APRO
// without tips; transaction tips were added only under the later policy.
const AuthorizedBlockRewardNAPR uint64 = 10_000_000

// The accepted mainnet reward history did not switch from the pool-phase
// 3 APRO amount to 0.1 APRO at reward-authorization activation. These fixed
// boundaries are bound to the canonical genesis so they cannot change
// consensus on another network using similar heights.
const (
	mainnetRewardAuthorizationHeight uint64 = 1_750_000
	mainnetRewardCutoverHeight       uint64 = 2_394_572
)

var mainnetRewardGenesisHash = crypto.Hash32{
	0xc8, 0xfd, 0xe8, 0x6c, 0x17, 0x64, 0xa5, 0x60,
	0x3e, 0xab, 0xd6, 0xd9, 0xc5, 0x6c, 0x9e, 0x47,
	0xb4, 0xcf, 0x06, 0xd8, 0x8d, 0x29, 0x9a, 0x55,
	0x66, 0x56, 0x94, 0x47, 0x3e, 0x2c, 0x51, 0x2f,
}

func historicalMainnetReward(genesisHash crypto.Hash32, activation, height uint64) bool {
	return genesisHash == mainnetRewardGenesisHash &&
		activation == mainnetRewardAuthorizationHeight &&
		height >= mainnetRewardAuthorizationHeight && height < mainnetRewardCutoverHeight
}

func (e *Engine) usesHistoricalMainnetReward(height uint64) bool {
	if e.cfg.RewardAuthorizationActivationHeight != mainnetRewardAuthorizationHeight ||
		height < mainnetRewardAuthorizationHeight || height >= mainnetRewardCutoverHeight {
		return false
	}
	genesis := e.chain.Genesis()
	return genesis != nil &&
		historicalMainnetReward(genesis.Hash(), e.cfg.RewardAuthorizationActivationHeight, height)
}

// HalvingIntervalBlocks is the number of blocks between each block-reward
// halving event. At a 3-second target interval, 21,024,000 blocks is about
// two years.
const HalvingIntervalBlocks uint64 = 21_024_000

// defaultBlockRewardNAPR is an unexported alias kept for backward-compat
// within this package.  External code should use DefaultBlockRewardNAPR.
const defaultBlockRewardNAPR = DefaultBlockRewardNAPR

// blockRewardAtHeight returns the coinbase reward in nAPRO for a block at the
// given height, applying halvings per HalvingIntervalBlocks.
// Era 0: base; era 1: base/2; era 2: base/4; …
// The reward is halved at most 63 times (era ≥ 64 pays 0 to avoid overflow).
func blockRewardAtHeight(base uint64, height uint64) uint64 {
	era := height / HalvingIntervalBlocks
	if era >= 64 {
		return 0
	}
	return base >> era
}

// EIP-1559–style dynamic base fee constants.
const (
	// targetBlockSizeBytes is the ideal block size (50% of practical max).
	// With up to 500 txs at ~2 000 bytes each the max is ~1 MB; target = 500 KB.
	targetBlockSizeBytes = 500_000

	// baseFeeMaxChangePct is the maximum ±change per block (12.5%, same as EIP-1559).
	// At exactly 2× target the base fee rises by 12.5%; at 0 bytes it falls by 12.5%.
	baseFeeMaxChangePct = 0.125
)

// nextBaseFee computes the base fee for the next block using EIP-1559 adjustment.
// blockSizeBytes is the total byte size of all transactions in the current block.
// The fee rises when blockSizeBytes > targetBlockSizeBytes and falls otherwise,
// capped at ±12.5% per block, and never below core.MinBaseFeePerByte.
func nextBaseFee(current uint64, blockSizeBytes int) uint64 {
	if current == 0 {
		current = core.InitialBaseFeePerByte
	}
	// delta = current × (blockSize - target) / target × maxChangePct
	// Simplified: delta = current × fillRatio × maxChangePct
	// where fillRatio = (blockSize - target) / target  (can be negative)
	diff := float64(blockSizeBytes) - float64(targetBlockSizeBytes)
	delta := float64(current) * (diff / float64(targetBlockSizeBytes)) * baseFeeMaxChangePct
	next := int64(current) + int64(math.Round(delta))
	if next < int64(core.MinBaseFeePerByte) {
		next = int64(core.MinBaseFeePerByte)
	}
	return uint64(next)
}

// blockFeeStats computes historical fee economics: only the protocol base fee
// and signed intentional burns are destroyed. Keep this wrapper for callers
// that need the pre-AVM-gas-burn policy.
func blockFeeStats(txs []core.Transaction, baseFee uint64) (burned, tipTotal uint64) {
	return blockFeeStatsWithAVMGasBurn(txs, baseFee, false)
}

// blockFeeStatsWithAVMGasBurn classifies mandatory AVM gas as burned only when
// the coordinated AVMGasBurnActivationHeight rule is active. The required gas
// fee is already part of tx.Fee and the balance commitment; it must be
// subtracted from the priority-tip basis as well as included in the burn total.
func blockFeeStatsWithAVMGasBurn(txs []core.Transaction, baseFee uint64, burnAVMGas bool) (burned, tipTotal uint64) {
	for _, tx := range txs {
		if tx.IsCoinbase() || tx.IsStake() {
			continue
		}
		minFee := tx.MinFeeAt(baseFee)
		// Invalid underpriced transactions cannot enter a validated block, but
		// retain a bounded result for callers inspecting historical data.
		burnForTx := minFee
		if tx.Fee < minFee {
			burnForTx = tx.Fee
		}
		requiredFee := minFee
		if intentionalBurn, isBurn := tx.BurnAmount(); isBurn {
			if burnForTx > ^uint64(0)-intentionalBurn ||
				requiredFee > ^uint64(0)-intentionalBurn {
				return ^uint64(0), 0
			}
			burnForTx += intentionalBurn
			requiredFee += intentionalBurn
		}
		if burnAVMGas && tx.IsAVM() {
			gasFee, err := core.AVMGasFee(tx.AVM.GasLimit)
			if err != nil ||
				burnForTx > ^uint64(0)-gasFee ||
				requiredFee > ^uint64(0)-gasFee {
				return ^uint64(0), 0
			}
			burnForTx += gasFee
			requiredFee += gasFee
		}
		if tx.Fee > requiredFee {
			tipTotal += tx.Fee - requiredFee
		}
		if burned > ^uint64(0)-burnForTx {
			return ^uint64(0), tipTotal
		}
		burned += burnForTx
	}
	return
}

// blockFeeStatsAtHeight is the common producer, validator, and accounting
// policy selector. A zero activation keeps the deployed historical economics.
func (e *Engine) blockFeeStatsAtHeight(txs []core.Transaction, baseFee, height uint64) (burned, tips uint64) {
	burnAVMGas := e.cfg.AVMGasBurnActivationHeight > 0 &&
		height >= e.cfg.AVMGasBurnActivationHeight
	return blockFeeStatsWithAVMGasBurn(txs, baseFee, burnAVMGas)
}

// expectedAuthorizedRewardAmount is the exact amount an activated on-chain
// reward authorization must mint. It uses only immutable protocol constants and
// block data, so every validator derives the same value across restarts.
func (e *Engine) expectedAuthorizedRewardAmount(block *core.Block) (uint64, error) {
	return e.authorizedRewardAmount(block.Header.Height, block.Txs)
}

// authorizedRewardAmount is shared by block production and incoming-block
// validation so both sides apply height-activated fee accounting identically.
func (e *Engine) authorizedRewardAmount(height uint64, txs []core.Transaction) (uint64, error) {
	if e.usesHistoricalMainnetReward(height) {
		return DefaultPoolBlockRewardNAPR, nil // legacy 3 APRO excluded all fees, including AVM gas
	}
	base := blockRewardAtHeight(AuthorizedBlockRewardNAPR, height)
	_, tips := e.blockFeeStatsAtHeight(txs, e.expectedBaseFeeAt(height), height)
	if base > ^uint64(0)-tips {
		return 0, fmt.Errorf("authorized block reward plus tips overflows uint64")
	}
	return base + tips, nil
}

// oraclePriceScale is the fixed-point scale factor for the OraclePrice field.
// OraclePrice = price_usd × oraclePriceScale  (i.e. 9 decimal places).
const oraclePriceScale float64 = 1_000_000_000

type producerOraclePriceSelection struct {
	price     uint64
	quote     uint64
	reference uint64
	adjusted  bool
}

// oracleErrorThreshold is the number of consecutive oracle fetch failures after
// which fetchOraclePrice escalates its log message from Warn to Error.  An Error
// is visible in structured-log pipelines that feed the Telegram admin channel,
// whereas a Warn may be silently filtered.
const oracleErrorThreshold int64 = 10

// oraclePriceResponse is the minimal subset of the oracle API JSON we need.
type oraclePriceResponse struct {
	PriceUSD float64 `json:"price_usd"`
}

// fetchOraclePrice calls cfg.OracleURL and returns the embedded fixed-point price.
// Returns 0 if OracleURL is empty, the request fails, or the price is zero/negative.
//
// Failure escalation: on each consecutive failure the internal oracleConsecFails
// counter is incremented atomically.  Once the counter exceeds oracleErrorThreshold
// the log level escalates from Warn to Error so the message is visible in
// structured-log pipelines that feed the Telegram admin notification channel.
// The counter is reset to 0 on any successful fetch.
func (e *Engine) fetchOraclePrice() uint64 {
	if e.cfg.OracleURL == "" {
		return 0
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(e.cfg.OracleURL)
	if err != nil {
		fails := atomic.AddInt64(&e.oracleConsecFails, 1)
		if fails > oracleErrorThreshold {
			e.log.Error("oracle price fetch failed (consecutive failures exceed threshold — check oracle_url in node.yaml)",
				"url", e.cfg.OracleURL, "err", err, "consecutive_failures", fails)
		} else {
			e.log.Warn("oracle price fetch failed", "url", e.cfg.OracleURL, "err", err, "consecutive_failures", fails)
		}
		return 0
	}
	defer checkedio.LogClose(e.log, resp.Body, "oracle response body")
	var p oraclePriceResponse
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		fails := atomic.AddInt64(&e.oracleConsecFails, 1)
		if fails > oracleErrorThreshold {
			e.log.Error("oracle price decode failed (consecutive failures exceed threshold — check oracle_url in node.yaml)",
				"err", err, "consecutive_failures", fails)
		} else {
			e.log.Warn("oracle price decode failed", "err", err, "consecutive_failures", fails)
		}
		return 0
	}
	if p.PriceUSD <= 0 {
		return 0
	}
	// Successful fetch: reset consecutive-failure counter.
	atomic.StoreInt64(&e.oracleConsecFails, 0)
	return uint64(math.Round(p.PriceUSD * oraclePriceScale))
}

// selectProducerOraclePrice keeps locally produced blocks inside the same
// deterministic parent-price window that incoming blocks enforce. A missing
// quote falls back to the committed reference price; an out-of-window quote is
// bounded to the exact 5% limit. Before hardening activation, preserve the
// historical raw-feed behavior.
func (e *Engine) selectProducerOraclePrice(height uint64, parent *core.Block) (producerOraclePriceSelection, error) {
	quote := atomic.LoadUint64(&e.cachedOraclePrice)
	selection := producerOraclePriceSelection{price: quote, quote: quote}
	if e.cfg.SecurityHardeningActivationHeight == 0 ||
		height < e.cfg.SecurityHardeningActivationHeight {
		return selection, nil
	}

	parentIsPinnedGap := e.isPinnedMainnetOraclePriceGap(parent)
	var previous *core.Block
	if parentIsPinnedGap && parent != nil {
		previous = e.chain.GetByHash(parent.Header.PrevHash)
	}
	reference, err := hardenedOracleReferencePrice(parent, previous, parentIsPinnedGap)
	if err != nil {
		return producerOraclePriceSelection{}, err
	}
	selection.reference = reference

	// Once hardening is active, never emit a zero price when the parent chain
	// provides a valid deterministic reference.
	if quote == 0 {
		selection.price = reference
		selection.adjusted = true
		return selection, nil
	}

	maxDeviation := reference / 20
	if quote > reference && quote-reference > maxDeviation {
		// This addition cannot overflow: quote > reference+maxDeviation and
		// quote is itself a uint64.
		selection.price = reference + maxDeviation
		selection.adjusted = true
	} else if quote < reference && reference-quote > maxDeviation {
		selection.price = reference - maxDeviation
		selection.adjusted = true
	}
	return selection, nil
}

// checkOraclePriceDeviation applies the legacy local-feed check before the
// hardening fork. After activation, the parent block's committed price is the
// reference so validators cannot disagree based on HTTP reachability or timing.
func (e *Engine) checkOraclePriceDeviation(block *core.Block) error {
	if block == nil {
		return errors.New("nil block for oracle price check")
	}
	blockPrice := block.Header.OraclePrice
	hardeningActive := e.cfg.SecurityHardeningActivationHeight > 0 &&
		block.Header.Height >= e.cfg.SecurityHardeningActivationHeight
	if hardeningActive {
		if blockPrice == 0 {
			if e.isPinnedMainnetOraclePriceGap(block) {
				return nil
			}
			return fmt.Errorf("oracle price is missing after hardening activation")
		}
		parent := e.chain.GetByHash(block.Header.PrevHash)
		if parent == nil {
			return fmt.Errorf("parent block unavailable for deterministic oracle price check")
		}
		parentIsPinnedGap := e.isPinnedMainnetOraclePriceGap(parent)
		var previous *core.Block
		if parentIsPinnedGap {
			previous = e.chain.GetByHash(parent.Header.PrevHash)
		}
		referencePrice, err := hardenedOracleReferencePrice(parent, previous, parentIsPinnedGap)
		if err != nil {
			return err
		}
		difference := blockPrice - referencePrice
		if blockPrice < referencePrice {
			difference = referencePrice - blockPrice
		}
		// Strictly greater than 5% is rejected. Integer division avoids
		// floating-point consensus decisions and overflow-prone multiplication.
		if difference > referencePrice/20 {
			return fmt.Errorf(
				"oracle price deviation exceeds fixed 5%% limit: block=%d parent=%d",
				blockPrice, referencePrice,
			)
		}
		return nil
	}

	if e.cfg.OracleURL == "" || e.cfg.OracleMaxDeviation <= 0 || blockPrice == 0 {
		return nil
	}
	referencePrice := e.fetchOraclePrice()
	if referencePrice == 0 {
		return nil // legacy rule: unavailable external feed cannot be checked
	}
	deviation := math.Abs(float64(blockPrice)-float64(referencePrice)) / float64(referencePrice)
	if deviation > e.cfg.OracleMaxDeviation {
		return fmt.Errorf(
			"oracle price deviation too large: block=%d reference=%d deviation=%.2f%% (max %.2f%%)",
			blockPrice, referencePrice,
			deviation*100, e.cfg.OracleMaxDeviation*100,
		)
	}
	return nil
}

// This one already-canonical Mainnet block has no embedded oracle price even
// though it is above the hardening activation height. Pin the exception to the
// exact genesis, block and parent; never treat a network-wide height exception
// as permission to accept arbitrary zero-price blocks.
const (
	canonicalMainnetGenesisHeaderHashHex = "c8fde86c1764a5603eabd6d9c56c9e47b4cf06d88d299a55665694473e2c512f"
	mainnetOraclePriceGapHeight          = uint64(4100597)
	mainnetOraclePriceGapBlockHashHex    = "46cc6fc699b53fefb9785df38114dd44b80294df83ecf9cf21dfc62372efd82c"
	mainnetOraclePriceGapParentHashHex   = "0c97d3d494e2451e5787e4cac20366054aa0e463906feccfd59df045586c5e78"
)

func (e *Engine) isPinnedMainnetOraclePriceGap(block *core.Block) bool {
	if e == nil || e.chain == nil || block == nil {
		return false
	}
	genesis := e.chain.GetByHeight(0)
	if genesis == nil {
		return false
	}
	return isPinnedMainnetOraclePriceGap(
		fmt.Sprintf("%x", genesis.Hash()),
		block.Header.Height,
		fmt.Sprintf("%x", block.Hash()),
		fmt.Sprintf("%x", block.Header.PrevHash),
		block.Header.OraclePrice,
	)
}

func isPinnedMainnetOraclePriceGap(
	genesisHash string,
	height uint64,
	blockHash string,
	parentHash string,
	oraclePrice uint64,
) bool {
	return genesisHash == canonicalMainnetGenesisHeaderHashHex &&
		height == mainnetOraclePriceGapHeight &&
		blockHash == mainnetOraclePriceGapBlockHashHex &&
		parentHash == mainnetOraclePriceGapParentHashHex &&
		oraclePrice == 0
}

func hardenedOracleReferencePrice(parent, previous *core.Block, parentIsPinnedGap bool) (uint64, error) {
	if parent == nil {
		return 0, fmt.Errorf("parent block unavailable for deterministic oracle price check")
	}
	if parent.Header.OraclePrice != 0 {
		return parent.Header.OraclePrice, nil
	}
	if !parentIsPinnedGap || previous == nil ||
		previous.Header.Height+1 != parent.Header.Height ||
		previous.Header.OraclePrice == 0 {
		return 0, fmt.Errorf("parent oracle price is missing at hardening activation")
	}
	// The exact approved gap block is skipped; its immediate child compares
	// against the last committed nonzero price, preserving the 5% rule.
	return previous.Header.OraclePrice, nil
}

// maxCoinbasesPerBlock is the hard limit on zero-input (coinbase) transactions
// per block: 1 engine reward + up to 10 privileged admin mints.
const maxCoinbasesPerBlock = 11

// validateCoinbasePolicy checks coinbase rules for every accepted block:
//
//  1. At most maxCoinbasesPerBlock coinbase transactions.
//  2. All coinbase transactions must form a contiguous prefix (appear before
//     any non-coinbase transaction).
//
// The reward amount cannot be checked under this legacy policy because the
// Pedersen-committed output amount is hidden.  This function exists only for
// canonical replay below RewardAuthorizationActivationHeight.  It is not an
// authorization boundary: a malicious proposer can construct a structurally
// valid arbitrary-supply coinbase directly.  New local legacy-mint creation is
// disabled; coordinated activation of the signed reward policy is what closes
// acceptance at consensus.
//
// Stake transactions (TxVersionStake) have zero inputs but are NOT coinbases —
// they do not create supply and are exempt from this policy.
func validateCoinbasePolicy(block *core.Block) error {
	count := 0
	seenNonCoinbase := false
	for i, tx := range block.Txs {
		if tx.IsCoinbase() && !tx.IsStake() {
			count++
			if seenNonCoinbase {
				return fmt.Errorf("coinbase tx at index %d appears after a non-coinbase tx "+
					"(all coinbases must form a block prefix)", i)
			}
		} else {
			seenNonCoinbase = true
		}
	}
	if count > maxCoinbasesPerBlock {
		return fmt.Errorf("block contains %d coinbase transactions (maximum %d)",
			count, maxCoinbasesPerBlock)
	}
	return nil
}

// validateCoinbasePolicy applies two reward-authorization eras:
//   - structural coinbase rules before reward authorization activation;
//   - exactly one consensus-priced, proposer-signed validator reward once the
//     on-chain authorization protocol is activated.
//
// RingCT activation is deliberately not consulted here: it governs transfer
// proofs and fee rules, not whether the configured validator reward exists.
func (e *Engine) validateCoinbasePolicy(block *core.Block) error {
	if e.lpodActive(block.Header.Height) {
		return e.validateLPoD(block)
	}
	if err := validateCoinbasePolicy(block); err != nil {
		return err
	}

	var coinbases []*core.Transaction
	for i := range block.Txs {
		tx := &block.Txs[i]
		if tx.IsCoinbase() && !tx.IsStake() {
			coinbases = append(coinbases, tx)
		}
	}

	rewardActivation := e.rewardAuthorizationActivationHeight()
	if rewardActivation > 0 && block.Header.Height >= rewardActivation {
		expectedAmount, err := e.expectedAuthorizedRewardAmount(block)
		if err != nil {
			return err
		}
		if expectedAmount == 0 {
			if len(coinbases) != 0 {
				return fmt.Errorf("validator reward era has ended, got %d coinbase transaction(s)",
					len(coinbases))
			}
			return nil
		}
		if len(coinbases) != 1 {
			return fmt.Errorf("authorized reward block must contain exactly one coinbase transaction, got %d",
				len(coinbases))
		}
		auth, err := core.ValidateAuthorizedRewardTx(
			coinbases[0],
			block.Header.Height,
			block.Header.PrevHash,
			block.Header.ValidatorPub,
		)
		if err != nil {
			return fmt.Errorf("invalid validator reward authorization: %w", err)
		}
		if auth.Amount != expectedAmount {
			return fmt.Errorf("authorized reward amount %d does not match consensus amount %d",
				auth.Amount, expectedAmount)
		}
		return nil
	}

	return nil
}

func (e *Engine) validateBlockEconomics(block *core.Block) error {
	activation := e.cfg.RingCTV4ActivationHeight
	if activation > 0 && block.Header.Height < activation {
		return nil
	}

	expectedBaseFee := e.expectedBaseFeeAt(block.Header.Height)
	// Historical blocks encoded zero as "use the current protocol fee".
	// Preserve that representation, but derive the effective fee locally.
	if block.Header.BaseFee == 0 {
		return fmt.Errorf("base fee must be explicitly committed after activation")
	}
	if block.Header.BaseFee != expectedBaseFee {
		return fmt.Errorf("base fee mismatch: got %d, want %d",
			block.Header.BaseFee, expectedBaseFee)
	}

	var totalFees uint64
	var totalMinimum uint64
	var totalAVMGas uint64
	for i := range block.Txs {
		tx := &block.Txs[i]
		if tx.IsCoinbase() || tx.IsStake() || tx.IsLPoD() || tx.IsLPoDPosition() || tx.IsLPoDPayout() || tx.IsSale() {
			continue
		}
		minFee := tx.MinFeeAt(expectedBaseFee)
		requiredFee := minFee
		if tx.IsAVM() {
			gasLimit := tx.AVM.GasLimit
			if gasLimit > core.AVMMaxBlockGas-totalAVMGas {
				return fmt.Errorf("transaction %d exceeds AVM block gas limit: %d + %d > %d",
					i, totalAVMGas, gasLimit, core.AVMMaxBlockGas)
			}
			totalAVMGas += gasLimit
			gasFee, err := core.AVMGasFee(gasLimit)
			if err != nil || requiredFee > ^uint64(0)-gasFee {
				return fmt.Errorf("transaction %d AVM gas fee requirement overflows uint64", i)
			}
			requiredFee += gasFee
		}
		if intentionalBurn, isBurn := tx.BurnAmount(); isBurn {
			if requiredFee > ^uint64(0)-intentionalBurn {
				return fmt.Errorf("transaction %d intentional burn fee requirement overflows uint64", i)
			}
			requiredFee += intentionalBurn
		}
		if tx.Fee < requiredFee {
			return fmt.Errorf("transaction %d fee below consensus minimum: got %d, want at least %d",
				i, tx.Fee, requiredFee)
		}
		if totalFees > ^uint64(0)-tx.Fee {
			return fmt.Errorf("aggregate transaction fees overflow uint64")
		}
		totalFees += tx.Fee
		if totalMinimum > ^uint64(0)-minFee {
			return fmt.Errorf("aggregate minimum fees overflow uint64")
		}
		totalMinimum += minFee
	}
	return nil
}

func (e *Engine) expectedBaseFee() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.baseFee == 0 {
		return core.InitialBaseFeePerByte
	}
	return e.baseFee
}

func (e *Engine) expectedBaseFeeAt(height uint64) uint64 {
	activation := e.cfg.RingCTV4ActivationHeight
	if activation > 0 && height == activation {
		// Establish an explicit consensus anchor at the hard-fork boundary.
		// This makes the first strict block independent of how a pre-activation
		// node represented or reconstructed legacy zero-valued fee headers.
		return core.InitialBaseFeePerByte
	}
	if e.lpodActive(height) {
		parent := e.chain.Tip()
		if parent != nil && parent.Header.Height+1 == height {
			return nextBaseFee(parent.Header.BaseFee, parent.Size())
		}
	}
	return e.expectedBaseFee()
}

// ─── Admin mint scheduling ────────────────────────────────────────────────────

const validatorRewardAddressMintFailure = "cannot admin-mint to the validator reward address: the per-block coinbase reward would collide with the same one-time pub"

// ReconcileRewardAddressAdminMintIntents permanently fails queued intents that
// target this node's reward address. An intent has not reached transaction
// preparation, so it is safe to retire. Prepared records are deliberately left
// unresolved: a restart must first reconcile their exact transaction against
// canonical storage before deciding whether a mint occurred.
func (e *Engine) ReconcileRewardAddressAdminMintIntents() (int, error) {
	if e.cfg.RewardAddress == "" || e.adminMintStore == nil {
		return 0, nil
	}
	lister, ok := e.adminMintStore.(AdminMintRecordLister)
	if !ok {
		return 0, fmt.Errorf("admin mint record store does not support startup reconciliation")
	}

	e.mintMu.Lock()
	defer e.mintMu.Unlock()
	records, err := lister.ListAdminMintRecords()
	if err != nil {
		return 0, fmt.Errorf("list admin mint intents for startup reconciliation: %w", err)
	}

	failed := 0
	for _, entry := range records {
		record := entry.Record
		if record.State != "intent" || record.Address != e.cfg.RewardAddress {
			continue
		}
		record.State = "failed"
		record.Failure = validatorRewardAddressMintFailure
		if err := e.adminMintStore.StoreAdminMintRecord(entry.IdempotencyKey, record); err != nil {
			return failed, fmt.Errorf("persist failed validator-reward admin mint intent: %w", err)
		}
		failed++
	}
	return failed, nil
}

// ScheduleAdminMint is retained for API compatibility but fails closed while
// the legacy admin-mint transaction has no consensus-authenticated envelope.
//
// The dormant implementation below is kept only so a future consensus-visible
// authorization format can reuse its durable idempotency and inclusion-height
// scheduling. It must not be re-enabled merely by an RPC credential or local
// configuration.
func legacyAdminMintAuthorizationAvailable() bool {
	// There is intentionally no configuration or key-based override.  This may
	// become true only when ScheduleAdminMint accepts and validates a
	// consensus-visible envelope with protocol-defined supply limits.
	return false
}

// ScheduleAdminMint rejects new legacy mints without consensus-authenticated
// authorization. Local credentials or configuration cannot enable that path.
func (e *Engine) ScheduleAdminMint(idempotencyKey, addr string, amountNAPR uint64, timeout time.Duration) (crypto.Hash32, uint64, error) {
	// Legacy admin mints have no consensus-authenticated envelope.  In
	// particular, the idempotency key authenticates nothing: the resulting
	// zero-input transaction contains no signed intent, proposer binding, or
	// consensus amount cap.  A locally protected RPC therefore cannot make the
	// transaction safe once it is relayed to peers.
	//
	// Fail closed for all newly scheduled legacy mints.  Do not key this
	// decision to RingCT activation: deployments intentionally configure that
	// height in the future, which previously reopened unlimited mint creation.
	// Historical blocks are unaffected because block validation retains the
	// pre-RewardAuthorizationActivationHeight policy below.  The existing
	// proposer-signed, height/parent/recipient/amount-bound reward protocol is
	// the only supported new coinbase creation path.
	if !legacyAdminMintAuthorizationAvailable() {
		return crypto.Hash32{}, 0, fmt.Errorf(
			"legacy admin mint scheduling is disabled: no consensus-authenticated mint authorization envelope")
	}

	if strings.TrimSpace(idempotencyKey) == "" || len(idempotencyKey) > 128 {
		return crypto.Hash32{}, 0, fmt.Errorf("idempotency key must be between 1 and 128 bytes")
	}
	tip := e.chain.Tip()
	if tip != nil {
		nextHeight := tip.Header.Height + 1
		activation := e.cfg.RingCTV4ActivationHeight
		if activation == 0 || nextHeight >= activation {
			return crypto.Hash32{}, 0, fmt.Errorf(
				"admin mint is disabled from RingCT v4 activation height; use an on-chain authorized mint protocol")
		}
	}
	if amountNAPR == 0 {
		return crypto.Hash32{}, 0, fmt.Errorf("mint amount must be > 0")
	}
	if e.cfg.RewardAddress != "" && addr == e.cfg.RewardAddress {
		// The per-block coinbase reward already mints to RewardAddress at
		// every height — an admin mint in the same block would produce a
		// second output with the identical one-time pub (same key image),
		// leaving only one of the two spendable.
		return crypto.Hash32{}, 0, fmt.Errorf(
			"cannot admin-mint to the validator reward address %s: the per-block "+
				"coinbase reward would collide with the same one-time pub", addr)
	}
	e.mintMu.Lock()
	if req := e.mintByKey[idempotencyKey]; req != nil {
		if req.addr != addr || req.amount != amountNAPR {
			e.mintMu.Unlock()
			return crypto.Hash32{}, 0, fmt.Errorf("idempotency key already used with different address or amount")
		}
		e.mintMu.Unlock()
		return waitAdminMint(req, timeout)
	}
	if e.adminMintStore != nil {
		record, found, err := e.adminMintStore.LoadAdminMintRecord(idempotencyKey)
		if err != nil {
			e.mintMu.Unlock()
			return crypto.Hash32{}, 0, err
		}
		if found {
			if record.Address != addr || record.AmountNAPR != amountNAPR {
				e.mintMu.Unlock()
				return crypto.Hash32{}, 0, fmt.Errorf("idempotency key already used with different address or amount")
			}
			switch record.State {
			case "", "completed":
				e.mintMu.Unlock()
				return record.TxHash, record.Height, nil
			case "failed":
				e.mintMu.Unlock()
				failure := strings.TrimSpace(record.Failure)
				if failure == "" {
					failure = "admin mint previously failed and requires operator review"
				}
				return crypto.Hash32{}, 0, fmt.Errorf("%s", failure)
			case "prepared":
				// A crash may happen after a proposal was prepared but before
				// its result was recorded.  Only declare it complete when the
				// exact prepared transaction is in the canonical block.
				block := e.chain.GetByHeight(record.Height)
				if block != nil {
					for _, tx := range block.Txs {
						if tx.Hash() == record.TxHash {
							record.State = "completed"
							if err := e.adminMintStore.StoreAdminMintRecord(idempotencyKey, record); err != nil {
								e.mintMu.Unlock()
								return crypto.Hash32{}, 0, fmt.Errorf("persist reconciled admin mint outcome: %w", err)
							}
							e.mintMu.Unlock()
							return record.TxHash, record.Height, nil
						}
					}
				}
				e.mintMu.Unlock()
				return crypto.Hash32{}, 0, fmt.Errorf("admin mint has an unresolved prepared operation; refusing to remint")
			case "intent":
				e.mintMu.Unlock()
				return crypto.Hash32{}, 0, fmt.Errorf("admin mint has an unresolved persisted intent; refusing to remint")
			default:
				e.mintMu.Unlock()
				return crypto.Hash32{}, 0, fmt.Errorf("admin mint record has invalid state %q", record.State)
			}
		}
	}
	// Write the durable fence before exposing this request to the producer.
	// If this fails, it is safer to reject than to mint an operation which a
	// crash could later forget.
	if e.adminMintStore != nil {
		if err := e.adminMintStore.StoreAdminMintRecord(idempotencyKey, store.AdminMintRecord{
			State: "intent", Address: addr, AmountNAPR: amountNAPR,
		}); err != nil {
			e.mintMu.Unlock()
			return crypto.Hash32{}, 0, fmt.Errorf("persist admin mint intent: %w", err)
		}
	}
	req := &adminMintReq{
		key: idempotencyKey, addr: addr, amount: amountNAPR,
		ready: make(chan struct{}),
	}
	e.mintByKey[idempotencyKey] = req
	e.mintQueue = append(e.mintQueue, req)
	e.mintMu.Unlock()
	return waitAdminMint(req, timeout)
}

func waitAdminMint(req *adminMintReq, timeout time.Duration) (crypto.Hash32, uint64, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-req.ready:
		out := req.outcome
		return out.txHash, out.height, out.err
	case <-timer.C:
		// Prefer a concurrently published result over a timeout.
		select {
		case <-req.ready:
			out := req.outcome
			return out.txHash, out.height, out.err
		default:
		}
		return crypto.Hash32{}, 0, fmt.Errorf(
			"admin mint not committed within %s; it remains scheduled and retrying with the same idempotency key will return its outcome", timeout)
	}
}
func (e *Engine) takeQueuedAdminMints(height uint64, maxTake int) []core.Transaction {
	e.mintMu.Lock()
	defer e.mintMu.Unlock()

	if len(e.mintInFlight) > 0 {
		e.mintQueue = append(e.mintInFlight, e.mintQueue...)
		e.mintInFlight = nil
	}
	if len(e.mintQueue) == 0 || maxTake <= 0 {
		return nil
	}

	var txs []core.Transaction
	seen := make(map[string]bool)
	remaining := e.mintQueue[:0]
	for _, req := range e.mintQueue {
		if len(txs) >= maxTake || seen[req.addr] {
			remaining = append(remaining, req) // next block
			continue
		}
		tx, err := core.BuildMintTx(crypto.Address(req.addr), req.amount, height)
		if err != nil {
			req.done = true
			req.outcome = adminMintOutcome{err: fmt.Errorf("build mint tx: %w", err)}
			close(req.ready)
			continue
		}
		seen[req.addr] = true
		req.txHash = tx.Hash()
		req.height = height
		// Persist the exact transaction identity before it can enter the
		// candidate block.  This makes the crash window fail closed and lets a
		// restarted engine reconcile a completed canonical inclusion.
		if e.adminMintStore != nil {
			if err := e.adminMintStore.StoreAdminMintRecord(req.key, store.AdminMintRecord{
				State: "prepared", Address: req.addr, AmountNAPR: req.amount,
				TxHash: req.txHash, Height: req.height,
			}); err != nil {
				req.done = true
				req.outcome = adminMintOutcome{err: fmt.Errorf("persist prepared admin mint: %w", err)}
				close(req.ready)
				continue
			}
		}
		e.mintInFlight = append(e.mintInFlight, req)
		txs = append(txs, *tx)
	}
	e.mintQueue = remaining
	return txs
}

// resolveAdminMintsCommitted delivers success outcomes for all in-flight admin
// mints once their block has been committed to the chain.  Called from tick()
// after chain.AddBlock succeeds.
//
// Publishing the outcome happens under mintMu; closing ready then broadcasts
// the immutable result to every waiter sharing the idempotency key.
func (e *Engine) resolveAdminMintsCommitted(height uint64) {
	e.mintMu.Lock()
	inflight := e.mintInFlight
	e.mintInFlight = nil
	for _, req := range inflight {
		out := adminMintOutcome{txHash: req.txHash, height: req.height}
		if e.adminMintStore != nil {
			if err := e.adminMintStore.StoreAdminMintRecord(req.key, store.AdminMintRecord{
				State: "completed", Address: req.addr, AmountNAPR: req.amount, TxHash: req.txHash, Height: req.height,
			}); err != nil {
				out = adminMintOutcome{err: fmt.Errorf("persist committed admin mint outcome: %w", err)}
			}
		}
		req.done = true
		req.outcome = out
		close(req.ready)
		// Durable state is the source of truth after a terminal outcome. Existing
		// waiters retain req directly, while a later caller must reload either
		// the completed record or the prepared record left by a failed completed
		// write and reconcile it against the canonical chain.
		if e.adminMintStore != nil && e.mintByKey[req.key] == req {
			delete(e.mintByKey, req.key)
		}
	}
	e.mintMu.Unlock()

	if len(inflight) > 0 {
		e.log.Info("admin mint(s) committed", "count", len(inflight), "height", height)
	}
}

func (e *Engine) resolveAdminMintsPersistenceFailed(err error) {
	e.mintMu.Lock()
	inflight := e.mintInFlight
	e.mintInFlight = nil
	for _, req := range inflight {
		req.done = true
		req.outcome = adminMintOutcome{err: fmt.Errorf("admin mint persistence failed: %w", err)}
		close(req.ready)
	}
	e.mintMu.Unlock()
}
func (e *Engine) buildUnsignedBlock(height, round uint64, parent *core.Block) (*core.Block, error) {
	if round > math.MaxUint32 {
		return nil, fmt.Errorf("block round exceeds uint32 wire range")
	}
	if e.cfg.MyKey == nil || !e.authority(e.localIdentity(height), height).Equals(e.cfg.MyKey.Public()) {
		return nil, fmt.Errorf("configured key is not the signing authority at height %d", height)
	}
	if err := e.checkAuthorityParent(core.BlockHeader{Height: height, PrevHash: parent.Hash()}); err != nil {
		return nil, err
	}
	if err := e.validateGuardianConfig(); err != nil {
		return nil, err
	}
	// Pending transactions may have been admitted before output-key uniqueness
	// activated. Reconcile them at the first candidate height where the
	// block-wide rule applies, before selecting a set that could fail as a
	// whole and stall production.
	e.pool.ReconcileOutputKeyReservations(height)
	// Keep at least half of the consensus byte limit available for protocol
	// transactions (rewards, penalties, sale intents and LPoD settlement), and
	// reserve count slots for those transactions as well. The exact final block
	// limits are checked again after all protocol transactions are assembled.
	raw := e.pool.SelectTxsWithLimits(
		core.MaxTransactionsPerBlock-256,
		core.MaxBlockBytes/2,
	)
	rewardActivation := e.rewardAuthorizationActivationHeight()
	rewardAuthorizationActive := rewardActivation > 0 && height >= rewardActivation

	// Defense-in-depth: strip any NON-PRIVILEGED coinbase (zero-input) txs that
	// may have bypassed the mempool guard.  mempool.Add() already rejects
	// external coinbases, so finding one here indicates a bug; log and drop it.
	// PRIVILEGED legacy coinbases are also dropped while there is no
	// consensus-authenticated admin-mint envelope.  Local privilege is not
	// consensus authorization.
	//
	// Stake transactions (TxVersionStake) also have zero inputs — they carry
	// their payload in Extra, not in Inputs.  They are NOT coinbases and must
	// NOT be dropped here; they enter the pool via the public POST /api/v1/stake
	// endpoint and must survive into the block for ProcessStakeTx to apply them.
	txs := raw[:0]
	var selectedAVMGas uint64
	for _, tx := range raw {
		if tx.IsCoinbase() && !tx.IsStake() {
			h := tx.Hash()
			if !e.pool.IsPrivileged(h) {
				e.log.Warn("produceBlock: dropping unexpected non-privileged coinbase from pool",
					"hash", h)
				continue
			}
			if !legacyAdminMintAuthorizationAvailable() {
				e.log.Warn("produceBlock: dropping privileged legacy mint without consensus authorization",
					"hash", h, "height", height)
				e.pool.Remove(h)
				continue
			}
			if rewardAuthorizationActive {
				e.log.Warn("produceBlock: dropping privileged legacy mint after reward authorization activation",
					"hash", h, "height", height)
				e.pool.Remove(h)
				continue
			}
			// Privileged admin mint — keep it in the historical era.
		}
		if tx.IsAVM() {
			gasLimit := tx.AVM.GasLimit
			if gasLimit > core.AVMMaxBlockGas-selectedAVMGas {
				continue
			}
			selectedAVMGas += gasLimit
		}
		txs = append(txs, tx)
	}

	if e.cfg.SaleMigration != nil && height >= e.cfg.SaleMigration.Checkpoint.Height && e.cfg.SaleTransactions != nil {
		sales, err := e.cfg.SaleTransactions(height, parent.Hash())
		if err != nil {
			return nil, fmt.Errorf("sale: approved intent construction failed: %w", err)
		}
		if len(sales) > 128 {
			return nil, fmt.Errorf("sale: approved intent block limit exceeded")
		}
		for _, tx := range sales {
			if !tx.IsSale() {
				return nil, fmt.Errorf("sale: intent provider returned a non-sale transaction")
			}
		}
		txs = append(txs, sales...)
	}

	if e.cfg.Registry != nil {
		screened := make([]core.Transaction, 0, len(txs))
		stakePrefix := make([]core.Transaction, 0)
		for i := range txs {
			tx := txs[i]
			if tx.IsStake() {
				probe := append(append([]core.Transaction(nil), stakePrefix...), tx)
				if err := e.cfg.Registry.ValidateBlockStakeTxs(probe, height); err != nil {
					e.log.Warn("produceBlock: evicting stale stake transaction",
						"hash", tx.Hash(), "height", height, "err", err)
					e.pool.Remove(tx.Hash())
					continue
				}
				stakePrefix = append(stakePrefix, tx)
			}
			screened = append(screened, tx)
		}
		txs = screened
	}

	// Pre-screen: re-verify each ring-sig tx against the current UTXO set
	// BEFORE including it in the block.  A tx that passed Add() when it
	// entered the mempool may now have an invalid ring sig if the UTXOSet
	// was corrected after an OOM snapshot repair, or if its ring-member
	// decoy UTXOs have since been spent or removed (pruning, fork, etc.).
	//
	// Rather than letting such a tx stall block production indefinitely
	// (validator tries → VerifyBlock fails → error → retry forever), we
	// evict and ban it so that:
	//   1. This block slot succeeds without the invalid tx.
	//   2. The freed key image(s) immediately allow legitimate spends from
	//      the same UTXO to be submitted and mined.
	//   3. P2P peers cannot re-inject the tx and recreate the phantom
	//      key-image lock that blocks user withdrawals.
	if e.txVerifier != nil {
		screened := txs[:0]
		for i := range txs {
			tx := &txs[i]
			if tx.IsCoinbase() || tx.IsStake() {
				screened = append(screened, *tx)
				continue
			}
			if !tx.IsSale() && !tx.IsLPoD() && !tx.IsLPoDPosition() &&
				!tx.IsLPoDPayout() {
				requiredFee, feeErr := core.RequiredFeeAt(*tx, e.expectedBaseFeeAt(height))
				if feeErr != nil || tx.Fee < requiredFee {
					hash := tx.Hash()
					e.log.Info("produceBlock: removing transaction below candidate base fee",
						"hash", hash, "height", height, "fee", tx.Fee,
						"required_fee", requiredFee, "err", feeErr)
					e.pool.Remove(hash)
					continue
				}
			}
			if err := e.validateVersionWithSales(tx, height, e.cfg.RingCTV4ActivationHeight); err != nil {
				hash := tx.Hash()
				e.log.Warn("produceBlock: banning tx rejected by RingCT activation policy",
					"hash", hash,
					"height", height,
					"err", err,
				)
				e.pool.BanTx(hash)
				continue
			}
			if tx.IsSale() {
				// Full issuer/budget/replay validation runs against the assembled block.
				screened = append(screened, *tx)
				continue
			}
			if err := e.txVerifier.VerifyTxAtHeightWithStakeTxs(tx, height, txs); err != nil {
				if errors.Is(err, core.ErrStakedCollateralRingMember) {
					hash := tx.Hash()
					e.log.Info("produceBlock: removing transfer whose ring decoy is deposited as stake in this block",
						"hash", hash, "height", height, "err", err)
					e.pool.Remove(hash)
					continue
				}
				hash := tx.Hash()
				e.log.Warn("produceBlock: banning mempool tx that failed re-verification",
					"hash", hash,
					"height", height,
					"err", err,
				)
				e.pool.BanTx(hash)
				// Do not append — tx is excluded from this block.
				continue
			}
			screened = append(screened, *tx)
		}
		txs = screened
	}
	// Burn only the protocol base fee, signed intentional burns, and AVM gas
	// after its activation. The remaining fee is a validator priority tip.
	currentBaseFee := e.expectedBaseFeeAt(height)
	burnedNAPR, _ := e.blockFeeStatsAtHeight(txs, currentBaseFee, height)
	if burnedNAPR > 0 {
		e.log.Info("protocol fees burned",
			"height", height,
			"burned_napro", burnedNAPR,
			"burned_apro", float64(burnedNAPR)/1e8,
			"tx_count", len(txs),
		)
	}

	// Prepend queued admin mints, built at THIS block's height so every mint
	// gets a unique one-time pub (spend_pub + height*G) and therefore a
	// unique key image.  Placed before the reward-prepend below, so the final
	// order is [reward, adminMints..., pool txs...] — all coinbases remain a
	// block prefix as required by validateCoinbasePolicy.
	//
	// Capacity: never exceed maxCoinbasesPerBlock counting the reward coinbase
	// (added below) and any privileged coinbases already selected from the
	// pool — an over-limit block would fail our own validateCoinbasePolicy and
	// stall production forever while the mints re-queue each slot.
	ringCTActivation := e.cfg.RingCTV4ActivationHeight
	adminMintActive := ringCTActivation > 0 && height < ringCTActivation
	rewardWillBeBuilt := e.cfg.RewardAddress != ""
	mintCapacity := maxCoinbasesPerBlock
	if rewardWillBeBuilt {
		mintCapacity--
	}
	for i := range txs {
		if txs[i].IsCoinbase() {
			mintCapacity--
		}
	}
	if legacyAdminMintAuthorizationAvailable() && adminMintActive && !rewardAuthorizationActive {
		if adminMints := e.takeQueuedAdminMints(height, mintCapacity); len(adminMints) > 0 {
			txs = append(adminMints, txs...)
		}
	}

	// Once reward authorization is active, the local address only selects where
	var positionErr error
	txs, positionErr = e.filterLPoDPositions(txs, height)
	if positionErr != nil {
		return nil, positionErr
	}

	// Once reward authorization is active, the local address only selects where
	// this proposer wants to be paid. Peers validate its exact signed value from
	// the on-chain payload and derive the amount from protocol constants.
	if rewardAuthorizationActive && !e.lpodActive(height) {
		if e.cfg.RewardAddress == "" {
			return nil, fmt.Errorf("reward_address is required from reward authorization activation height %d",
				rewardActivation)
		}
		totalReward, err := e.authorizedRewardAmount(height, txs)
		if err != nil {
			return nil, err
		}
		if totalReward > 0 {
			mintTx, err := core.BuildAuthorizedRewardTx(
				crypto.Address(e.cfg.RewardAddress),
				totalReward,
				height,
				parent.Hash(),
				e.cfg.MyKey.PrivKey(),
			)
			if err != nil {
				return nil, fmt.Errorf("build authorized validator reward: %w", err)
			}
			txs = append([]core.Transaction{*mintTx}, txs...)
		}
	} else if e.cfg.RewardAddress != "" && !e.lpodActive(height) {
		baseReward := e.cfg.BlockRewardNAPR
		if baseReward == 0 {
			if e.stakingPoolInit > 0 {
				baseReward = DefaultPoolBlockRewardNAPR
			} else {
				baseReward = defaultBlockRewardNAPR
			}
		}

		var rewardNAPR uint64
		if e.stakingPoolInit > 0 {
			// Pool-based mode: check current balance.
			// DecrementPool() is called in OnBlockAccepted AFTER this block is
			// committed, so we read the balance before this block's deduction.
			remaining := atomic.LoadInt64(&e.stakingPoolRemaining)
			if remaining > 0 {
				// Pool phase — draw from pre-allocated staking pool.
				// Total Supply does NOT increase; 10 B stays constant.
				poolDraw := baseReward
				if poolDraw > uint64(remaining) {
					poolDraw = uint64(remaining) // last partial draw
				}
				rewardNAPR = poolDraw
			} else {
				// Tail emission phase — mint minimal reward.
				rewardNAPR = e.tailRewardNAPR
			}
		} else {
			// Legacy: halving-schedule mint (increases Total Supply).
			rewardNAPR = blockRewardAtHeight(baseReward, height)
		}

		mintTx, err := core.BuildMintTx(crypto.Address(e.cfg.RewardAddress), rewardNAPR, height)
		if err != nil {
			e.log.Warn("failed to build coinbase reward tx", "err", err)
		} else {
			txs = append([]core.Transaction{*mintTx}, txs...)
		}
	}

	// The Guardian transaction is positioned immediately after the reward
	// coinbase when one exists, otherwise at index zero. It is never selected
	// from the mempool and is included only at the single configured height.
	if e.cfg.GuardianFundActivationHeight > 0 && height == e.cfg.GuardianFundActivationHeight {
		guardian, err := core.BuildGuardianFundTx(e.cfg.GuardianFundChainAnchor, height)
		if err != nil {
			return nil, fmt.Errorf("build guardian fund transaction: %w", err)
		}
		index := 0
		if len(txs) > 0 && txs[0].IsCoinbase() {
			index = 1
		}
		txs = append(txs, core.Transaction{})
		copy(txs[index+1:], txs[index:])
		txs[index] = guardian
	}

	// Select a price that every peer will accept under the activated
	// parent-bound hardening rule. An external quote can jump beyond the
	// consensus window, or be temporarily unavailable; embedding it raw would
	// make our own block invalid to peers and strand the network at this tip.
	oracleSelection, err := e.selectProducerOraclePrice(height, parent)
	if err != nil {
		return nil, fmt.Errorf("select consensus-valid oracle price: %w", err)
	}
	oraclePrice := oracleSelection.price
	if oracleSelection.adjusted {
		e.log.Warn("producer oracle quote adjusted to consensus hardening range",
			"height", height,
			"oracle_price_quote", oracleSelection.quote,
			"parent_reference_price", oracleSelection.reference,
			"oracle_price_used", oracleSelection.price,
		)
	}

	if activation := e.cfg.ValidatorPenaltyV2ActivationHeight; activation != 0 && height >= activation {
		if e.cfg.Registry == nil {
			return nil, fmt.Errorf("validator penalty activation requires a registry")
		}
		participationTx, err := e.buildFinalityParticipationTx(parent)
		if err != nil {
			return nil, fmt.Errorf("build canonical finality participation receipt: %w", err)
		}
		inactivityTxs, err := e.cfg.Registry.BuildValidatorInactivitySettlementTxsAfterReceipt(
			participationTx, height,
		)
		if err != nil {
			return nil, fmt.Errorf("build canonical inactivity settlement: %w", err)
		}
		// An inactivity debit cannot share a block with a slash settlement.
		if len(inactivityTxs) == 0 {
			txs = e.withSlashSettlement(txs, height)
		}
		txs = append(txs, participationTx)
		txs = append(txs, inactivityTxs...)
	} else {
		txs = e.withSlashSettlement(txs, height)
	}

	header := core.BlockHeader{
		Height:       height,
		PrevHash:     parent.Hash(),
		MerkleRoot:   core.MerkleRoot(txs),
		Timestamp:    time.Now().UTC().UnixNano(),
		Round:        uint32(round),
		ValidatorPub: e.localIdentity(height),
		OraclePrice:  oraclePrice,
		BaseFee:      currentBaseFee,
	}
	if e.lpodActive(height) {
		for {
			draft := &core.Block{Header: header, Txs: txs}
			r, c, payments, err := e.prepareLPoD(draft, crypto.Address(e.cfg.RewardAddress))
			if err != nil {
				return nil, err
			}
			payout, err := e.cfg.Store.PayoutLPoD(height, r, c, payments)
			if err != nil {
				return nil, err
			}
			// Payout keys are derived from public data, so a pending
			// transaction can copy one. Drop it and recompute the settlement
			// in this slot instead of failing the whole block.
			kept, evicted := e.evictOutputKeyCollisions(payout, txs)
			txs = kept
			if evicted > 0 {
				header.MerkleRoot = core.MerkleRoot(txs)
				continue
			}
			txs = append([]core.Transaction{payout, core.LPoDCheckpointTx(c.Digest())}, txs...)
			header.MerkleRoot = core.MerkleRoot(txs)
			break
		}
	}
	if e.cfg.WitnessActivationHeight != 0 && height >= e.cfg.WitnessActivationHeight {
		header.Version = core.WitnessHeaderVersion
		header.WitnessRoot = core.WitnessRootV1(txs)
	}
	if oraclePrice > 0 {
		e.log.Info("embedded oracle price in block",
			"height", height,
			"oracle_price_fixed", oraclePrice,
			"price_usd", float64(oraclePrice)/oraclePriceScale,
		)
	}
	block := &core.Block{Header: header, Txs: txs}
	if len(block.Txs) > core.MaxTransactionsPerBlock {
		return nil, fmt.Errorf("constructed block transaction count %d exceeds consensus maximum %d",
			len(block.Txs), core.MaxTransactionsPerBlock)
	}
	if size := block.Size(); size > core.MaxBlockBytes {
		return nil, fmt.Errorf("constructed block size %d exceeds consensus maximum %d (pool selection reserved system-transaction space)",
			size, core.MaxBlockBytes)
	}
	return block, nil
}

// evictOutputKeyCollisions bans and removes pending transactions that reuse a
// one-time output key belonging to a protocol-generated transaction.
func (e *Engine) evictOutputKeyCollisions(protocol core.Transaction, txs []core.Transaction) ([]core.Transaction, int) {
	reserved := make(map[crypto.Point32]struct{}, len(protocol.Outputs))
	for _, out := range protocol.Outputs {
		reserved[out.OneTimePub] = struct{}{}
	}
	kept := make([]core.Transaction, 0, len(txs))
	for _, tx := range txs {
		collides := false
		for _, out := range tx.Outputs {
			if _, ok := reserved[out.OneTimePub]; ok {
				collides = true
				break
			}
		}
		if collides {
			hash := tx.Hash()
			e.log.Warn("produceBlock: banning tx that reuses a protocol output key", "hash", hash)
			e.pool.BanTx(hash)
			continue
		}
		kept = append(kept, tx)
	}
	return kept, len(txs) - len(kept)
}

// validateSelfProducedBlock applies the same deterministic block-header,
// key-image, and transaction verification gates used for incoming blocks. It
// must run before prepareAVMBlock, UTXO application, stake application, or
// chain insertion.
func (e *Engine) validateSelfProducedBlock(block *core.Block) error {
	if err := block.ValidateWitnessActivation(e.cfg.WitnessActivationHeight); err != nil {
		return err
	}
	if err := e.checkOraclePriceDeviation(block); err != nil {
		return fmt.Errorf("oracle price check failed: %w", err)
	}
	if e.txVerifier == nil {
		return fmt.Errorf("transaction verifier is not configured; refusing to commit a self-produced block")
	}
	if err := blockKeyImageCheck(block); err != nil {
		return fmt.Errorf("block key-image check failed: %w", err)
	}
	if err := e.validateFinalityParticipationBlock(block); err != nil {
		return fmt.Errorf("finality participation validation failed: %w", err)
	}
	if err := e.verifyBlockWithSales(block); err != nil {
		return fmt.Errorf("block transaction verification failed: %w", err)
	}
	return nil
}

// handleIncomingBlock processes a block received from P2P.
// maxClockSkewNs is the maximum allowed difference (in nanoseconds) between a
// peer-submitted block's timestamp and our local wall clock.  Only blocks
// whose timestamp is more than 15 s in the FUTURE are rejected to prevent
// timejacking attacks where a malicious peer shifts the chain tip far ahead.
// Past-timestamped blocks (e.g. historical sync blocks) are always accepted so
// that a relay node can catch up after a restart without false positives.
const maxClockSkewNs = int64(15 * 1_000_000_000)

func (e *Engine) handleIncomingBlock(block *core.Block) error {
	// An accepted peer block changes the in-memory tip before the durable
	// callback commits it. Keep that entire transition atomic with local-vote
	// ancestry checks, using the same lock order as tick: productionMu then mu.
	e.productionMu.Lock()
	defer e.productionMu.Unlock()

	if e.halted.Load() {
		return fmt.Errorf("consensus engine halted after persistent rollback failure")
	}
	// Basic structural validation
	if err := block.ValidateWitnessActivation(e.cfg.WitnessActivationHeight); err != nil {
		return err
	}
	if err := e.checkAuthorityParent(block.Header); err != nil {
		return err
	}
	if err := block.Validate(e.authority(block.Header.ValidatorPub, block.Header.Height)); err != nil {
		return fmt.Errorf("invalid block: %w", err)
	}

	// Detection is read-only here. Only a block that passes every consensus
	// check and is durably committed is recorded below.
	hash := block.Hash()
	e.recordSlashEvidence(block)
	if ev := e.slashing.DetectDoubleSign(
		block.Header.Height, block.Header.Round, block.Header.PrevHash,
		block.Header.ValidatorPub, hash, block.Header.Signature,
	); ev != nil {
		e.log.Warn("rejected conflicting signed-block candidate; slashability not established",
			"candidate", ev.String())
		return fmt.Errorf("conflicting block signature candidate (not slash evidence): %s", ev.String())
	}

	// Timejacking guard: only reject blocks whose timestamp is more than
	// 15 s in the FUTURE.  Past-timestamped sync blocks must be accepted
	// so a restarting relay node can fill historical gaps.  A negative
	// skewNs means the block is in the past — always safe to accept.
	nowNs := time.Now().UTC().UnixNano()
	skewNs := block.Header.Timestamp - nowNs
	if skewNs > maxClockSkewNs {
		total := atomic.AddInt64(&e.timestampRejected, 1)

		// Per-validator ban tracking: count rejections per block signer so a
		// rogue peer cannot flood future-timestamped blocks indefinitely.
		// Once the count crosses cfg.TimestampBanThreshold, OnTimestampBan is
		// called on every subsequent rejection so the caller can escalate
		// (e.g. disconnect and ban the peer's TCP connection).
		if e.cfg.TimestampBanThreshold > 0 && e.cfg.OnTimestampBan != nil {
			pubID := block.Header.ValidatorPub.ID()
			e.tsMu.Lock()
			e.tsPerValidator[pubID]++
			count := e.tsPerValidator[pubID]
			e.tsMu.Unlock()
			if count >= e.cfg.TimestampBanThreshold {
				e.log.Warn("timejacking ban threshold crossed",
					"validator", pubID,
					"per_validator_count", count,
					"global_total", total,
					"threshold", e.cfg.TimestampBanThreshold)
				e.cfg.OnTimestampBan(block.Header.ValidatorPub, count)
			}
		}

		return fmt.Errorf("block %d: timestamp too far from local clock (skew %dms, max %dms)",
			block.Header.Height, skewNs/1_000_000, maxClockSkewNs/1_000_000)
	}

	// Share deterministic preflight with isolated branch validation. No UTXO,
	// registry or canonical state may be applied before all these gates pass.
	preparedAVM, err := e.prepareCandidateAtTip(block)
	if err != nil {
		return err
	}

	// Apply UTXO outputs BEFORE stake application and chain insertion.
	if e.utxos != nil {
		if err := e.utxos.ApplyBlock(block); err != nil {
			return fmt.Errorf("utxo state transition rejected block: %w", err)
		}
	}

	// Atomically apply stake txs (registry + UTXO staking) BEFORE AddBlock.
	// ApplyBlockStakeTxs re-validates under a held registry write lock so a
	// concurrent oracle UpdateMinStake cannot slip in between the earlier dry-run
	// and actual application.  Any failure here rolls back UTXO outputs and
	// rejects the block without ever touching the canonical chain.
	var stakeRollback func()
	if e.cfg.Registry != nil {
		var applyErr error
		stakeRollback, applyErr = e.cfg.Registry.ApplyBlockStakeTxs(block.Txs, block.Header.Height)
		if applyErr != nil {
			if e.utxos != nil {
				if rbErr := e.utxos.RollbackBlock(block); rbErr != nil {
					e.log.Error("UTXO rollback failed after ApplyBlockStakeTxs error",
						"height", block.Header.Height, "err", rbErr)
					e.halted.Store(true)
					return fmt.Errorf("fatal persistent UTXO rollback failure at block %d: %w",
						block.Header.Height, rbErr)
				}
			}
			return fmt.Errorf("block %d: stake apply failed (block rejected): %w",
				block.Header.Height, applyErr)
		}
	}

	if err := e.chain.AddBlock(block); err != nil {
		// Chain insertion failed after UTXO and stake state were already updated.
		// Roll back both to keep all state consistent.
		var rollbackErr error
		if e.utxos != nil {
			if rbErr := e.utxos.RollbackBlock(block); rbErr != nil {
				rollbackErr = rbErr
				e.log.Error("UTXO rollback failed after chain.AddBlock error",
					"height", block.Header.Height,
					"chain_err", err, "rollback_err", rbErr)
			}
		}
		if stakeRollback != nil {
			stakeRollback()
		}
		if rollbackErr != nil {
			e.halted.Store(true)
			return fmt.Errorf("fatal persistent UTXO rollback failure at block %d: %w",
				block.Header.Height, rollbackErr)
		}
		return fmt.Errorf("add block: %w", err)
	}

	if e.cfg.OnCanonicalBlock != nil {
		if err := e.cfg.OnCanonicalBlock(block, preparedAVM); err != nil {
			persistErr := fmt.Errorf("persist canonical block %d: %w", block.Header.Height, err)
			return e.failCanonicalPersistence(block, stakeRollback, persistErr)
		}
	} else {
		persistErr := fmt.Errorf("persist canonical block %d: OnCanonicalBlock is required", block.Header.Height)
		return e.failCanonicalPersistence(block, stakeRollback, persistErr)
	}
	if ev := e.slashing.RecordAcceptedBlock(
		block.Header.Height, block.Header.Round, block.Header.PrevHash,
		block.Header.ValidatorPub, hash, block.Header.Signature,
	); ev != nil {
		e.halted.Store(true)
		return fmt.Errorf("fatal slashing detector conflict after canonical persistence: %s", ev.String())
	}
	// Stake changes were already applied above.
	if e.cfg.Registry != nil {
		e.cfg.Registry.SetSignatureAdmissionHeight(block.Header.Height + 1)
	}

	// ── EIP-1559 base fee update ─────────────────────────────────────────────
	blockBaseFee := block.Header.BaseFee
	if blockBaseFee == 0 {
		blockBaseFee = e.expectedBaseFee()
	}
	burnedNAPR, _ := e.blockFeeStatsAtHeight(block.Txs, blockBaseFee, block.Header.Height)
	newFee := nextBaseFee(blockBaseFee, block.Size())

	e.mu.Lock()
	e.baseFee = newFee
	e.mu.Unlock()

	// Remove included txs before applying the new fee so they are not counted
	// as underpriced evictions after they have already been mined.
	e.pool.RemoveBlock(block)
	// Propagate the new fee and evict stale entries before more transactions
	// can enter the pool.
	e.pool.SetBaseFee(newFee)

	if burnedNAPR > 0 {
		e.log.Info("block fees",
			"height", block.Header.Height,
			"base_fee_per_byte", blockBaseFee,
			"burned_napro", burnedNAPR,
			"burned_apro", float64(burnedNAPR)/1e8,
			"next_base_fee", newFee,
		)
	}

	// At epoch boundaries, recompute the active validator set
	if e.cfg.Registry != nil && block.Header.Height%core.EpochLength == 0 {
		newSet := e.cfg.Registry.UpdateEpoch(block.Header.Height)
		active, total := e.cfg.Registry.Count()
		e.log.Info("epoch updated",
			"height", block.Header.Height,
			"epoch", block.Header.Height/core.EpochLength,
			"active_validators", active,
			"total_registered", total,
			"new_set_size", len(newSet),
		)
	}

	// Log checkpoint blocks
	if IsCheckpoint(block.Header.Height) {
		e.log.Info("CHECKPOINT reached", "height", block.Header.Height)
	}

	e.log.Info("accepted block",
		"height", block.Header.Height,
		"txs", len(block.Txs),
		"validator", block.Header.ValidatorPub.ID(),
	)

	// Notify any block-source-agnostic listeners (e.g. periodic snapshotting).
	if e.cfg.OnBlockAccepted != nil {
		e.cfg.OnBlockAccepted(block)
	}

	// Cast finalization vote if we are a validator
	if e.cfg.MyKey != nil {
		_ = e.castVote(block)
	}
	e.replayFutureVotes(block)

	return nil
}

func (e *Engine) validateRingCTV4Activation(block *core.Block) error {
	if err := e.validateLPoD(block); err != nil {
		return err
	}
	if err := e.validateGuardianFund(block); err != nil {
		return err
	}
	activation := e.cfg.RingCTV4ActivationHeight
	for i := range block.Txs {
		if err := e.validateVersionWithSales(&block.Txs[i], block.Header.Height, activation); err != nil {
			return fmt.Errorf("tx[%d]: %w", i, err)
		}
	}
	if err := e.validateFinalityParticipationBlock(block); err != nil {
		return err
	}
	return nil
}

func (e *Engine) buildFinalityParticipationTx(parent *core.Block) (core.Transaction, error) {
	if parent == nil || parent.Header.Height == ^uint64(0) {
		return core.Transaction{}, fmt.Errorf("canonical parent is required")
	}
	parentHash := parent.Hash()
	receipt := core.FinalityParticipationReceipt{
		Height: parent.Header.Height, BlockHash: parentHash,
	}
	e.mu.Lock()
	committee, err := e.finalityCommitteeLocked(parent.Header.Height, true)
	if err != nil {
		e.mu.Unlock()
		return core.Transaction{}, fmt.Errorf("load parent finality committee: %w", err)
	}
	receipt.ThresholdPPM = committee.thresholdPPM
	receipt.Committee = make([]crypto.ValidatorPubKey, len(committee.validators))
	for i, validator := range committee.validators {
		receipt.Committee[i] = append(crypto.ValidatorPubKey(nil), validator...)
	}
	votes := e.votesByHeight[parent.Header.Height]
	for validatorID, vote := range votes {
		if vote.hash != parentHash {
			continue
		}
		raw, err := hex.DecodeString(validatorID)
		if err != nil || len(raw) != 32 {
			e.mu.Unlock()
			return core.Transaction{}, fmt.Errorf("invalid local validator identity in participation journal")
		}
		receipt.Votes = append(receipt.Votes, core.FinalityParticipationVote{
			Validator:   append(crypto.ValidatorPubKey(nil), raw...),
			VoteVersion: vote.version,
			Signature:   append([]byte(nil), vote.signature...),
		})
	}
	e.mu.Unlock()
	sort.Slice(receipt.Committee, func(i, j int) bool {
		return bytes.Compare(receipt.Committee[i], receipt.Committee[j]) < 0
	})
	sort.Slice(receipt.Votes, func(i, j int) bool {
		return bytes.Compare(receipt.Votes[i].Validator, receipt.Votes[j].Validator) < 0
	})
	needed, err := core.RequiredFinalityVotes(len(receipt.Committee), receipt.ThresholdPPM)
	if err != nil {
		return core.Transaction{}, err
	}
	receipt.Finalized = len(receipt.Votes) >= needed
	return core.FinalityParticipationTx(receipt)
}

func (e *Engine) validateFinalityParticipationBlock(block *core.Block) error {
	if block == nil {
		return fmt.Errorf("nil block")
	}
	activation := e.cfg.ValidatorPenaltyV2ActivationHeight
	receiptIndex := -1
	for i := range block.Txs {
		if !block.Txs[i].IsFinalityParticipation() {
			continue
		}
		if receiptIndex >= 0 {
			return fmt.Errorf("multiple finality participation receipts")
		}
		receiptIndex = i
	}
	if activation == 0 || block.Header.Height < activation {
		if receiptIndex >= 0 {
			return fmt.Errorf("finality participation receipt precedes activation")
		}
		for i := range block.Txs {
			if block.Txs[i].IsValidatorInactivitySettlement() {
				return fmt.Errorf("inactivity settlement precedes validator penalty activation")
			}
		}
		return nil
	}
	if block.Header.Height == 0 || receiptIndex < 0 {
		return fmt.Errorf("active block must include exactly one finality participation receipt")
	}
	for i := range block.Txs {
		if i < receiptIndex && block.Txs[i].IsValidatorInactivitySettlement() {
			return fmt.Errorf("inactivity settlement must follow the participation receipt")
		}
		if i > receiptIndex && !block.Txs[i].IsValidatorInactivitySettlement() {
			return fmt.Errorf("only inactivity settlement batches may follow the participation receipt")
		}
	}
	receipt, err := core.DecodeFinalityParticipationReceipt(block.Txs[receiptIndex].Extra)
	if err != nil {
		return err
	}
	if receipt.Height != block.Header.Height-1 || receipt.BlockHash != block.Header.PrevHash {
		return fmt.Errorf("finality participation receipt is not bound to the canonical parent")
	}
	e.mu.Lock()
	committee, err := e.finalityCommitteeLocked(receipt.Height, true)
	e.mu.Unlock()
	if err != nil {
		return fmt.Errorf("load historical finality committee: %w", err)
	}
	if receipt.ThresholdPPM != committee.thresholdPPM || len(receipt.Committee) != len(committee.validators) {
		return fmt.Errorf("participation receipt committee metadata does not match the historical snapshot")
	}
	for i := range committee.validators {
		if !bytes.Equal(receipt.Committee[i], committee.validators[i]) {
			return fmt.Errorf("participation receipt committee differs from the historical snapshot")
		}
	}
	for i, vote := range receipt.Votes {
		if !finalityCommitteeContains(committee, vote.Validator) {
			return fmt.Errorf("participation vote %d is from outside the historical committee", i)
		}
		if vote.VoteVersion != e.expectedFinalityVoteVersion(receipt.Height) {
			return fmt.Errorf("participation vote %d uses an inactive signature version", i)
		}
		message := crypto.FinalityVoteMessage(vote.VoteVersion, receipt.Height, receipt.BlockHash)
		if !e.authority(vote.Validator, receipt.Height).Verify(message, vote.Signature) {
			return fmt.Errorf("participation vote %d has an invalid signature", i)
		}
	}
	return nil
}

func (e *Engine) validateGuardianFund(block *core.Block) error {
	if err := e.validateGuardianConfig(); err != nil {
		return err
	}
	active := e.cfg.GuardianFundActivationHeight
	count := 0
	for i := range block.Txs {
		if !block.Txs[i].IsGuardianFund() {
			continue
		}
		count++
		if active == 0 || block.Header.Height != active {
			return fmt.Errorf("guardian fund tx[%d] is not permitted at height %d", i, block.Header.Height)
		}
		expectedIndex := 0
		// The scheduled validator reward, when present, remains first.
		if len(block.Txs) > 0 && block.Txs[0].IsCoinbase() {
			expectedIndex = 1
		}
		if i != expectedIndex || !core.GuardianFundTxAt(&block.Txs[i], e.cfg.GuardianFundChainAnchor, active) {
			return fmt.Errorf("guardian fund tx[%d] is not canonical", i)
		}
	}
	if active > 0 && block.Header.Height == active && count != 1 {
		return fmt.Errorf("guardian fund transaction missing or duplicated at activation height %d", active)
	}
	return nil
}

func (e *Engine) validateGuardianConfig() error {
	active := e.cfg.GuardianFundActivationHeight
	anchor := e.cfg.GuardianFundChainAnchor
	if active == 0 {
		if anchor != (crypto.Hash32{}) {
			return fmt.Errorf("guardian fund genesis anchor configured while activation is disabled")
		}
		return nil
	}
	genesis := e.chain.Genesis()
	if genesis == nil {
		return fmt.Errorf("guardian fund requires canonical genesis")
	}
	if anchor == (crypto.Hash32{}) || genesis.Hash() != anchor {
		return fmt.Errorf("guardian fund chain anchor is not the canonical genesis block hash")
	}
	return nil
}

func (e *Engine) prepareAVMBlock(block *core.Block) (*avm.PreparedBlock, error) {
	prepared, err := e.prepareAVMOnly(block)
	if err != nil {
		return nil, err
	}
	if e.lpodActive(block.Header.Height) {
		prepared.LPoD, _, _, err = e.prepareLPoD(block, "")
		if err != nil {
			return nil, err
		}
	}
	prepared.Sale, err = e.prepareSale(block)
	if err != nil {
		return nil, err
	}
	return prepared, nil
}

func (e *Engine) prepareAVMOnly(block *core.Block) (*avm.PreparedBlock, error) {
	hasAVM := false
	for i := range block.Txs {
		if block.Txs[i].IsAVM() {
			hasAVM = true
			break
		}
	}
	if e.cfg.AVMActivationHeight == 0 || block.Header.Height < e.cfg.AVMActivationHeight {
		if hasAVM {
			return nil, fmt.Errorf("AVM is not active at height %d", block.Header.Height)
		}
		return &avm.PreparedBlock{Height: block.Header.Height, BlockHash: block.Hash()}, nil
	}
	if e.cfg.AVMExecutor == nil {
		return nil, fmt.Errorf("AVM executor is not configured at active height %d", block.Header.Height)
	}
	return e.cfg.AVMExecutor.PrepareBlock(context.Background(), block)
}

// castVote signs and broadcasts a finalization vote for a block.
func (e *Engine) castVote(block *core.Block) error {
	hash := block.Hash()
	voteVersion := e.expectedFinalityVoteVersion(block.Header.Height)
	e.mu.Lock()
	committee, committeeErr := e.finalityCommitteeLocked(block.Header.Height, true)
	if committeeErr == nil && !finalityCommitteeContains(committee, e.localIdentity(block.Header.Height)) {
		committeeErr = fmt.Errorf("local validator is not in the finality committee at height %d", block.Header.Height)
	}
	e.mu.Unlock()
	if committeeErr != nil {
		return committeeErr
	}
	msg := crypto.FinalityVoteMessage(voteVersion, block.Header.Height, hash)
	sig, err := e.cfg.MyKey.Sign(msg)
	if err != nil {
		return err
	}
	vote := FinalizeMsg{
		BlockHash:    hash,
		Height:       block.Header.Height,
		Version:      voteVersion,
		ValidatorPub: e.localIdentity(block.Header.Height),
		Signature:    sig,
	}
	// Process our own vote immediately
	if err := e.handleVote(vote); err != nil {
		return err
	}
	if e.cfg.Store != nil {
		if err := e.cfg.Store.SaveLocalFinalityVote(store.LocalFinalityVote{
			Version: 1, Height: vote.Height, BlockHash: vote.BlockHash,
			Validator: vote.ValidatorPub, Signature: append([]byte(nil), vote.Signature...),
			VoteVersion: vote.Version,
		}); err != nil {
			e.halted.Store(true)
			return fmt.Errorf("finality: persist local vote: %w", err)
		}
	}
	e.mu.Lock()
	copyVote := cloneFinalizeMsg(vote)
	e.latestLocalVote = &copyVote
	e.mu.Unlock()
	if e.cfg.OnVoteCast != nil {
		e.cfg.OnVoteCast(cloneFinalizeMsg(vote))
	}
	return nil
}

// handleVote processes a finalization vote from any validator.
func (e *Engine) handleVote(vote FinalizeMsg) error {
	if vote.Version == 0 {
		vote.Version = crypto.FinalityVoteVersionLegacy
	}
	if vote.Version != e.expectedFinalityVoteVersion(vote.Height) {
		return fmt.Errorf("finality vote version %d is invalid at height %d",
			vote.Version, vote.Height)
	}
	msg := crypto.FinalityVoteMessage(vote.Version, vote.Height, vote.BlockHash)
	if !e.authority(vote.ValidatorPub, vote.Height).Verify(msg, vote.Signature) {
		return fmt.Errorf("invalid vote signature from %s", vote.ValidatorPub.ID())
	}

	// A vote may race its block over P2P. Authenticate it before bounded staging;
	// never persist an equivocation or infer finality until the exact block is
	// accepted canonically. This prevents a valid signature for an invalid
	// candidate block from poisoning the per-height vote index.
	block := e.chain.GetByHeight(vote.Height)
	canonicalKnown := false
	if block != nil {
		if block.Header.Height != vote.Height || block.Hash() != vote.BlockHash {
			e.noteNoncanonicalVote(vote)
			return fmt.Errorf("finality vote does not identify a canonical block at its claimed height")
		}
		canonicalKnown = true
	} else if e.cfg.Store != nil {
		canonicalHash, found, err := e.cfg.Store.GetCanonicalHash(vote.Height)
		if err != nil {
			return fmt.Errorf("finality: read canonical hash for vote height %d: %w", vote.Height, err)
		}
		if found {
			if canonicalHash != vote.BlockHash {
				e.noteNoncanonicalVote(vote)
				return fmt.Errorf("finality vote does not identify a canonical block at its claimed height")
			}
			canonicalKnown = true
		}
	}
	if !canonicalKnown {
		if !e.isKnownValidator(vote.ValidatorPub) {
			return fmt.Errorf("vote from unknown validator %s", vote.ValidatorPub.ID())
		}
		tip := e.chain.Tip()
		if tip == nil {
			return fmt.Errorf("finality vote does not identify a canonical block at its claimed height")
		}
		if vote.Height <= tip.Header.Height {
			e.noteNoncanonicalVote(vote)
			return fmt.Errorf("finality vote does not identify a canonical block at its claimed height")
		}
		if tip.Header.Height > math.MaxUint64-futureVoteWindow ||
			vote.Height > tip.Header.Height+futureVoteWindow {
			return fmt.Errorf("finality vote does not identify a canonical block at its claimed height")
		}
		// Legacy v1 vote messages do not bind height into the signature. Do not
		// let a valid signature for an already-known block be rebound to a future
		// height and staged as though it could identify a different block.
		if e.chain.GetByHash(vote.BlockHash) != nil {
			e.noteNoncanonicalVote(vote)
			return fmt.Errorf("finality vote rebinds a known block hash to another height")
		}
		e.noteNoncanonicalVote(vote)
		key := futureVoteKey{height: vote.Height, hash: vote.BlockHash, pub: vote.ValidatorPub.Hex()}
		e.mu.Lock()
		defer e.mu.Unlock()
		if _, exists := e.futureVotes[key]; exists {
			return fmt.Errorf("duplicate staged finality vote")
		}
		if len(e.futureVotes) >= futureVoteLimit {
			return fmt.Errorf("future finality vote queue is full")
		}
		e.futureVotes[key] = cloneFinalizeMsg(vote)
		return nil
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	epoch := vote.Height / core.EpochLength
	if _, cached := e.voteCommittees[epoch]; !cached && e.cfg.Store != nil {
		persisted, err := e.cfg.Store.LoadFinalityCommitteeSnapshot(epoch)
		if err != nil {
			return fmt.Errorf("finality: load committee snapshot for epoch %d: %w", epoch, err)
		}
		if persisted == nil {
			tip := e.chain.Tip()
			if tip == nil || epoch != tip.Header.Height/core.EpochLength {
				return fmt.Errorf("finality: committee snapshot unavailable for historical epoch %d", epoch)
			}
		}
	}
	committee, err := e.finalityCommitteeLocked(vote.Height, true)
	if err != nil {
		return err
	}
	if !finalityCommitteeContains(committee, vote.ValidatorPub) {
		return fmt.Errorf("vote from non-committee validator %s at height %d",
			vote.ValidatorPub.ID(), vote.Height)
	}
	validatorID := vote.ValidatorPub.Hex()
	if candidates := e.candidateVotesByHeight[vote.Height]; candidates != nil {
		if candidate, found := candidates[validatorID]; found {
			if candidate.hash != vote.BlockHash && candidate.version == crypto.FinalityVoteVersionHeightBound {
				e.persistCandidateEquivocationLocked(vote, candidate)
			}
			delete(candidates, validatorID)
			if len(candidates) == 0 {
				delete(e.candidateVotesByHeight, vote.Height)
			}
		}
	}
	if err := e.checkVoteConflictLocked(vote); err != nil {
		return err
	}
	if e.cfg.Store != nil {
		if err := e.cfg.Store.SaveFinalityVote(store.PersistedFinalityVote{
			Version: 1, Height: vote.Height, BlockHash: vote.BlockHash,
			Validator: vote.ValidatorPub, Signature: append([]byte(nil), vote.Signature...),
			VoteVersion: vote.Version,
		}); err != nil {
			return fmt.Errorf("finality: persist vote at height %d: %w", vote.Height, err)
		}
	}
	if e.votesByHeight[vote.Height] == nil {
		e.votesByHeight[vote.Height] = make(map[string]voteSlot)
	}
	if _, exists := e.votesByHeight[vote.Height][validatorID]; !exists {
		e.votesByHeight[vote.Height][validatorID] = voteSlot{
			hash: vote.BlockHash, signature: append([]byte(nil), vote.Signature...), version: vote.Version,
		}
	}
	if e.finalized[vote.Height] {
		return nil
	}
	if e.votes[vote.BlockHash] == nil {
		e.votes[vote.BlockHash] = make(map[string][]byte)
		// Record the height for this block hash so we can prune by height.
		e.pendingVoteHeight[vote.BlockHash] = vote.Height
	}
	if _, exists := e.votes[vote.BlockHash][validatorID]; !exists {
		e.votes[vote.BlockHash][validatorID] = append([]byte(nil), vote.Signature...)
	}

	// Check if we've reached BFT threshold (2/3 of active validators)
	needed := finalityQuorumSize(committee)
	if len(e.votes[vote.BlockHash]) >= needed {
		certificate := store.FinalityCertificate{
			Version: 1, Height: vote.Height, BlockHash: vote.BlockHash,
			Votes: make([]store.FinalityVote, 0, len(e.votes[vote.BlockHash])),
		}
		for validatorHex, signature := range e.votes[vote.BlockHash] {
			raw, err := hex.DecodeString(validatorHex)
			if err != nil || len(raw) != 32 {
				return fmt.Errorf("finality: corrupt in-memory validator identity")
			}
			certificate.Votes = append(certificate.Votes, store.FinalityVote{
				Validator:   crypto.ValidatorPubKey(raw),
				Signature:   append([]byte(nil), signature...),
				VoteVersion: e.votesByHeight[vote.Height][validatorHex].version,
			})
		}
		if e.cfg.Store != nil {
			if err := e.cfg.Store.SaveFinalityCertificate(certificate); err != nil {
				return fmt.Errorf("finality: persist quorum certificate: %w", err)
			}
		}
		e.finalized[vote.Height] = true
		if e.lpodFinalizedHashes == nil {
			e.lpodFinalizedHashes = make(map[uint64]crypto.Hash32)
		}
		e.lpodFinalizedHashes[vote.Height] = vote.BlockHash
		e.log.Info("block finalized",
			"height", vote.Height,
			"votes", len(e.votes[vote.BlockHash]),
			"needed", needed,
		)
		// Clean up vote records for this block once finalized.
		delete(e.votes, vote.BlockHash)
		delete(e.pendingVoteHeight, vote.BlockHash)
	}

	// Prune vote records and finalized entries for heights far below the
	// current tip to prevent unbounded growth when blocks never reach quorum
	// (e.g. due to network partitions or validator churn).
	// Keep the most recent 256 heights of pending votes and finalized entries.
	const votePruneDepth = store.FinalityVoteJournalDepth
	if vote.Height > votePruneDepth {
		pruneBelow := vote.Height - votePruneDepth
		for bh, ht := range e.pendingVoteHeight {
			if ht < pruneBelow {
				delete(e.votes, bh)
				delete(e.pendingVoteHeight, bh)
			}
		}
		for h := range e.finalized {
			if h < pruneBelow {
				delete(e.lpodFinalizedHashes, h)
				delete(e.finalized, h)
			}
		}
		for h := range e.votesByHeight {
			if h < pruneBelow {
				delete(e.votesByHeight, h)
			}
		}
		for h := range e.candidateVotesByHeight {
			if h < pruneBelow {
				delete(e.candidateVotesByHeight, h)
			}
		}
		for epoch := range e.voteCommittees {
			if epoch < pruneBelow/core.EpochLength {
				delete(e.voteCommittees, epoch)
			}
		}
	}

	return nil
}

// checkVoteConflictLocked records and rejects a validator's second distinct
// height-bound vote. The caller must hold e.mu.
func (e *Engine) checkVoteConflictLocked(vote FinalizeMsg) error {
	validatorID := vote.ValidatorPub.Hex()
	prior, exists := e.votesByHeight[vote.Height][validatorID]
	if !exists && e.cfg.Store != nil {
		persisted, err := e.cfg.Store.LoadFinalityVote(vote.Height, vote.ValidatorPub)
		if err != nil {
			return fmt.Errorf("finality: load prior vote at height %d: %w", vote.Height, err)
		}
		if persisted != nil {
			prior = voteSlot{
				hash: persisted.BlockHash, signature: append([]byte(nil), persisted.Signature...),
				version: persisted.VoteVersion,
			}
			if e.votesByHeight[vote.Height] == nil {
				e.votesByHeight[vote.Height] = make(map[string]voteSlot)
			}
			e.votesByHeight[vote.Height][validatorID] = prior
			exists = true
		}
	}
	if !exists || prior.hash == vote.BlockHash {
		return nil
	}
	if prior.version != crypto.FinalityVoteVersionHeightBound ||
		vote.Version != crypto.FinalityVoteVersionHeightBound {
		// Legacy signatures do not bind the height, so a relayed legacy vote
		// cannot safely prove same-height equivocation.
		return nil
	}
	if e.cfg.Store != nil {
		if err := e.cfg.Store.SaveVoteEquivocationEvidence(store.VoteEquivocationEvidence{
			Version: 1, Height: vote.Height, Validator: vote.ValidatorPub,
			BlockHash1: prior.hash, Signature1: append([]byte(nil), prior.signature...),
			VoteVersion1: prior.version,
			BlockHash2:   vote.BlockHash, Signature2: append([]byte(nil), vote.Signature...),
			VoteVersion2: vote.Version,
		}); err != nil {
			e.halted.Store(true)
			return fmt.Errorf("finality: persist vote equivocation evidence: %w", err)
		}
	}
	e.log.Warn("FINALITY: height-bound vote equivocation rejected; no monetary slash applied",
		"height", vote.Height,
		"validator", vote.ValidatorPub.ID(),
		"hash1", fmt.Sprintf("%x", prior.hash[:]),
		"hash2", fmt.Sprintf("%x", vote.BlockHash[:]),
	)
	return fmt.Errorf("vote equivocation detected for validator %s at height %d",
		vote.ValidatorPub.ID(), vote.Height)
}

// noteNoncanonicalVote records a valid height-bound signature separately from
// the canonical vote index. It may produce equivocation evidence, but can never
// block a later canonical vote from contributing to quorum.
func (e *Engine) noteNoncanonicalVote(vote FinalizeMsg) {
	if vote.Version != crypto.FinalityVoteVersionHeightBound || !e.isKnownValidator(vote.ValidatorPub) {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	validatorID := vote.ValidatorPub.Hex()
	prior, exists := e.votesByHeight[vote.Height][validatorID]
	if !exists && e.cfg.Store != nil {
		persisted, err := e.cfg.Store.LoadFinalityVote(vote.Height, vote.ValidatorPub)
		if err != nil {
			e.log.Warn("could not load prior finality vote while checking a candidate",
				"height", vote.Height, "err", err)
			return
		}
		if persisted != nil {
			prior = voteSlot{
				hash: persisted.BlockHash, signature: append([]byte(nil), persisted.Signature...),
				version: persisted.VoteVersion,
			}
			exists = true
		}
	}
	if exists {
		if prior.hash != vote.BlockHash && prior.version == crypto.FinalityVoteVersionHeightBound {
			e.persistCandidateEquivocationLocked(vote, prior)
		}
		return
	}

	if e.candidateVotesByHeight == nil {
		e.candidateVotesByHeight = make(map[uint64]map[string]voteSlot)
	}
	candidates := e.candidateVotesByHeight[vote.Height]
	if priorCandidate, found := candidates[validatorID]; found {
		if priorCandidate.hash != vote.BlockHash {
			e.persistCandidateEquivocationLocked(vote, priorCandidate)
		}
		return
	}
	count := 0
	for _, perHeight := range e.candidateVotesByHeight {
		count += len(perHeight)
	}
	if count >= candidateVoteLimit {
		e.log.Warn("non-canonical finality candidate queue is full",
			"height", vote.Height, "limit", candidateVoteLimit)
		return
	}
	if candidates == nil {
		candidates = make(map[string]voteSlot)
		e.candidateVotesByHeight[vote.Height] = candidates
	}
	candidates[validatorID] = voteSlot{
		hash: vote.BlockHash, signature: append([]byte(nil), vote.Signature...), version: vote.Version,
	}
}

// Candidate evidence is advisory until the candidate block is canonical.
// Failure to persist it must not halt the node or consume the canonical slot.
func (e *Engine) persistCandidateEquivocationLocked(vote FinalizeMsg, prior voteSlot) {
	if prior.version != crypto.FinalityVoteVersionHeightBound || e.cfg.Store == nil {
		return
	}
	existing, err := e.cfg.Store.LoadVoteEquivocationEvidence(vote.Height, vote.ValidatorPub)
	if err != nil {
		e.log.Warn("could not load finality candidate equivocation evidence",
			"height", vote.Height, "err", err)
		return
	}
	if existing != nil {
		return
	}
	if err := e.cfg.Store.SaveVoteEquivocationEvidence(store.VoteEquivocationEvidence{
		Version: 1, Height: vote.Height, Validator: vote.ValidatorPub,
		BlockHash1: prior.hash, Signature1: append([]byte(nil), prior.signature...),
		VoteVersion1: prior.version,
		BlockHash2:   vote.BlockHash, Signature2: append([]byte(nil), vote.Signature...),
		VoteVersion2: vote.Version,
	}); err != nil {
		e.log.Warn("could not persist finality candidate equivocation evidence",
			"height", vote.Height, "err", err)
		return
	}
	e.log.Warn("FINALITY: non-canonical vote equivocation candidate stored; no monetary slash applied",
		"height", vote.Height,
		"validator", vote.ValidatorPub.ID(),
		"hash1", fmt.Sprintf("%x", prior.hash[:]),
		"hash2", fmt.Sprintf("%x", vote.BlockHash[:]),
	)
}

func (e *Engine) restoreFinalityCertificate() error {
	if e.cfg.Store == nil {
		if e.cfg.FinalityMigration != nil || len(e.cfg.FinalityMigrationTrustAuthorities) != 0 {
			return fmt.Errorf("finality: migration configured without a durable store")
		}
		return nil
	}
	certificate, err := e.cfg.Store.LoadFinalityCertificate()
	if err != nil {
		return err
	}
	if certificate == nil {
		if e.cfg.FinalityMigration != nil || len(e.cfg.FinalityMigrationTrustAuthorities) != 0 {
			return fmt.Errorf("finality: migration configured without its durable certificate")
		}
		return nil
	}
	tip := e.chain.Tip()
	if tip == nil || certificate.Height > tip.Header.Height {
		return fmt.Errorf("finality: certificate is above the canonical tip")
	}
	if certificate.Height == tip.Header.Height {
		if tip.Hash() != certificate.BlockHash {
			return fmt.Errorf("finality: certificate does not match the canonical tip")
		}
	} else {
		// A quorum certificate can legitimately lag behind the tip: blocks
		// continue to be produced while votes are still being collected.
		// The in-memory chain retains only recent blocks, so verify the
		// historical binding against the strict durable height index and
		// the serialized block body instead of treating a missing in-memory
		// block as evidence of a fork.
		storedTipHash, storedTipHeight, err := e.cfg.Store.GetTip()
		if err != nil {
			return fmt.Errorf("finality: read stored tip: %w", err)
		}
		if storedTipHeight != tip.Header.Height || storedTipHash != tip.Hash() {
			return fmt.Errorf("finality: stored tip does not match the canonical chain")
		}
		indexedHash, found, err := e.cfg.Store.GetCanonicalHash(certificate.Height)
		if err != nil {
			return fmt.Errorf("finality: read canonical height index: %w", err)
		}
		if !found || indexedHash != certificate.BlockHash {
			return fmt.Errorf("finality: certificate does not match the canonical height index")
		}
		raw, err := e.cfg.Store.GetRawBlock(certificate.BlockHash)
		if err != nil {
			return fmt.Errorf("finality: read certified canonical block body: %w", err)
		}
		if raw == nil {
			return fmt.Errorf("finality: certified canonical block body unavailable")
		}
		var block core.Block
		if err := json.Unmarshal(raw, &block); err != nil {
			return fmt.Errorf("finality: decode certified canonical block: %w", err)
		}
		if block.Header.Height != certificate.Height || block.Hash() != certificate.BlockHash {
			return fmt.Errorf("finality: certified block body does not match the canonical height index")
		}
	}
	var committeeSnapshot finalityCommittee
	if migration := e.cfg.FinalityMigration; migration != nil {
		if certificate.Height < migration.CertificateHeight ||
			(certificate.Height == migration.CertificateHeight && certificate.BlockHash != migration.CertificateBlockHash) {
			return fmt.Errorf("finality migration: certificate binding mismatch")
		}
		migrationCommittee, err := e.verifyFinalityCommitteeMigration()
		if err != nil {
			return err
		}
		if certificate.Height == migration.CertificateHeight {
			committeeSnapshot = finalityCommittee{
				validators:   migrationCommittee,
				thresholdPPM: uint32(math.Round(e.cfg.BFTThreshold * 1_000_000)),
			}
		} else {
			// The signed migration authorizes only the historical block. After
			// the latest certificate advances, require the newer epoch's
			// persisted committee rather than the migration or live registry.
			epoch := certificate.Height / core.EpochLength
			persisted, err := e.cfg.Store.LoadFinalityCommitteeSnapshot(epoch)
			if err != nil {
				return fmt.Errorf("finality: load successor committee for epoch %d: %w", epoch, err)
			}
			if persisted == nil {
				return fmt.Errorf("finality: successor certificate has no persisted committee for epoch %d", epoch)
			}
			committeeSnapshot = finalityCommittee{
				validators: persisted.Validators, thresholdPPM: persisted.BFTThresholdPPM,
			}
		}
	} else if len(e.cfg.FinalityMigrationTrustAuthorities) != 0 {
		return fmt.Errorf("finality: migration authorities configured without a migration file")
	} else {
		e.mu.Lock()
		var err error
		committeeSnapshot, err = e.finalityCommitteeLocked(certificate.Height, false)
		e.mu.Unlock()
		if err != nil {
			return err
		}
	}
	committee := make(map[string]bool, len(committeeSnapshot.validators))
	for _, validator := range committeeSnapshot.validators {
		committee[validator.Hex()] = true
	}
	needed := finalityQuorumSize(committeeSnapshot)
	seen := make(map[string]bool, len(certificate.Votes))
	for _, vote := range certificate.Votes {
		id := vote.Validator.Hex()
		voteVersion := vote.VoteVersion
		if voteVersion == 0 {
			voteVersion = crypto.FinalityVoteVersionLegacy
		}
		if voteVersion != e.expectedFinalityVoteVersion(certificate.Height) {
			return fmt.Errorf("finality: certificate vote uses version %d at height %d",
				voteVersion, certificate.Height)
		}
		message := crypto.FinalityVoteMessage(voteVersion, certificate.Height, certificate.BlockHash)
		if !committee[id] || seen[id] || !e.authority(vote.Validator, certificate.Height).Verify(message, vote.Signature) {
			return fmt.Errorf("finality: invalid, duplicate, or non-committee certificate vote")
		}
		seen[id] = true
	}
	if len(seen) < needed {
		return fmt.Errorf("finality: certificate has %d votes, need %d", len(seen), needed)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.finalized[certificate.Height] = true
	if e.lpodFinalizedHashes == nil {
		e.lpodFinalizedHashes = make(map[uint64]crypto.Hash32)
	}
	e.lpodFinalizedHashes[certificate.Height] = certificate.BlockHash
	return nil
}

func (e *Engine) restoreFinalityVotes() error {
	if e.cfg.Store == nil {
		return nil
	}
	tip := e.chain.Tip()
	if tip == nil {
		return fmt.Errorf("finality: cannot restore votes without a canonical tip")
	}
	currentEpoch := tip.Header.Height / core.EpochLength
	const votePruneDepth = store.FinalityVoteJournalDepth
	minHeight := uint64(0)
	if tip.Header.Height >= votePruneDepth {
		minHeight = tip.Header.Height - votePruneDepth + 1
	}
	votes, err := e.cfg.Store.LoadFinalityVotes(minHeight, tip.Header.Height)
	if err != nil {
		return err
	}
	for _, persisted := range votes {
		epoch := persisted.Height / core.EpochLength
		committeeSnapshot, err := e.cfg.Store.LoadFinalityCommitteeSnapshot(epoch)
		if err != nil {
			return fmt.Errorf("restore finality committee at epoch %d: %w", epoch, err)
		}
		if committeeSnapshot == nil && epoch != currentEpoch {
			// Old vote journals may predate committee snapshots. Never replay
			// them against the current epoch's committee.
			continue
		}
		voteVersion := persisted.VoteVersion
		if voteVersion == 0 {
			voteVersion = crypto.FinalityVoteVersionLegacy
		}
		if voteVersion != e.expectedFinalityVoteVersion(persisted.Height) {
			return fmt.Errorf("persisted vote version %d does not match fork rules at height %d",
				voteVersion, persisted.Height)
		}
		vote := FinalizeMsg{
			Height: persisted.Height, BlockHash: persisted.BlockHash,
			Version: voteVersion, ValidatorPub: persisted.Validator,
			Signature: append([]byte(nil), persisted.Signature...),
		}
		message := crypto.FinalityVoteMessage(vote.Version, vote.Height, vote.BlockHash)
		if !e.authority(vote.ValidatorPub, vote.Height).Verify(message, vote.Signature) {
			return fmt.Errorf("persisted vote signature is invalid at height %d", vote.Height)
		}
		block := e.chain.GetByHeight(vote.Height)
		canonical := block != nil && block.Header.Height == vote.Height && block.Hash() == vote.BlockHash
		if block == nil {
			canonicalHash, found, err := e.cfg.Store.GetCanonicalHash(vote.Height)
			if err != nil {
				return fmt.Errorf("restore finality vote: read canonical hash at height %d: %w", vote.Height, err)
			}
			canonical = found && canonicalHash == vote.BlockHash
		}
		if !canonical {
			// A vote from a block removed by a canonical rollback is never
			// restored into a new quorum or used to authorize a different tip.
			continue
		}
		if err := e.handleVote(vote); err != nil {
			return fmt.Errorf("restore finality vote at height %d: %w", vote.Height, err)
		}
	}
	return nil
}

func cloneFinalizeMsg(vote FinalizeMsg) FinalizeMsg {
	vote.Signature = append([]byte(nil), vote.Signature...)
	return vote
}

func (e *Engine) replayFutureVotes(block *core.Block) {
	if block == nil {
		return
	}
	var replay []FinalizeMsg
	e.mu.Lock()
	for key, vote := range e.futureVotes {
		switch {
		case key.height < block.Header.Height:
			delete(e.futureVotes, key)
		case key.height == block.Header.Height:
			delete(e.futureVotes, key)
			if key.hash == block.Hash() {
				replay = append(replay, vote)
			}
		}
	}
	e.mu.Unlock()
	for _, vote := range replay {
		if err := e.handleVote(vote); err != nil {
			e.log.Warn("staged finality vote rejected after canonical block arrival",
				"height", vote.Height, "err", err)
		}
	}
}

func (e *Engine) restoreLocalFinalityVote() error {
	if e.cfg.Store == nil {
		return nil
	}
	vote, err := e.cfg.Store.LoadLocalFinalityVote()
	if err != nil || vote == nil {
		return err
	}
	if !e.isKnownValidator(vote.Validator) {
		return fmt.Errorf("local vote signer is not a current validator")
	}
	voteVersion := vote.VoteVersion
	if voteVersion == 0 {
		voteVersion = crypto.FinalityVoteVersionLegacy
	}
	if voteVersion != e.expectedFinalityVoteVersion(vote.Height) {
		return fmt.Errorf("local vote uses version %d at height %d, expected %d",
			voteVersion, vote.Height, e.expectedFinalityVoteVersion(vote.Height))
	}
	message := crypto.FinalityVoteMessage(voteVersion, vote.Height, vote.BlockHash)
	if !e.authority(vote.Validator, vote.Height).Verify(message, vote.Signature) {
		return fmt.Errorf("local vote signature is invalid")
	}
	if err := e.verifyLocalVoteAncestry(vote.Height, vote.BlockHash); err != nil {
		return err
	}
	if tip := e.chain.Tip(); tip == nil {
		return fmt.Errorf("local vote restore requires a canonical tip")
	} else if vote.Height/core.EpochLength != tip.Header.Height/core.EpochLength {
		snapshot, err := e.cfg.Store.LoadFinalityCommitteeSnapshot(vote.Height / core.EpochLength)
		if err != nil {
			return fmt.Errorf("load local vote committee snapshot: %w", err)
		}
		if snapshot == nil {
			return fmt.Errorf("local vote committee snapshot unavailable for historical epoch")
		}
	}
	restored := FinalizeMsg{
		Height: vote.Height, BlockHash: vote.BlockHash,
		Version: voteVersion, ValidatorPub: vote.Validator, Signature: append([]byte(nil), vote.Signature...),
	}
	e.mu.Lock()
	committee, err := e.finalityCommitteeLocked(vote.Height, true)
	if err != nil {
		e.mu.Unlock()
		return err
	}
	if !finalityCommitteeContains(committee, vote.Validator) {
		e.mu.Unlock()
		return fmt.Errorf("local vote signer is not in the persisted finality committee")
	}
	if e.votesByHeight[vote.Height] == nil {
		e.votesByHeight[vote.Height] = make(map[string]voteSlot)
	}
	validatorID := vote.Validator.Hex()
	if prior, exists := e.votesByHeight[vote.Height][validatorID]; exists &&
		(prior.hash != vote.BlockHash || prior.version != voteVersion) {
		e.mu.Unlock()
		return fmt.Errorf("local finality vote conflicts with restored vote index at height %d", vote.Height)
	}
	e.votesByHeight[vote.Height][validatorID] = voteSlot{
		hash: vote.BlockHash, signature: append([]byte(nil), vote.Signature...), version: voteVersion,
	}
	e.latestLocalVote = &restored
	e.mu.Unlock()
	if err := e.cfg.Store.SaveFinalityVote(store.PersistedFinalityVote{
		Version: 1, Height: vote.Height, BlockHash: vote.BlockHash,
		Validator: vote.Validator, Signature: append([]byte(nil), vote.Signature...),
		VoteVersion: voteVersion,
	}); err != nil {
		return err
	}
	if tip := e.chain.Tip(); tip != nil &&
		vote.Height/core.EpochLength == tip.Header.Height/core.EpochLength {
		return e.handleVote(restored)
	}
	return nil
}

// verifyLocalVoteAncestry uses the durable tip and block bodies, not a single
// height-index lookup, to prove that the voted block is an ancestor of the
// current durable tip. Height indexes can remain stale after a tip rollback.
func (e *Engine) verifyLocalVoteAncestry(voteHeight uint64, voteHash crypto.Hash32) error {
	if e.cfg.Store == nil {
		return fmt.Errorf("local vote cannot be verified without durable storage")
	}
	tipHash, tipHeight, err := e.cfg.Store.GetTip()
	if err != nil {
		return fmt.Errorf("read durable tip for local vote: %w", err)
	}
	if tipHash == (crypto.Hash32{}) || tipHeight < voteHeight {
		return fmt.Errorf("local vote is above the durable tip")
	}
	memoryTip := e.chain.Tip()
	if memoryTip == nil || memoryTip.Header.Height != tipHeight || memoryTip.Hash() != tipHash {
		return fmt.Errorf("durable tip does not match the in-memory canonical tip")
	}

	hash := tipHash
	for height := tipHeight; ; height-- {
		indexedHash, found, err := e.cfg.Store.GetCanonicalHash(height)
		if err != nil {
			return fmt.Errorf("read canonical height index %d for local vote ancestry: %w", height, err)
		}
		if !found || indexedHash != hash {
			return fmt.Errorf("canonical height index %d conflicts with durable tip ancestry", height)
		}
		raw, err := e.cfg.Store.GetRawBlock(hash)
		if err != nil {
			return fmt.Errorf("read block %x in local vote ancestry: %w", hash[:8], err)
		}
		if raw == nil {
			return fmt.Errorf("block %x in local vote ancestry is unavailable", hash[:8])
		}
		var block core.Block
		if err := json.Unmarshal(raw, &block); err != nil {
			return fmt.Errorf("decode block %x in local vote ancestry: %w", hash[:8], err)
		}
		if block.Header.Height != height || block.Hash() != hash {
			return fmt.Errorf("block body at height %d conflicts with durable tip ancestry", height)
		}
		if height == voteHeight {
			if hash != voteHash {
				return fmt.Errorf("local vote block is not an ancestor of the durable tip")
			}
			return nil
		}
		if height == 0 {
			return fmt.Errorf("local vote height is below durable genesis")
		}
		hash = block.Header.PrevHash
	}
}

// LatestLocalVote returns the latest durable vote produced by this node, if
// it still identifies a block in the canonical chain.
func (e *Engine) LatestLocalVote() (FinalizeMsg, bool) {
	// Canonical transitions update the in-memory chain before the durability
	// callback commits the matching tip. Serialize the ancestry check with that
	// transition so a transient memory/disk mismatch cannot halt consensus.
	// Match tick's lock order: productionMu before mu.
	e.productionMu.Lock()
	defer e.productionMu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.latestLocalVote == nil {
		return FinalizeMsg{}, false
	}
	if err := e.verifyLocalVoteAncestry(e.latestLocalVote.Height, e.latestLocalVote.BlockHash); err != nil {
		// A previously signed vote that is no longer on the durable chain is a
		// signing-safety violation. Stop consensus until a safe restart/recovery;
		// never rebroadcast it or sign over the same height on another fork.
		e.log.Error("local finality vote ancestry verification failed; consensus halted",
			"vote_height", e.latestLocalVote.Height,
			"vote_hash", fmt.Sprintf("%x", e.latestLocalVote.BlockHash[:]),
			"verification_error", err)
		e.halted.Store(true)
		return FinalizeMsg{}, false
	}
	return cloneFinalizeMsg(*e.latestLocalVote), true
}

// proposerAt returns the validator that should propose at round r (round-robin).
func (e *Engine) proposerAt(round uint32) crypto.ValidatorPubKey {
	vs := e.activeValidators()
	if len(vs) == 0 {
		return nil
	}
	return vs[int(round)%len(vs)]
}

// isKnownValidator returns true if pub is in the current active validator set.
func (e *Engine) isKnownValidator(pub crypto.ValidatorPubKey) bool {
	for _, v := range e.activeValidators() {
		if v.Equals(pub) {
			return true
		}
	}
	return false
}

// NewBlockCh returns the channel for submitting incoming P2P blocks.
func (e *Engine) NewBlockCh() chan<- *core.Block { return e.newBlockCh }

// SubmitIncomingBlock submits a peer block and waits for the consensus engine
// to accept or reject it. P2P sync must not mark a block as processed merely
// because it was queued: consensus may reject it asynchronously.
func (e *Engine) SubmitIncomingBlock(block *core.Block) error {
	if block == nil {
		return errors.New("cannot submit a nil incoming block")
	}
	result := make(chan error, 1)
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()

	select {
	case e.submittedBlockCh <- incomingBlockSubmission{block: block, result: result}:
	case <-timer.C:
		return fmt.Errorf("timed out queueing incoming block at height %d", block.Header.Height)
	}
	select {
	case err := <-result:
		return err
	case <-timer.C:
		return fmt.Errorf("timed out waiting for consensus result at height %d", block.Header.Height)
	}
}

// NewVoteCh returns the channel for submitting incoming P2P votes.
func (e *Engine) NewVoteCh() chan<- FinalizeMsg { return e.newVoteCh }

// ProducedCh returns the channel from which produced blocks can be read for broadcast.
func (e *Engine) ProducedCh() <-chan *core.Block { return e.producedCh }

// IsFinalized returns true if a block at height h has been finalized.
func (e *Engine) IsFinalized(height uint64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.finalized[height]
}

// Chain returns the engine's chain (for testing and API use).
func (e *Engine) Chain() *core.Chain { return e.chain }

// ProposerAt returns the validator that should propose at round r (exported for testing).
func (e *Engine) ProposerAt(round uint32) crypto.ValidatorPubKey {
	return e.proposerAt(round)
}

// Registry returns the validator registry (may be nil for legacy static config).
func (e *Engine) Registry() *core.ValidatorRegistry { return e.cfg.Registry }

// HandleVote processes a finalization vote (exported for testing and P2P).
func (e *Engine) HandleVote(vote FinalizeMsg) error {
	return e.handleVote(vote)
}

// blockKeyImageCheck detects duplicate key images across ALL transactions in a
// block.  TxVerifier.VerifyTx only catches duplicates within a single
// transaction; two distinct txs in the same block can each carry the same key
// image and both pass per-tx verification.  This function closes that gap by
// collecting every key image from every spending transaction in the block and
// rejecting the block if any appears more than once.
func blockKeyImageCheck(block *core.Block) error {
	seen := make(map[crypto.KeyImage]int) // ki → first tx index
	for txIdx, tx := range block.Txs {
		if tx.IsCoinbase() || tx.IsStake() {
			continue
		}
		for _, inp := range tx.Inputs {
			if first, dup := seen[inp.KeyImage]; dup {
				return fmt.Errorf(
					"block %d: duplicate key image %x in tx[%d] already seen in tx[%d]",
					block.Header.Height, inp.KeyImage[:8], txIdx, first,
				)
			}
			seen[inp.KeyImage] = txIdx
		}
	}
	return nil
}
