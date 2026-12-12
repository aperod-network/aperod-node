// Package api provides the Aperod JSON-RPC 2.0 API server.
// Methods follow the apr_ namespace convention.
package api

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aperod/aperod/avm"
	"github.com/aperod/aperod/config"
	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

// utxoCacheEntry holds a serialized /address/{addr}/utxos response body and
// an expiry timestamp.  Entries are stored in Server.utxoAddrCache and evicted
// lazily on next access after they expire.
type utxoCacheEntry struct {
	body      []byte
	expiresAt time.Time
}

const (
	maxUTXOAddrCacheEntries = 128
	maxUTXOAddrCacheBytes   = 32 << 20
)

// boundedUTXOAddrCache keeps the public address-scan response cache bounded
// even when callers vary addresses or view keys. Expired entries are swept on
// writes, and the byte/entry ceilings prevent high-cardinality requests from
// growing process memory without limit.
type boundedUTXOAddrCache struct {
	mu      sync.Mutex
	entries map[string]*utxoCacheEntry
	bytes   int
}

func (c *boundedUTXOAddrCache) load(key string, now time.Time) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry := c.entries[key]
	if entry == nil {
		return nil, false
	}
	if !now.Before(entry.expiresAt) {
		c.deleteLocked(key)
		return nil, false
	}
	return entry.body, true
}

func (c *boundedUTXOAddrCache) store(key string, entry *utxoCacheEntry, now time.Time) {
	if entry == nil || !now.Before(entry.expiresAt) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]*utxoCacheEntry)
	}
	c.pruneExpiredLocked(now)
	c.deleteLocked(key)
	if len(entry.body) > maxUTXOAddrCacheBytes {
		return
	}
	for len(c.entries) >= maxUTXOAddrCacheEntries ||
		c.bytes+len(entry.body) > maxUTXOAddrCacheBytes {
		if !c.evictOldestLocked() {
			return
		}
	}
	body := append([]byte(nil), entry.body...)
	c.entries[key] = &utxoCacheEntry{body: body, expiresAt: entry.expiresAt}
	c.bytes += len(body)
}

func (c *boundedUTXOAddrCache) clear() {
	c.mu.Lock()
	c.entries = nil
	c.bytes = 0
	c.mu.Unlock()
}

func (c *boundedUTXOAddrCache) pruneExpiredLocked(now time.Time) {
	for key, entry := range c.entries {
		if !now.Before(entry.expiresAt) {
			c.deleteLocked(key)
		}
	}
}

func (c *boundedUTXOAddrCache) deleteLocked(key string) {
	if entry := c.entries[key]; entry != nil {
		c.bytes -= len(entry.body)
		delete(c.entries, key)
	}
}

func (c *boundedUTXOAddrCache) evictOldestLocked() bool {
	var oldestKey string
	var oldestExpiry time.Time
	found := false
	for key, entry := range c.entries {
		if !found || entry.expiresAt.Before(oldestExpiry) {
			oldestKey = key
			oldestExpiry = entry.expiresAt
			found = true
		}
	}
	if found {
		c.deleteLocked(oldestKey)
	}
	return found
}

// utxoCacheTTL is how long a cached /address/{addr}/utxos response is kept.
// The mint-UTXO monitor polls every 5 minutes, so a 90-second TTL means at
// most one live scan per address per monitor cycle instead of one per call.
const utxoCacheTTL = 90 * time.Second

// Server is the JSON-RPC 2.0 HTTP server.
type Server struct {
	saleMigration                      *store.SaleMigration
	saleProducerReady                  func() bool
	saleFinalized                      func(uint64, crypto.Hash32) bool
	lpodMigration                      *store.LPoDMigration
	stakeCollateralMigrationGenesis    crypto.Hash32
	stakeCollateralMigrationActivation uint64
	genesisVestingHeight               uint64
	validatorAuthorityFork             *core.ValidatorAuthorityFork
	mainnetIdentity                    *mainnetGenesisIdentity
	lpodFinalized                      func(uint64, crypto.Hash32) bool
	addr                               string
	chain                              *core.Chain
	mempool                            *core.Mempool
	utxos                              *core.UTXOSet
	registry                           *core.ValidatorRegistry    // live PoS validator registry (optional)
	myKey                              *crypto.LockedValidatorKey // node's own validator key for admin stake ops (optional)
	blockStore                         *store.DB                  // optional: LevelDB store for pruned-block fallback
	chainDBExportMu                    sync.Mutex
	log                                *slog.Logger
	mux                                *http.ServeMux
	hub                                *Hub
	apiKey                             string   // empty fails closed for privileged operations
	corsOrigins                        []string // empty = do not grant cross-origin browser access
	rateLimiter                        *RateLimiter

	// utxoAudit holds the latest background UTXO-store audit result,
	// pushed by cmd/node via SetUTXOAuditResult and served on
	// /api/v1/admin/utxo-audit.  Guarded by utxoAuditMu.
	utxoAuditMu             sync.Mutex
	utxoAudit               *UTXOAuditResult
	walletSnapshotCaptureMu sync.RWMutex
	walletSnapshotCapture   func() (*store.WalletReadSnapshot, error)
	walletSnapshots         *walletSnapshotManager
	lpodAuditDailyMu        sync.Mutex
	dailyJobs               dailyJobService
	peerCounter             func() int   // optional; wired to p2p.Host.PeerCount by cmd/node
	pendingHandshakeCounter func() int64 // optional; wired to p2p.Host.PendingHandshakes by cmd/node
	reconnectBackoffFlag    func() bool  // optional; wired to p2p.Host.ReconnectBackoffActive by cmd/node
	// tsRejectedCounter returns the count of blocks rejected by the timejacking guard.
	// Wired from consensus.Engine.TimestampRejectedCount in cmd/node after engine start.
	tsRejectedCounter func() int64

	// mintScheduler schedules an admin mint for inclusion in the next produced
	// block and blocks until it is committed (returning the tx hash hex and
	// inclusion height) or the timeout expires.  Wired from
	// consensus.Engine.ScheduleAdminMint in cmd/node after engine start.
	// nil = this node is not an active validator; admin mints are refused.
	mintScheduler func(idempotencyKey, addr string, amountNAPR uint64, timeout time.Duration) (string, uint64, error)
	rewardAddress string

	banListFn func() []BanEntry                          // optional; wired to p2p.Host.ListBans by cmd/node
	banLiftFn func(string) bool                          // optional; wired to p2p.Host.LiftBan by cmd/node
	banAddFn  func(addr, reason string, d time.Duration) // optional; wired to p2p.Host.Ban by cmd/node

	// banEventFn returns peer-ban events since a given time.
	// Wired to p2p.Host.GetBanEvents by cmd/node.
	banEventFn func(since time.Time) []BanEventEntry

	// whitelistExemptFn returns whitelist-exemption events since a given time.
	// Wired to p2p.Host.GetWhitelistExemptions by cmd/node.
	whitelistExemptFn func(since time.Time) []WhitelistExemptionEntry

	// peerListFn returns a snapshot of all currently connected peers with
	// their heights and direction.  Wired to p2p.Host.GetPeerList by cmd/node.
	// Optional — GET /api/v1/network/peers returns 503 when not wired.
	peerListFn func() []PeerListEntry

	// stallEventFn returns block-fetch stall events since a given time.
	// Wired to p2p.Host.GetStallEvents by cmd/node.
	stallEventFn func(since time.Time) []StallEventEntry

	// bootnodeWarnEventFn returns malformed/stale bootnode warning events since
	// a given time.  Wired to p2p.Host.GetBootnodeWarnEvents by cmd/node.
	bootnodeWarnEventFn func(since time.Time) []BootnodeWarnEntry

	// duplicateIdentityEventFn returns duplicate-identity fingerprint conflict
	// events since a given time.
	// Wired to p2p.Host.GetDuplicateIdentityEvents by cmd/node.
	duplicateIdentityEventFn func(since time.Time) []DuplicateIdentityEntry

	// peerWhitelist holds the parsed peer_whitelist entries from node.yaml.
	// Stored so /api/v1/status can report them to operators.
	peerWhitelist []string

	// whitelistGetFn / whitelistAddFn / whitelistRemoveFn are wired to
	// p2p.Host.GetPeerWhitelist / AddToWhitelist / RemoveFromWhitelist by
	// cmd/node after the P2P layer is started.  Optional — the whitelist
	// endpoints return 503 when not wired.
	whitelistGetFn    func() []string
	whitelistAddFn    func(string) error
	whitelistRemoveFn func(string) (bool, error)

	// allowedPeersGetFn / allowedPeersAddFn / allowedPeersRemoveFn are wired to
	// p2p.Host.GetAllowedPeers / AddAllowedPeer / RemoveAllowedPeer by cmd/node
	// for live validator P2P admission/revocation without restarting the node.
	allowedPeersGetFn    func() []string
	allowedPeersAddFn    func(string) error
	allowedPeersRemoveFn func(string) (bool, error)

	// p2pKeepaliveGetFn returns the current live keepalive Ping interval.
	// Wired to p2p.Host.GetKeepaliveInterval by cmd/node.
	// Optional — GET /api/v1/network/p2p-config returns 503 when not wired.
	p2pKeepaliveGetFn func() time.Duration
	// p2pKeepaliveSetFn updates the live keepalive Ping interval.
	// Returns an error when the value is outside the allowed [1s, 15s] range.
	// Wired to p2p.Host.SetKeepaliveInterval by cmd/node.
	// Optional — POST /api/v1/network/p2p-config returns 503 when not wired.
	p2pKeepaliveSetFn func(time.Duration) error
	// p2pKeepalivePersistFn writes the new keepalive interval back to
	// node.yaml (atomic tmp+rename) so it survives a node restart.
	// Wired to cmd/node persistKeepaliveInterval.  Optional — when not
	// wired, POST updates only the live value and reports persisted:false.
	p2pKeepalivePersistFn func(time.Duration) error
	// p2pKeepaliveYAMLFn re-reads node.yaml and returns the persisted
	// keepalive interval, so GET can report live vs persisted drift.
	// Optional — when not wired the yaml fields are omitted from GET.
	p2pKeepaliveYAMLFn func() (time.Duration, error)

	// p2pBadBlockBanThreshold is the configured rogue-fork ban threshold
	// (number of out-of-range blocks before a peer is banned).
	// Set via SetP2PBanConfig after the P2P host is started.
	p2pBadBlockBanThreshold int
	// p2pBadBlockBanDurationSecs is BadBlockBanDuration in whole seconds.
	// Set via SetP2PBanConfig after the P2P host is started.
	p2pBadBlockBanDurationSecs int64
	// p2pBadBlockHeightLead is how many blocks ahead of our tip a peer's
	// block height must be before it counts as an out-of-range strike.
	// Set via SetP2PBanConfig after the P2P host is started.
	p2pBadBlockHeightLead uint64
	// p2pBanGetFn returns the current LIVE wrong-fork ban parameters.
	// Wired to p2p.Host.GetBanConfig by cmd/node.  Optional — when not
	// wired, GET falls back to the static SetP2PBanConfig values.
	p2pBanGetFn func() (int, time.Duration, uint64)
	// p2pBanSetFn updates the live wrong-fork ban parameters without a
	// restart.  Wired to p2p.Host.SetBanConfig by cmd/node.  Optional —
	// POST returns 503 for ban fields when not wired.
	p2pBanSetFn func(int, time.Duration, uint64) error

	// P2P identity fields — set via SetNodeIdentity after TLS key is loaded.
	tlsFingerprint string // SHA-256 fingerprint of the node's TLS certificate
	p2pListenAddr  string // TCP listen address for P2P (e.g. "0.0.0.0:30303")
	nodeID         string // hex node ID derived from the validator public key

	// pruningMode is "light" or "archive" (default "archive").
	// Set via SetPruningMode so the API can hint about pruned UTXOs.
	pruningMode string

	// keepBlocks is the number of recent blocks whose full data is retained
	// (cfg.Pruning.KeepBlocks).  Used by restUTXO to compute blocks_until_pruned.
	keepBlocks uint64

	// txTotal is an O(1) cached total non-coinbase tx count.
	// Updated atomically so no lock is needed in hot paths.
	txTotal int64

	// syncing is 1 while the node is loading blocks from disk on startup,
	// and 0 once it is fully ready.  Changed atomically — no lock needed.
	// Default is 1 (syncing) so callers see the correct state before SetReady.
	syncing int32

	// utxoRebuilding is 1 for ~90 s after startup to signal that the UTXO
	// index is still settling even though block loading has completed.
	// During this window wallets should not interpret a 0 balance or empty
	// UTXO list as proof that funds are gone.  Cleared by SetUTXOReady().
	// Default is 1 so every restart begins with the flag set.
	utxoRebuilding int32

	// startupRescue is 1 for the lifetime of the process when the node used
	// the rescue snapshot path at startup (UTXO-count mismatch in the primary
	// snapshot, falling back to a tail scan from the rescue snapshot height).
	// Never cleared — operators can query /api/v1/status at any time to check
	// whether the current process recovered via the rescue path.
	startupRescue int32

	// phantomKICount is the number of key images found in the startup snapshot
	// that are absent from the persistent LevelDB key-image index.  These
	// "phantom" entries arise when an OOM kill saves a snapshot that includes
	// in-flight mempool key images that were never confirmed on-chain.  Each
	// phantom entry marks a live UTXO as "spent" even though it is active,
	// blocking all withdrawal attempts for that address until the operator
	// runs --rebuild-key-images.  Set once by cmd/node after snapshot restore;
	// 0 means no phantom entries were detected.
	phantomKICount int64

	// syncingHeight and tipHeight track startup block-scan progress so that
	// /api/v1/status can report how far along the replay is.
	// syncingHeight is the last block processed; tipHeight is the total to load.
	// Both are updated atomically by SetSyncProgress in cmd/node/main.go.
	syncingHeight uint64
	tipHeight     uint64

	// storeMissingBlocks is the number of heights in the in-memory window
	// (startLoad..tipHeight) for which no block was found in the LevelDB
	// store at startup.  Set once by SetStoreMissingBlocks immediately after
	// loadRecentBlocksFromStore; 0 means no gaps detected.
	storeMissingBlocks uint64

	// storeMissingFirstBlock and storeMissingLastBlock are the lowest and
	// highest heights at which missing blocks were detected during the startup
	// window scan. Both are 0 when storeMissingBlocks is 0.
	storeMissingFirstBlock uint64
	storeMissingLastBlock  uint64

	// utxoStoreMissing is the number of unspent transaction outputs in the
	// sampled tail of the chain whose u/ (UTXO store) LevelDB entry is absent.
	// Set once by SetUTXOStoreMissing after the startup gap sample in
	// cmd/node/main.go.  0 means the store looks healthy; > 0 means the
	// operator should run --repair-db before any withdrawal is attempted.
	utxoStoreMissing int64

	// snapshotMu guards the snapshot status fields below.
	snapshotMu sync.Mutex
	// lastSnapshotHeight is the block height of the most recently saved snapshot.
	// Zero until the first successful save this session.
	lastSnapshotHeight uint64
	// lastSnapshotSavedAt is the wall-clock time when the last successful
	// snapshot save completed.  IsZero() until first success.
	lastSnapshotSavedAt time.Time
	// lastSnapshotErrStr is the error from the most recent failed save attempt.
	// Empty when the last attempt succeeded or no attempt has been made.
	lastSnapshotErrStr string
	// lastSnapshotSaveDurMs is the wall-clock milliseconds taken by the most
	// recent successful snapshot save.  Zero until the first timed save.
	lastSnapshotSaveDurMs int64
	// lastSnapshotTimeoutSec is the effective systemd TimeoutStopSec read at
	// shutdown time.  Zero when systemd is not the supervisor or the value
	// cannot be determined.
	lastSnapshotTimeoutSec float64
	// snapshotTimingFromPrevious is true when lastSnapshotSaveDurMs and
	// lastSnapshotTimeoutSec were restored from the LevelDB metadata written
	// by the previous process's shutdown handler — i.e. the current process
	// has not yet completed its own shutdown snapshot and the timing data
	// shown to operators is from the prior run.
	// Cleared to false as soon as SetSnapshotTimings is called during the
	// current session (i.e. after the first in-process snapshot save).
	snapshotTimingFromPrevious bool
	// startupSnapshotReason records the outcome of the snapshot load attempted
	// during this process's startup. The associated tip and error are kept
	// separately from the periodic/shutdown snapshot-save status above.
	startupSnapshotReason    string
	startupSnapshotTipHeight uint64
	startupSnapshotErrStr    string
	startupID                string

	// nightlyRestartSchedule is set only when the in-process restart scheduler
	// is active. The status endpoint uses it to expose the next UTC occurrence.
	nightlyRestartScheduleMu sync.RWMutex
	nightlyRestartSchedule   *nightlyRestartSchedule

	// utxoAddrCache is a short-TTL in-memory cache for /address/{addr}/utxos
	// responses. The mint-UTXO monitor calls this endpoint every 5 minutes
	// for each admin-mint address; without caching each call does an O(n)
	// UTXO scan with Ed25519 point ops that pins all CPU cores for 20-30 s.
	utxoAddrCache boundedUTXOAddrCache

	// dataDir is the node's data directory (cfg.DataDir).  Set via SetDataDir
	// after the API server is created; used by snapshot and chaindb export
	// endpoints to locate files for the one-command node-join workflow.
	dataDir string

	// stakingPoolFn returns (remaining nAPRO, init nAPRO, reward mode string).
	// Wired from consensus.Engine after startup.  nil = not wired.
	stakingPoolFn func() (uint64, uint64, string)
	// blockRewardFn returns the consensus base reward for the next block.
	// Priority tips are transaction-dependent and are not included.
	blockRewardFn func() uint64

	// rssStatsFn returns the process Resident Set Size in bytes.
	// Wired from cmd/node after startup via SetRSSStatsFn.
	// Returns 0 when not wired (non-Linux environments, unit tests).
	rssStatsFn func() int64

	// staleBootnodeFn returns the list of configured bootnodes whose DNS has
	// not resolved successfully for longer than MaxStaleBootnodeAge.
	// Wired to p2p.Host.GetStaleBootnodes by cmd/node.
	// nil = P2P layer not running (field omitted from /health response).
	staleBootnodeFn func() []StaleBootnodeEntry

	// avmStore is the canonical AVM state reader used by the public,
	// read-only contract API. It never receives private signing material.
	avmStore                                      avm.Store
	avmActivationHeight                           uint64
	avmGasBurnActivationHeight                    uint64
	stakedCollateralRingExclusionActivationHeight uint64
	guardianFundActivationHeight                  uint64
	guardianFundChainAnchor                       crypto.Hash32
	consensusSchedule                             consensusScheduleSnapshot
	broadcastTxMu                                 sync.RWMutex
	broadcastTxFn                                 func(*core.Transaction)
}

// NewServer creates a new API server.
func NewServer(addr string, chain *core.Chain, mempool *core.Mempool, utxos *core.UTXOSet, log *slog.Logger) *Server {
	s := &Server{
		addr:            addr,
		chain:           chain,
		mempool:         mempool,
		utxos:           utxos,
		log:             log,
		mux:             http.NewServeMux(),
		hub:             NewHub(log),
		rateLimiter:     NewRateLimiter(),
		syncing:         1, // syncing until SetReady() is called
		utxoRebuilding:  1, // set until SetUTXOReady() is called ~90 s after startup
		startupID:       strconv.FormatInt(time.Now().UnixNano(), 10),
		walletSnapshots: newWalletSnapshotManager(),
	}
	s.registerRoutes()
	return s
}

type nightlyRestartSchedule struct {
	hour   int
	minute int
}

// SetNightlyRestartSchedule records the active in-process scheduler's UTC
// schedule for GET /api/v1/status. An empty value clears the schedule so the
// endpoint reports next_restart_at: null.
func (s *Server) SetNightlyRestartSchedule(restartAt string) error {
	var schedule *nightlyRestartSchedule
	if restartAt != "" {
		hour, minute, err := config.ParseRestartAt(restartAt)
		if err != nil {
			return err
		}
		schedule = &nightlyRestartSchedule{hour: hour, minute: minute}
	}

	s.nightlyRestartScheduleMu.Lock()
	s.nightlyRestartSchedule = schedule
	s.nightlyRestartScheduleMu.Unlock()
	return nil
}

func (s *Server) nextNightlyRestartAt(now time.Time) *time.Time {
	s.nightlyRestartScheduleMu.RLock()
	schedule := s.nightlyRestartSchedule
	s.nightlyRestartScheduleMu.RUnlock()
	if schedule == nil {
		return nil
	}
	next := config.NextRestartAt(now, schedule.hour, schedule.minute)
	return &next
}

// SetReady marks the node as fully loaded and no longer syncing.
// Call this after all blocks have been replayed from disk so that
// /api/v1/status reports syncing=false and UTXO supply queries proceed normally.
func (s *Server) SetReady() { atomic.StoreInt32(&s.syncing, 0) }

// SetUTXOReady signals that the UTXO index has fully settled after startup.
// Call ~90 s after SetReady() to clear the utxo_rebuilding flag so wallets
// resume showing live balance figures without the "rebuilding" banner.
func (s *Server) SetUTXOReady() { atomic.StoreInt32(&s.utxoRebuilding, 0) }

// SetStartupRescue marks that this process started via the snapshot rescue path
// (UTXO-count mismatch in the primary snapshot, tail scan from rescue height).
// Call once when the rescue path is activated in cmd/node/main.go.
// The flag is never cleared — it is visible on /api/v1/status for the lifetime
// of the process so operators can confirm the recovery mode at any time.
func (s *Server) SetStartupRescue() { atomic.StoreInt32(&s.startupRescue, 1) }

// SetPhantomKICount records the number of key images in the startup snapshot
// that are absent from the persistent LevelDB key-image index (phantom entries).
// Call once from cmd/node/main.go after the post-snapshot phantom-KI check.
// The value is exposed on /api/v1/status so the API server monitor can fire a
// Telegram alert before any withdrawal attempt triggers the "key image spent"
// error path.  0 means no phantom entries were detected.
func (s *Server) SetPhantomKICount(n int) {
	atomic.StoreInt64(&s.phantomKICount, int64(n))
}

// SetSnapshotSaved records a successful snapshot save at the given chain height.
// Called by the periodic-save goroutine and the shutdown handler in cmd/node/main.go.
// Exposed via /api/v1/status so the API server's system monitor can track freshness.
func (s *Server) SetSnapshotSaved(height uint64) {
	s.snapshotMu.Lock()
	s.lastSnapshotHeight = height
	s.lastSnapshotSavedAt = time.Now()
	s.lastSnapshotErrStr = ""
	s.snapshotMu.Unlock()
}

// SetSnapshotTimings records the wall-clock duration of the last successful
// snapshot save and the effective systemd TimeoutStopSec at that moment.
// Both values are exposed via /api/v1/status so the Admin Panel can display
// the timeout-ratio risk indicator without requiring log access.
// timeoutSec == 0 means the value could not be determined (non-systemd host).
func (s *Server) SetSnapshotTimings(dur time.Duration, timeoutSec float64) {
	s.snapshotMu.Lock()
	s.lastSnapshotSaveDurMs = dur.Milliseconds()
	s.lastSnapshotTimeoutSec = timeoutSec
	s.snapshotTimingFromPrevious = false
	s.snapshotMu.Unlock()
}

// SetSnapshotTimingsFromPreviousShutdown pre-populates the snapshot timing
// fields from values persisted to LevelDB by the previous process's shutdown
// handler.  Unlike SetSnapshotTimings, this sets snapshotTimingFromPrevious
// to true so the API (and Admin Panel) can label the data accordingly.
// Call this once at startup, before the first in-process snapshot save.
func (s *Server) SetSnapshotTimingsFromPreviousShutdown(dur time.Duration, timeoutSec float64) {
	s.snapshotMu.Lock()
	s.lastSnapshotSaveDurMs = dur.Milliseconds()
	s.lastSnapshotTimeoutSec = timeoutSec
	s.snapshotTimingFromPrevious = true
	s.snapshotMu.Unlock()
}

// SetSnapshotFailed records a failed snapshot save attempt.
// The error message is exposed via /api/v1/status so the API server's monitoring
// loop can send a Telegram alert without polling the filesystem.
func (s *Server) SetSnapshotFailed(err error) {
	if err == nil {
		return
	}
	s.snapshotMu.Lock()
	s.lastSnapshotErrStr = err.Error()
	s.snapshotMu.Unlock()
}

// StartupSnapshotLoaded and the other outcome names describe startup recovery.
const (
	StartupSnapshotLoaded  = "snapshot_loaded"
	StartupNoSnapshot      = "no_snapshot"
	StartupCorruptSnapshot = "corrupt_snapshot"
)

// SetStartupSnapshotOutcome records the result of the snapshot load attempted
// during node startup. err is exposed only when supplied (normally for a
// corrupt or unreadable snapshot); a later call replaces the complete outcome.
func (s *Server) SetStartupSnapshotOutcome(reason string, tipHeight uint64, err error) {
	s.snapshotMu.Lock()
	s.startupSnapshotReason = reason
	s.startupSnapshotTipHeight = tipHeight
	s.startupSnapshotErrStr = ""
	if err != nil {
		s.startupSnapshotErrStr = err.Error()
	}
	s.snapshotMu.Unlock()
}

// SetSyncProgress records how far the startup block scan has progressed.
// current is the height of the last block processed; tip is the chain tip height.
// Call this periodically inside the startup scan loop so /api/v1/status can
// report meaningful progress to operators while the node is still loading.
func (s *Server) SetSyncProgress(current, tip uint64) {
	atomic.StoreUint64(&s.syncingHeight, current)
	atomic.StoreUint64(&s.tipHeight, tip)
}

// SyncingHeight returns the last block height processed by the startup scan.
func (s *Server) SyncingHeight() uint64 { return atomic.LoadUint64(&s.syncingHeight) }

// TipHeight returns the chain tip height that the startup scan is working toward.
func (s *Server) TipHeight() uint64 { return atomic.LoadUint64(&s.tipHeight) }

// SetRegistry wires the live PoS validator registry so the API can serve
// /api/v1/validators and include validator_count in network stats.
func (s *Server) SetRegistry(r *core.ValidatorRegistry) { s.registry = r }

// SetValidatorKey provides the node's own validator private key to the API
// server so the /api/v1/admin/partial-unstake endpoint can create properly
// signed StakeAdminWithdraw transactions.  Optional — endpoint returns 503
// when no key is configured.
func (s *Server) SetValidatorKey(key *crypto.LockedValidatorKey) {
	// Early HTTP startup may overlap key wiring. Daily job authentication reads
	// this pointer under the same mutex and never falls back to unsigned state.
	s.dailyJobs.mu.Lock()
	defer s.dailyJobs.mu.Unlock()
	s.myKey = key
}

func (s *Server) validatorKeySnapshot() *crypto.LockedValidatorKey {
	s.dailyJobs.mu.Lock()
	defer s.dailyJobs.mu.Unlock()
	return s.myKey
}

// SetAPIKey sets the credential checked by privileged operations.
// Call before Start. An empty key does not authorize privileged requests.
func (s *Server) SetAPIKey(key string) { s.apiKey = key }

// SetAllowedOrigins configures the CORS origin whitelist.
// Empty slice allows all origins ("*").
func (s *Server) SetAllowedOrigins(origins []string) { s.corsOrigins = origins }

// SetStore wires the LevelDB block store so the API can fall back to disk
// when looking up old or pruned blocks that have been evicted from memory.
// Optional — endpoints return 404 for old blocks when no store is wired.
func (s *Server) SetStore(db *store.DB) { s.blockStore = db }

// SetWalletSnapshotCapture installs the raw canonical LevelDB snapshot
// capturer. Production callers serialize capture with block production; the
// API validates and reads the captured view only after capture has returned.
func (s *Server) SetWalletSnapshotCapture(capture func() (*store.WalletReadSnapshot, error)) {
	s.walletSnapshotCaptureMu.Lock()
	s.walletSnapshotCapture = capture
	s.walletSnapshotCaptureMu.Unlock()
}

// SetGuardianFundConfig supplies the consensus parameters used by the
// read-only Guardian allocation endpoint. It does not assert that funding
// occurred; restGuardianFund always reconstructs that from the canonical block.
func (s *Server) SetGuardianFundConfig(height uint64, anchor crypto.Hash32) {
	s.guardianFundActivationHeight = height
	s.guardianFundChainAnchor = anchor
}

// SetAVMStore enables the public AVM read/query API against canonical state.
// activationHeight is the first block at which v6 transactions are valid.
func (s *Server) SetAVMStore(activationHeight uint64, state avm.Store) {
	s.avmActivationHeight = activationHeight
	s.avmStore = state
}

// SetAVMGasBurnActivationHeight wires the consensus height from which AVM gas
// fees are included in burned-fee projections. Zero keeps the historical rule.
func (s *Server) SetAVMGasBurnActivationHeight(height uint64) {
	s.avmGasBurnActivationHeight = height
	s.hub.SetAVMGasBurnActivationHeight(height)
}

// SetStakedCollateralRingExclusionActivationHeight wires the consensus
// activation height into wallet-side transaction verification.
func (s *Server) SetStakedCollateralRingExclusionActivationHeight(height uint64) {
	s.stakedCollateralRingExclusionActivationHeight = height
}

func (s *Server) nextBlockHeight() uint64 {
	if s.chain == nil {
		return 0
	}
	height := s.chain.Height()
	if height < ^uint64(0) {
		height++
	}
	return height
}

// SetTransactionBroadcaster wires accepted locally-submitted transactions to
// the node's normal P2P gossip path (normally p2p.Host.BroadcastTx).
func (s *Server) SetTransactionBroadcaster(fn func(*core.Transaction)) {
	s.broadcastTxMu.Lock()
	s.broadcastTxFn = fn
	s.broadcastTxMu.Unlock()
}

// SetDataDir records the node's data directory so the snapshot and chaindb
// export endpoints can locate files for the one-command node-join workflow.
// Call immediately after NewServer, before Start().
func (s *Server) SetDataDir(dir string) { s.dataDir = dir }

// SetStakingPoolFn wires the staking pool status accessor from the consensus engine.
// fn must return (remaining nAPRO, init nAPRO, reward mode string).
func (s *Server) SetStakingPoolFn(fn func() (uint64, uint64, string)) {
	s.stakingPoolFn = fn
}

// SetBlockRewardFn wires the consensus-derived next-block base reward.
func (s *Server) SetBlockRewardFn(fn func() uint64) { s.blockRewardFn = fn }

func (s *Server) currentBlockRewardNAPRO() string {
	if s.blockRewardFn == nil {
		return "0"
	}
	return strconv.FormatUint(s.blockRewardFn(), 10)
}

func (s *Server) currentBlockRewardAPRO() float64 {
	if s.blockRewardFn == nil {
		return 0
	}
	return float64(s.blockRewardFn()) / 1e8
}

// SetRSSStatsFn wires a function returning the process Resident Set Size in
// bytes so /api/health can expose live memory stats without SSH access.
// Optional — reports rss_bytes=0 when not wired (e.g. unit tests).
func (s *Server) SetRSSStatsFn(f func() int64) { s.rssStatsFn = f }

// SetPruningMode records the node's pruning mode ("archive" or "light") so
// stake endpoints can detect when a missing UTXO may have been pruned rather
// than simply spent, and return a descriptive error.  Call after NewServer.
func (s *Server) SetPruningMode(mode string) { s.pruningMode = mode }

// SetKeepBlocks records cfg.Pruning.KeepBlocks so restUTXO can compute the
// blocks_until_pruned warning field for UTXOs approaching the prune window.
func (s *Server) SetKeepBlocks(n uint64) { s.keepBlocks = n }

// FlushUTXOCache removes all cached /address/{addr}/utxos entries immediately.
// Intended for use in tests that mutate the UTXO set and then require a fresh
// response from the REST handler on the very next call, bypassing the normal TTL.
func (s *Server) FlushUTXOCache() {
	s.utxoAddrCache.clear()
}

// SetPeerCounter wires a function returning the live P2P peer count so
// /metrics can report it. Optional — /metrics reports 0 peers if unset.
func (s *Server) SetPeerCounter(f func() int) { s.peerCounter = f }

// SetPendingHandshakeCounter wires a function returning the number of inbound
// connections currently in the TLS handshake phase so /api/v1/network/stats
// can report it (Task #504).
func (s *Server) SetPendingHandshakeCounter(f func() int64) { s.pendingHandshakeCounter = f }

// SetReconnectBackoffFlag wires a function reporting whether at least one
// bootnode is currently inside its dial back-off window so
// /api/v1/network/stats can expose reconnect_backoff_active (Task: relay
// silently stuck with 0 peers after back-off cap). Optional — reports false
// when unset.
func (s *Server) SetReconnectBackoffFlag(f func() bool) { s.reconnectBackoffFlag = f }

// StallEventEntry is one block-fetch stall event returned by the REST API.
// Mirrors p2p.StallEvent; defined here to avoid an import cycle.
type StallEventEntry struct {
	PeerAddr     string    `json:"peer_addr"`
	StalledCount int       `json:"stalled_count"`
	At           time.Time `json:"at"`
}

// BanEventEntry is one peer-ban event returned by the REST API.
// Mirrors p2p.BanEvent; defined here to avoid an import cycle.
type BanEventEntry struct {
	IP              string    `json:"ip"`
	PeerAddr        string    `json:"peer_addr"`
	PeerID          string    `json:"peer_id"`
	Reason          string    `json:"reason"`
	Violations      int       `json:"violations"`
	BanDurationSecs int64     `json:"ban_duration_secs"`
	At              time.Time `json:"at"`
}

// BootnodeWarnEntry is one malformed/stale bootnode warning event returned by the REST API.
// Mirrors p2p.BootnodeWarnEvent; defined here to avoid an import cycle.
type BootnodeWarnEntry struct {
	Bootnode string    `json:"bootnode"`
	Err      string    `json:"err"`
	AgeSecs  int64     `json:"age_secs"`
	At       time.Time `json:"at"`
}

// DuplicateIdentityEntry is one duplicate-identity fingerprint conflict event
// returned by the REST API.
// Mirrors p2p.DuplicateIdentityEvent; defined here to avoid an import cycle.
type DuplicateIdentityEntry struct {
	Addr        string    `json:"addr"`
	Fingerprint string    `json:"fingerprint"`
	At          time.Time `json:"at"`
}

// WhitelistExemptionEntry is one whitelist-exemption event returned by the REST API.
// Mirrors p2p.WhitelistExemptionEvent; defined here to avoid an import cycle.
type WhitelistExemptionEntry struct {
	IP          string    `json:"ip"`
	PeerAddr    string    `json:"peer_addr"`
	BlockHeight uint64    `json:"block_height"`
	OurTip      uint64    `json:"our_tip"`
	At          time.Time `json:"at"`
}

// PeerListEntry is one connected peer snapshot returned by the REST API.
// Mirrors p2p.PeerListEntry; defined here to avoid an import cycle.
type PeerListEntry struct {
	Addr      string `json:"addr"`
	Height    uint64 `json:"height"`
	Direction string `json:"direction"` // "in" or "out"
}

// BanEntry is a snapshot of one active P2P ban entry, returned by the REST API.
type BanEntry struct {
	Addr      string    `json:"addr"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at"`
}

// SetBanListFunc wires a function that returns active P2P bans.
// Optional — GET /api/v1/network/bans returns 503 when not wired.
func (s *Server) SetBanListFunc(f func() []BanEntry) { s.banListFn = f }

// SetBanLiftFunc wires a function that removes a P2P ban by addr.
// Returns true when a ban was found and lifted.
// Optional — DELETE /api/v1/network/bans/:addr returns 503 when not wired.
func (s *Server) SetBanLiftFunc(f func(string) bool) { s.banLiftFn = f }

// SetBanAddFunc wires a function that adds a new P2P ban.
// Optional — POST /api/v1/network/bans returns 503 when not wired.
func (s *Server) SetBanAddFunc(f func(addr, reason string, d time.Duration)) { s.banAddFn = f }

// SetPeerWhitelist stores the active peer IP whitelist entries from node.yaml
// so /api/v1/status can return them to operators for verification.
// Call after the p2p.Host is constructed in cmd/node.
func (s *Server) SetPeerWhitelist(entries []string) {
	cp := make([]string, len(entries))
	copy(cp, entries)
	s.peerWhitelist = cp
}

// SetTimestampRejectedCounter wires a function returning the live count of blocks
// rejected by the timejacking guard.  Optional — reports 0 when unset.
func (s *Server) SetTimestampRejectedCounter(f func() int64) { s.tsRejectedCounter = f }

// SetMintScheduler wires the consensus engine's admin-mint scheduler.
// Call immediately after engine construction, before Start().  When unwired,
// POST /api/v1/admin/mint returns 503 — mints must never fall back to the
// legacy height=0 mempool path (shared key image per address).
func (s *Server) SetMintScheduler(f func(idempotencyKey, addr string, amountNAPR uint64, timeout time.Duration) (string, uint64, error)) {
	s.mintScheduler = f
}

// SetRewardAddress wires the node's configured per-block coinbase destination
// so the REST handler can reject a colliding admin mint before scheduling it.
func (s *Server) SetRewardAddress(address string) {
	s.rewardAddress = address
}

// SetWhitelistGetFunc wires a function returning the current peer whitelist entries.
// Optional — GET /api/v1/network/whitelist returns 503 when not wired.
func (s *Server) SetWhitelistGetFunc(f func() []string) { s.whitelistGetFn = f }

// SetWhitelistAddFunc wires a function that adds one IP or CIDR to the live whitelist.
// Optional — POST /api/v1/network/whitelist returns 503 when not wired.
func (s *Server) SetWhitelistAddFunc(f func(string) error) { s.whitelistAddFn = f }

// SetWhitelistRemoveFunc wires a function that removes one IP or CIDR from the
// live whitelist.  Returns (true, nil) when found and removed, (false, nil) when
// not found, or (false, err) when persistence fails.
// Optional — DELETE /api/v1/network/whitelist/:entry returns 503 when not wired.
func (s *Server) SetWhitelistRemoveFunc(f func(string) (bool, error)) { s.whitelistRemoveFn = f }

// SetAllowedPeersGetFunc wires a function returning the live P2P TLS allowed_peers list.
func (s *Server) SetAllowedPeersGetFunc(f func() []string) { s.allowedPeersGetFn = f }

// SetAllowedPeersAddFunc wires a function adding a 64-hex P2P TLS fingerprint to allowed_peers.
func (s *Server) SetAllowedPeersAddFunc(f func(string) error) { s.allowedPeersAddFn = f }

// SetAllowedPeersRemoveFunc wires a function removing a dynamic P2P TLS fingerprint and disconnecting active peers.
func (s *Server) SetAllowedPeersRemoveFunc(f func(string) (bool, error)) { s.allowedPeersRemoveFn = f }

// SetP2PKeepaliveGetFunc wires a function returning the current live keepalive
// Ping interval.  Wired to p2p.Host.GetKeepaliveInterval by cmd/node.
// Optional — GET /api/v1/network/p2p-config returns 503 when not wired.
func (s *Server) SetP2PKeepaliveGetFunc(f func() time.Duration) { s.p2pKeepaliveGetFn = f }

// SetP2PKeepaliveSetFunc wires a function that updates the live keepalive
// Ping interval.  Wired to p2p.Host.SetKeepaliveInterval by cmd/node.
// Optional — POST /api/v1/network/p2p-config returns 503 when not wired.
func (s *Server) SetP2PKeepaliveSetFunc(f func(time.Duration) error) { s.p2pKeepaliveSetFn = f }

// SetP2PKeepalivePersistFunc wires a function that persists the keepalive
// interval back to node.yaml (atomic tmp+rename) so it survives a restart.
// Optional — when not wired, POST only updates the live value.
func (s *Server) SetP2PKeepalivePersistFunc(f func(time.Duration) error) {
	s.p2pKeepalivePersistFn = f
}

// SetP2PKeepaliveYAMLFunc wires a function that re-reads node.yaml and returns
// the persisted keepalive interval so GET can report live vs persisted drift.
// Optional — when not wired the yaml fields are omitted from the GET response.
func (s *Server) SetP2PKeepaliveYAMLFunc(f func() (time.Duration, error)) {
	s.p2pKeepaliveYAMLFn = f
}

// SetP2PBanConfig stores the static rogue-fork ban parameters read from
// node.yaml so that GET /api/v1/network/p2p-config can include them in its
// response.  Call this once after the P2P host is started and the config has
// been validated.
func (s *Server) SetP2PBanConfig(threshold int, durationSecs int64, heightLead uint64) {
	s.p2pBadBlockBanThreshold = threshold
	s.p2pBadBlockBanDurationSecs = durationSecs
	s.p2pBadBlockHeightLead = heightLead
}

// SetP2PBanConfigGetFunc wires a function returning the current LIVE
// wrong-fork ban parameters (threshold, duration, height lead).  Wired to
// p2p.Host.GetBanConfig by cmd/node.  When wired, GET /api/v1/network/
// p2p-config reports these live values instead of the static node.yaml ones.
func (s *Server) SetP2PBanConfigGetFunc(f func() (int, time.Duration, uint64)) {
	s.p2pBanGetFn = f
}

// SetP2PBanConfigSetFunc wires a function that updates the live wrong-fork
// ban parameters.  Wired to p2p.Host.SetBanConfig by cmd/node.
// Optional — POST /api/v1/network/p2p-config returns 503 for ban fields
// when not wired.
func (s *Server) SetP2PBanConfigSetFunc(f func(int, time.Duration, uint64) error) {
	s.p2pBanSetFn = f
}

// SetStallEventFunc wires a function that returns block-fetch stall events
// recorded since a given time.  Wired to p2p.Host.GetStallEvents by cmd/node.
// Optional — GET /api/v1/network/stall-events returns 503 when not wired.
func (s *Server) SetStallEventFunc(f func(since time.Time) []StallEventEntry) {
	s.stallEventFn = f
}

// SetBootnodeWarnEventFunc wires a function that returns malformed/stale bootnode
// warning events recorded since a given time.
// Wired to p2p.Host.GetBootnodeWarnEvents by cmd/node.
// Optional — GET /api/v1/network/bootnode-warn-events returns 503 when not wired.
func (s *Server) SetBootnodeWarnEventFunc(f func(since time.Time) []BootnodeWarnEntry) {
	s.bootnodeWarnEventFn = f
}

// StaleBootnodeEntry is one bootnode reported as stale in the /health response.
// Mirrors p2p.StaleBootnode; defined here to avoid an import cycle.
type StaleBootnodeEntry struct {
	Bootnode   string `json:"bootnode"`
	AgeSeconds int64  `json:"age_seconds"`
}

// SetStaleBootnodeFn wires a function that returns the list of currently-stale
// bootnodes (DNS not resolved for longer than MaxStaleBootnodeAge).
// Wired to p2p.Host.GetStaleBootnodes by cmd/node.
// Optional — field is omitted from /health when not wired.
func (s *Server) SetStaleBootnodeFn(f func() []StaleBootnodeEntry) {
	s.staleBootnodeFn = f
}

// SetDuplicateIdentityEventFunc wires a function that returns duplicate-identity
// fingerprint conflict events recorded since a given time.
// Wired to p2p.Host.GetDuplicateIdentityEvents by cmd/node.
// Optional — GET /api/v1/network/duplicate-identity-events returns 503 when not wired.
func (s *Server) SetDuplicateIdentityEventFunc(f func(since time.Time) []DuplicateIdentityEntry) {
	s.duplicateIdentityEventFn = f
}

// SetBanEventFunc wires a function that returns peer-ban events recorded since a
// given time.  Wired to p2p.Host.GetBanEvents by cmd/node.
// Optional — GET /api/v1/network/ban-events returns 503 when not wired.
func (s *Server) SetBanEventFunc(f func(since time.Time) []BanEventEntry) {
	s.banEventFn = f
}

// SetWhitelistExemptFunc wires a function that returns whitelist-exemption events
// recorded since a given time.  Wired to p2p.Host.GetWhitelistExemptions by cmd/node.
// Optional — GET /api/v1/network/whitelist-exemptions returns 503 when not wired.
func (s *Server) SetWhitelistExemptFunc(f func(since time.Time) []WhitelistExemptionEntry) {
	s.whitelistExemptFn = f
}

// SetPeerListFunc wires a function that returns all currently connected peers
// with their last-reported heights and direction.
// Wired to p2p.Host.GetPeerList by cmd/node.
// Optional — GET /api/v1/network/peers returns 503 when not wired.
func (s *Server) SetPeerListFunc(f func() []PeerListEntry) {
	s.peerListFn = f
}

// SetNodeIdentity stores the P2P TLS fingerprint, listen address, and node ID
// so they can be returned by GET /api/v1/network/identity.
// Call after p2p.LoadOrSaveP2PIdentity succeeds in cmd/node.
func (s *Server) SetNodeIdentity(fingerprint, listenAddr, nodeID string) {
	s.tlsFingerprint = fingerprint
	s.p2pListenAddr = listenAddr
	s.nodeID = nodeID
}

// TimestampRejectedCount returns the current live count (0 when not wired).
func (s *Server) TimestampRejectedCount() int64 {
	if s.tsRejectedCounter == nil {
		return 0
	}
	return s.tsRejectedCounter()
}

// SetStoreMissingBlocks records the number of heights in the startup
// in-memory window that had no block in the LevelDB store.
// Call once after loadRecentBlocksFromStore completes in cmd/node.
// 0 means no gaps were detected.
func (s *Server) SetStoreMissingBlocks(n uint64) { atomic.StoreUint64(&s.storeMissingBlocks, n) }

// SetStoreMissingFirstBlock records the first missing height in the startup window.
func (s *Server) SetStoreMissingFirstBlock(n uint64) {
	atomic.StoreUint64(&s.storeMissingFirstBlock, n)
}

// SetStoreMissingLastBlock records the last missing height in the startup window.
func (s *Server) SetStoreMissingLastBlock(n uint64) { atomic.StoreUint64(&s.storeMissingLastBlock, n) }

// SetUTXOStoreMissing records the number of unspent outputs in the sampled
// chain tail whose u/ LevelDB entry was absent at startup.  Call once from
// cmd/node/main.go after sampleUTXOStoreGaps completes.  0 means no gaps.
// The value is exposed on /api/v1/status so the api-server monitor can fire
// a Telegram alert before any withdrawal attempt triggers the error path.
func (s *Server) SetUTXOStoreMissing(n int64) { atomic.StoreInt64(&s.utxoStoreMissing, n) }

// SetTxTotal sets the initial total non-coinbase tx count (call once after
// loading the chain from disk to avoid an O(n) scan on every stats request).
func (s *Server) SetTxTotal(n int64) { atomic.StoreInt64(&s.txTotal, n) }

// AddTxCount increments the cached tx counter by delta (call from OnBlockProduced).
func (s *Server) AddTxCount(delta int64) { atomic.AddInt64(&s.txTotal, delta) }

// TxTotal returns the current cached total non-coinbase tx count.
func (s *Server) TxTotal() int64 { return atomic.LoadInt64(&s.txTotal) }

// Hub returns the WebSocket hub (for node to push events).
func (s *Server) Hub() *Hub { return s.hub }

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/", s.handleRPC)
	s.mux.HandleFunc("/health", s.handleHealth)
	s.mux.HandleFunc("/metrics", s.handleMetrics)
	s.mux.Handle("/ws", s.hub.Handler())
	s.registerRESTRoutes()
}

// ServeHTTP implements http.Handler so Server can be used with httptest.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// Start binds and serves. Blocks until server returns.
// The full middleware chain is: CORS → RateLimit → startup readiness → routes.
func (s *Server) Start() error {
	defer s.StopDailyAuditWorker()
	stopWalletSnapshotJanitor := make(chan struct{})
	walletSnapshotJanitorDone := make(chan struct{})
	go func() {
		defer close(walletSnapshotJanitorDone)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if s.walletSnapshots != nil {
					s.walletSnapshots.expire()
				}
			case <-stopWalletSnapshotJanitor:
				return
			}
		}
	}()
	defer func() {
		close(stopWalletSnapshotJanitor)
		<-walletSnapshotJanitorDone
		if s.walletSnapshots != nil {
			s.walletSnapshots.closeAll()
		}
	}()
	cors := CORSConfig{AllowedOrigins: s.corsOrigins}
	handler := cors.Middleware(s.rateLimiter.Middleware(s.startupReadinessMiddleware(s.mux)))
	srv := newAPHTTPServer(s.addr, handler)
	s.log.Info("API server listening", "addr", s.addr)
	return srv.ListenAndServe()
}

func newAPHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadTimeout:       15 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

// ─── JSON-RPC 2.0 types ───────────────────────────────────────────────────────

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      interface{}     `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcResponse struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      interface{} `json:"id"`
	Result  interface{} `json:"result,omitempty"`
	Error   *rpcError   `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

const (
	errCodeParse    = -32700
	errCodeInvalid  = -32600
	errCodeMethod   = -32601
	errCodeParams   = -32602
	errCodeInternal = -32603
)

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	rssBytes := int64(0)
	if s.rssStatsFn != nil {
		rssBytes = s.rssStatsFn()
	}

	resp := map[string]interface{}{
		"status": "ok",
		"height": s.chain.Height(),
		"time":   time.Now().UTC().Format(time.RFC3339),
		"memory": map[string]interface{}{
			"rss_bytes":        rssBytes,
			"heap_alloc_bytes": ms.HeapAlloc,
			"in_memory_blocks": s.chain.InMemoryBlockCount(),
			"mempool_count":    s.mempool.Count(),
			"mempool_bytes":    s.mempool.TotalBytes(),
		},
	}
	// Include stale_bootnodes when the P2P layer is wired so the Admin
	// Panel health widget can highlight degraded bootnode DNS without SSH.
	if s.staleBootnodeFn != nil {
		stale := s.staleBootnodeFn()
		if stale == nil {
			stale = []StaleBootnodeEntry{}
		}
		resp["stale_bootnodes"] = stale
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		s.log.Debug("write health response failed", "err", err)
	}
}

// handleMetrics exposes a minimal Prometheus text-format snapshot of node
// health for scraping. No external client library is used — the format is
// simple enough to hand-write and keeps the Go module dependency-free.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	state := s.localValidatorNetworkState()
	activeValidators, totalValidators := 0, 0
	if s.registry != nil {
		activeValidators, totalValidators = s.registry.Count()
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")

	metrics := []struct {
		name, help, kind string
		value            interface{}
	}{
		{"aperod_chain_height", "Current chain tip height.", "gauge", s.chain.Height()},
		{"aperod_mempool_size", "Number of transactions currently in the mempool.", "gauge", s.mempool.Count()},
		{"aperod_mempool_bytes", "Total byte size of all transactions currently in the mempool.", "gauge", s.mempool.TotalBytes()},
		{"aperod_mempool_evictions_total", "Transactions evicted from the mempool since process start (TTL + capacity pressure).", "counter", s.mempool.EvictionsTotal()},
		{"aperod_utxo_count", "Number of unspent outputs tracked in memory.", "gauge", s.utxos.Count()},
		{"aperod_peer_count", "Number of connected P2P peers.", "gauge", state.PeerCount},
		{"aperod_validator_count_active", "Number of currently active PoA/PoS validators.", "gauge", activeValidators},
		{"aperod_validator_count_total", "Total number of registered PoA/PoS validators.", "gauge", totalValidators},
		{"aperod_validator_local_key_loaded", "Whether this node has a validator signing key loaded.", "gauge", boolMetric(state.KeyLoaded)},
		{"aperod_validator_local_active", "Whether this node's loaded validator identity is active in the on-chain registry.", "gauge", boolMetric(state.RegistryActive)},
		{"aperod_validator_p2p_connected", "Whether this validator node has at least one established P2P peer.", "gauge", boolMetric(state.P2PConnected)},
		{"aperod_validator_online", "Whether the local validator key is active on-chain and this node has an established P2P peer.", "gauge", boolMetric(state.Online)},
		{"aperod_validator_sync_healthy", "Whether an online validator has a peer within 100 blocks of its local tip.", "gauge", boolMetric(state.SyncHealthy)},
		{"aperod_peer_sync_lag_blocks_max", "Maximum reported block-height lag among connected peers; zero when no peer is behind.", "gauge", state.MaxPeerLagBlocks},
		{"aperod_up", "Whether the API server is reachable (always 1 when scraped successfully).", "gauge", 1},
	}
	for _, metric := range metrics {
		if _, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s %d\n",
			metric.name, metric.help, metric.name, metric.kind, metric.name, metric.value); err != nil {
			s.log.Debug("write metrics response failed", "err", err)
			return
		}
	}
}

const peerSyncHealthyMaxLagBlocks = uint64(100)

type localValidatorNetworkStatus struct {
	KeyLoaded        bool
	RegistryActive   bool
	P2PConnected     bool
	Online           bool
	SyncHealthy      bool
	PeerCount        int
	MaxPeerLagBlocks uint64
}

func (s *Server) localValidatorNetworkState() localValidatorNetworkStatus {
	state := localValidatorNetworkStatus{
		KeyLoaded: s.validatorKeySnapshot() != nil,
	}
	if s.peerCounter != nil {
		state.PeerCount = s.peerCounter()
	}
	if state.PeerCount < 0 {
		state.PeerCount = 0
	}
	if s.peerCounter == nil && s.peerListFn != nil {
		state.PeerCount = len(s.peerListFn())
	}
	state.P2PConnected = state.PeerCount > 0

	if state.KeyLoaded && s.registry != nil {
		identity, err := s.localValidatorIdentity(false)
		state.RegistryActive = err == nil && s.registry.IsActive(identity)
	}
	state.Online = state.KeyLoaded && state.RegistryActive && state.P2PConnected

	if s.chain == nil || s.peerListFn == nil {
		return state
	}
	tip := s.chain.Height()
	hasSyncedPeer := false
	for _, peer := range s.peerListFn() {
		// Height zero means the peer has not replied to a keepalive yet, not
		// that it is synchronized at genesis.
		if peer.Height == 0 {
			if tip > state.MaxPeerLagBlocks {
				state.MaxPeerLagBlocks = tip
			}
			continue
		}
		if peer.Height >= tip {
			hasSyncedPeer = true
			continue
		}
		lag := tip - peer.Height
		if lag > state.MaxPeerLagBlocks {
			state.MaxPeerLagBlocks = lag
		}
		if lag <= peerSyncHealthyMaxLagBlocks {
			hasSyncedPeer = true
		}
	}
	state.SyncHealthy = state.Online && hasSyncedPeer
	return state
}

func boolMetric(value bool) int {
	if value {
		return 1
	}
	return 0
}

func (s *Server) handleRPC(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	s.applyRPCCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		s.writeError(w, nil, errCodeInvalid, "only POST is supported")
		return
	}
	if !isJSONContentType(r.Header.Get("Content-Type")) {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		s.writeError(w, nil, errCodeInvalid, "Content-Type must be application/json")
		return
	}
	if r.ContentLength > maxPrivilegedRequestBody {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		s.writeError(w, nil, errCodeInvalid, "request body too large")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxPrivilegedRequestBody)

	var req rpcRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, nil, errCodeParse, "parse error: "+err.Error())
		return
	}
	if req.JSONRPC != "2.0" {
		s.writeError(w, req.ID, errCodeInvalid, "jsonrpc must be '2.0'")
		return
	}
	if rpcMethodRequiresAuth(req.Method) {
		if err := s.checkBrowserMutation(r, false); err != nil {
			w.WriteHeader(http.StatusForbidden)
			s.writeError(w, req.ID, errCodeInvalid, err.Error())
			return
		}
		if !s.rpcAPIKeyMatches(r, req.Params) {
			w.WriteHeader(http.StatusUnauthorized)
			s.writeError(w, req.ID, errCodeInvalid, "unauthorized: missing or invalid API key")
			return
		}
	}

	result, err := s.dispatch(r.Context(), req.Method, req.Params)
	if err != nil {
		s.writeError(w, req.ID, errCodeInternal, err.Error())
		return
	}
	if err := json.NewEncoder(w).Encode(rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result:  result,
	}); err != nil {
		s.log.Debug("write RPC result failed", "err", err)
	}
}

const maxPrivilegedRequestBody int64 = 1 << 20

func isJSONContentType(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	return err == nil && strings.EqualFold(mediaType, "application/json")
}

func (s *Server) applyRPCCORS(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	for _, allowed := range s.corsOrigins {
		if allowed == origin {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-API-Key")
			return
		}
	}
}

func rpcMethodRequiresAuth(method string) bool {
	switch method {
	case "apr_sendRawTransaction", "apr_walletSend", "apr_walletMaxSpendable",
		"apr_walletEstimateFee", "apr_walletBatchSend", "apr_scanUTXOs":
		return true
	default:
		return false
	}
}

func (s *Server) apiKeyMatches(candidate string) bool {
	if s.apiKey == "" || candidate == "" || len(candidate) != len(s.apiKey) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(s.apiKey)) == 1
}

func (s *Server) rpcAPIKeyMatches(r *http.Request, params json.RawMessage) bool {
	if s.apiKeyMatches(r.Header.Get("X-API-Key")) {
		return true
	}
	var auth struct {
		APIKey string `json:"api_key"`
	}
	return json.Unmarshal(params, &auth) == nil && s.apiKeyMatches(auth.APIKey)
}

// checkBrowserMutation rejects browser cross-site requests before any
// privileged operation is dispatched. REST admin operations pass local=true;
// RPC operations may additionally use an explicitly configured CORS origin.
func (s *Server) checkBrowserMutation(r *http.Request, local bool) error {
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		return fmt.Errorf("forbidden: cross-site request")
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return nil
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("forbidden: invalid Origin")
	}
	host := u.Hostname()
	if local && (host == "localhost" || (net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback())) {
		return nil
	}
	if !local {
		for _, allowed := range s.corsOrigins {
			if subtle.ConstantTimeCompare([]byte(origin), []byte(allowed)) == 1 {
				return nil
			}
		}
	}
	return fmt.Errorf("forbidden: Origin is not allowed")
}

func (s *Server) dispatch(ctx context.Context, method string, params json.RawMessage) (interface{}, error) {
	switch method {
	case "apr_getNodeInfo":
		return s.aprGetNodeInfo()
	case "apr_getBlockByHeight":
		return s.aprGetBlockByHeight(params)
	case "apr_getBlockByHash":
		return s.aprGetBlockByHash(params)
	case "apr_getTransaction":
		return s.aprGetTransaction(params)
	case "apr_getMempoolInfo":
		return s.aprGetMempoolInfo()
	case "apr_getMempoolTxs":
		return s.aprGetMempoolTxs()
	case "apr_sendRawTransaction":
		return s.aprSendRawTransaction(params)
	case "apr_getBalance":
		return s.aprGetBalance(params)
	case "apr_validateAddress":
		return s.aprValidateAddress(params)
	case "apr_estimateFee":
		return s.aprEstimateFee(params)
	case "apr_walletSend":
		return s.aprWalletSend(ctx, params)
	case "apr_walletMaxSpendable":
		return s.aprWalletMaxSpendable(params)
	case "apr_walletEstimateFee":
		return s.aprWalletEstimateFee(params)
	case "apr_walletBatchSend":
		return s.aprWalletBatchSend(params)
	case "apr_scanUTXOs":
		return s.aprScanUTXOs(params)
	default:
		return nil, fmt.Errorf("method not found: %s", method)
	}
}

// ─── RPC Methods ──────────────────────────────────────────────────────────────

// NodeInfo is the response for apr_getNodeInfo.
type NodeInfo struct {
	ChainID     string `json:"chain_id"`
	Height      uint64 `json:"height"`
	TipHash     string `json:"tip_hash"`
	Timestamp   string `json:"timestamp"`
	Mempool     int    `json:"mempool_count"`
	Version     string `json:"version"`
	BurnAddress string `json:"burn_address"`
}

func (s *Server) aprGetNodeInfo() (interface{}, error) {
	tip := s.chain.Tip()
	if tip == nil {
		return nil, fmt.Errorf("chain not initialized")
	}
	tipHash := tip.Hash()
	return NodeInfo{
		ChainID:     "aperod",
		Height:      tip.Header.Height,
		TipHash:     fmt.Sprintf("%x", tipHash[:]),
		Timestamp:   time.Unix(0, tip.Header.Timestamp).UTC().Format(time.RFC3339),
		Mempool:     s.mempool.Count(),
		Version:     "0.1.0",
		BurnAddress: crypto.MainnetBurnAddress().String(),
	}, nil
}

// BlockResponse is returned by block-fetching methods.
type BlockResponse struct {
	HeaderVersion uint32 `json:"header_version"`
	WitnessRoot   string `json:"witness_root,omitempty"`
	Hash          string `json:"hash"`
	Height        uint64 `json:"height"`
	PrevHash      string `json:"prev_hash"`
	MerkleRoot    string `json:"merkle_root"`
	Timestamp     string `json:"timestamp"`
	Round         uint32 `json:"round"`
	ValidatorPub  string `json:"validator_pub"`
	TxCount       int    `json:"tx_count"`
	Size          int    `json:"size"`
	// OraclePrice is the APRO/USD price embedded by the validator,
	// expressed as USD-per-APRO × 10^9 (9-decimal fixed-point uint64).
	// Zero means no price was embedded (pre-oracle or non-oracle block).
	OraclePrice uint64 `json:"oracle_price"`
	// FeesBurnedNAPRO includes both protocol base fees and explicit
	// intentional burns, expressed in nAPRO.
	FeesBurnedNAPRO *string `json:"fees_burned_napro"`
	// ProtocolFeeBurnedNAPRO and IntentionalBurnNAPRO separate the two
	// components included in FeesBurnedNAPRO.
	ProtocolFeeBurnedNAPRO *string `json:"protocol_fee_burned_napro"`
	IntentionalBurnNAPRO   *string `json:"intentional_burn_napro"`
	AVMGasBurnedNAPRO      *string `json:"avm_gas_burned_napro"`
	BurnEvidenceStatus     string  `json:"burn_evidence_status,omitempty"`
}

func stringPointer(value string) *string { return &value }

func blockToResponse(b *core.Block, avmGasBurnActivationHeight uint64) (BlockResponse, error) {
	h := b.Hash()
	baseFee := b.Header.BaseFee
	baseFeeUnproven := false
	if baseFee == 0 {
		// Historical blocks may omit BaseFee. Consensus then derives it from
		// the parent; substituting the initial fee would fabricate burn
		// evidence. This converter has no canonical-parent proof, so mark
		// financial evidence unavailable when ordinary transactions paid a fee.
		for i := range b.Txs {
			tx := &b.Txs[i]
			if !tx.IsCoinbase() && !tx.IsStake() && tx.Fee > 0 {
				baseFeeUnproven = true
				break
			}
		}
	}
	response := BlockResponse{
		HeaderVersion: b.Header.Version,
		Hash:          fmt.Sprintf("%x", h[:]),
		Height:        b.Header.Height,
		PrevHash:      fmt.Sprintf("%x", b.Header.PrevHash[:]),
		MerkleRoot:    fmt.Sprintf("%x", b.Header.MerkleRoot[:]),
		Timestamp:     time.Unix(0, b.Header.Timestamp).UTC().Format(time.RFC3339),
		Round:         b.Header.Round,
		ValidatorPub:  b.Header.ValidatorPub.Hex(),
		TxCount:       len(b.Txs),
		Size:          b.Size(),
		OraclePrice:   b.Header.OraclePrice,
	}
	if b.Header.Version != 0 {
		response.WitnessRoot = fmt.Sprintf("%x", b.Header.WitnessRoot[:])
	}
	protocolBurned := new(big.Int)
	intentionalBurned := new(big.Int)
	avmGasBurned := new(big.Int)
	burnAVMGas := avmGasBurnActivationHeight > 0 && b.Header.Height >= avmGasBurnActivationHeight
	burnMarker := []byte("APRO-BURN\x01")
	for i := range b.Txs {
		tx := &b.Txs[i]
		// BurnAmount intentionally hides malformed marker details from its
		// bool-only API. Detect a recognized marker here so the read-only
		// financial summary fails closed rather than silently omitting it.
		hasBurnMarker := bytes.HasPrefix(tx.Extra, burnMarker)
		_, isBurn := tx.BurnAmount()
		if hasBurnMarker && !isBurn {
			return BlockResponse{}, fmt.Errorf("block %d transaction %d has invalid intentional burn marker", b.Header.Height, i)
		}
		if tx.IsCoinbase() || tx.IsStake() {
			if hasBurnMarker {
				return BlockResponse{}, fmt.Errorf("block %d transaction %d carries an invalid intentional burn marker", b.Header.Height, i)
			}
			continue
		}
		if burnAVMGas && tx.IsAVM() {
			if tx.AVM == nil {
				return BlockResponse{}, fmt.Errorf("block %d transaction %d has missing AVM payload", b.Header.Height, i)
			}
			if _, err := core.AVMGasFee(tx.AVM.GasLimit); err != nil {
				return BlockResponse{}, fmt.Errorf("block %d transaction %d has invalid AVM gas fee: %w", b.Header.Height, i, err)
			}
		}
	}
	if baseFeeUnproven {
		response.BurnEvidenceStatus = "unavailable: zero header base fee and canonical parent-derived fee is not available"
		return response, nil
	}
	for i := range b.Txs {
		tx := &b.Txs[i]
		if tx.IsCoinbase() || tx.IsStake() {
			continue
		}
		intentionalBurn, isBurn := tx.BurnAmount()
		minFee := new(big.Int).Mul(new(big.Int).SetUint64(baseFee), big.NewInt(int64(tx.Size())))
		if minFee.Cmp(new(big.Int).SetUint64(tx.Fee)) > 0 {
			protocolBurned.Add(protocolBurned, new(big.Int).SetUint64(tx.Fee))
		} else {
			protocolBurned.Add(protocolBurned, minFee)
			if isBurn {
				intentionalBurned.Add(intentionalBurned, new(big.Int).SetUint64(intentionalBurn))
			}
		}
		if burnAVMGas && tx.IsAVM() {
			gasFee, err := core.AVMGasFee(tx.AVM.GasLimit)
			if err != nil {
				return BlockResponse{}, err // validated above
			}
			avmGasBurned.Add(avmGasBurned, new(big.Int).SetUint64(gasFee))
		}
	}
	totalBurned := new(big.Int).Add(new(big.Int).Set(protocolBurned), intentionalBurned)
	totalBurned.Add(totalBurned, avmGasBurned)
	response.FeesBurnedNAPRO = stringPointer(totalBurned.String())
	response.ProtocolFeeBurnedNAPRO = stringPointer(protocolBurned.String())
	response.IntentionalBurnNAPRO = stringPointer(intentionalBurned.String())
	response.AVMGasBurnedNAPRO = stringPointer(avmGasBurned.String())
	response.BurnEvidenceStatus = "available"
	return response, nil
}

func (s *Server) aprGetBlockByHeight(params json.RawMessage) (interface{}, error) {
	var args struct {
		Height uint64 `json:"height"`
	}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, fmt.Errorf("invalid params: %w", err)
	}
	block, pruned, err := s.restBlockAtHeight(args.Height)
	if err != nil {
		return nil, err
	}
	if pruned != nil {
		return nil, fmt.Errorf("block data pruned at height %d", pruned.Height)
	}
	if block == nil {
		return nil, fmt.Errorf("block not found at height %d", args.Height)
	}
	return s.restBlockToResponse(block)
}

func (s *Server) aprGetBlockByHash(params json.RawMessage) (interface{}, error) {
	var args struct {
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, fmt.Errorf("invalid params: %w", err)
	}
	b, err := hex.DecodeString(args.Hash)
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("invalid hash: must be 64 hex chars")
	}
	var hash crypto.Hash32
	copy(hash[:], b)
	block := s.lookupBlockMem(args.Hash)
	if block == nil && s.blockStore != nil {
		fullBlock, prunedBlock, err := s.lookupBlockFromDisk(args.Hash)
		if err != nil {
			return nil, err
		}
		if prunedBlock != nil {
			return nil, fmt.Errorf("block data pruned at height %d", prunedBlock.Height)
		}
		block = fullBlock
	}
	if block == nil {
		return nil, fmt.Errorf("block not found: %s", args.Hash[:16])
	}
	return s.restBlockToResponse(block)
}

func (s *Server) aprGetMempoolInfo() (interface{}, error) {
	hashes := s.mempool.Hashes()
	return map[string]interface{}{
		"count": len(hashes),
	}, nil
}

func (s *Server) aprGetMempoolTxs() (interface{}, error) {
	hashes := s.mempool.Hashes()
	out := make([]string, len(hashes))
	for i, h := range hashes {
		out[i] = fmt.Sprintf("%x", h[:])
	}
	return out, nil
}

func (s *Server) aprSendRawTransaction(params json.RawMessage) (interface{}, error) {
	var args struct {
		Tx json.RawMessage `json:"tx"`
	}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, fmt.Errorf("invalid params: %w", err)
	}
	var tx core.Transaction
	if err := json.Unmarshal(args.Tx, &tx); err != nil {
		return nil, fmt.Errorf("decode tx: %w", err)
	}
	if err := s.mempool.Add(tx); err != nil {
		return nil, fmt.Errorf("rejected: %w", err)
	}
	hash := tx.Hash()
	return map[string]string{"hash": fmt.Sprintf("%x", hash[:])}, nil
}

func (s *Server) aprGetBalance(params json.RawMessage) (interface{}, error) {
	var args struct {
		Address string `json:"address"`
		ViewKey string `json:"view_key"` // hex-encoded view private scalar
	}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, fmt.Errorf("invalid params: %w", err)
	}
	addr := crypto.Address(args.Address)
	if err := crypto.Validate(addr); err != nil {
		return nil, fmt.Errorf("invalid address: %w", err)
	}

	// This public RPC does not implement private wallet scanning. Do not
	// misrepresent an unsupported scan as a measured zero balance.
	balance := uint64(0)
	if args.ViewKey != "" {
		return nil, fmt.Errorf("view-key balance scanning is not supported by apr_getBalance")
	}

	return map[string]interface{}{
		"address": args.Address,
		"balance": balance,
		"unit":    "nAPRO",
	}, nil
}

func (s *Server) aprValidateAddress(params json.RawMessage) (interface{}, error) {
	var args struct {
		Address string `json:"address"`
	}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, fmt.Errorf("invalid params: %w", err)
	}
	addr := crypto.Address(args.Address)
	err := crypto.Validate(addr)
	valid := err == nil
	result := map[string]interface{}{
		"address": args.Address,
		"valid":   valid,
	}
	if !valid {
		result["error"] = err.Error()
	}
	return result, nil
}

// ─── apr_getTransaction (2.1.4) ───────────────────────────────────────────────

// TxResponse is returned by apr_getTransaction.
type TxResponse struct {
	Hash        string `json:"hash"`
	BlockHash   string `json:"block_hash"`
	BlockHeight uint64 `json:"block_height"`
	TxIndex     int    `json:"tx_index"`
	IsCoinbase  bool   `json:"is_coinbase"`
	Inputs      int    `json:"inputs"`
	Outputs     int    `json:"outputs"`
	Fee         uint64 `json:"fee"`
	Size        int    `json:"size"`
	Version     uint8  `json:"version"`
	// Pending is true when the tx is in the mempool but not yet confirmed.
	Pending bool `json:"pending,omitempty"`
	// IsBurn and BurnedNAPRO describe the explicit intentional burn marker.
	// BurnedNAPRO is decimal because browser JSON numbers lose uint64 precision.
	IsBurn      bool   `json:"is_burn"`
	BurnedNAPRO string `json:"burned_napro"`
	BurnAddress string `json:"burn_address"`
}

func txBurnResponseFields(tx *core.Transaction) (bool, string, string) {
	amount, ok := tx.BurnAmount()
	if !ok {
		return false, "0", ""
	}
	return true, fmt.Sprintf("%d", amount), crypto.MainnetBurnAddress().String()
}

func (s *Server) aprGetTransaction(params json.RawMessage) (interface{}, error) {
	var args struct {
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, fmt.Errorf("invalid params: %w", err)
	}
	b, err := hex.DecodeString(args.Hash)
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("invalid hash: must be 64 hex chars")
	}
	var hash crypto.Hash32
	copy(hash[:], b)

	// Search confirmed chain first
	tx, loc, ok := s.chain.GetTransaction(hash)
	if ok {
		bHash := loc.Block.Hash()
		isBurn, burned, burnAddress := txBurnResponseFields(&tx)
		return TxResponse{
			Hash:        args.Hash,
			BlockHash:   fmt.Sprintf("%x", bHash[:]),
			BlockHeight: loc.Block.Header.Height,
			TxIndex:     loc.TxIndex,
			IsCoinbase:  tx.IsCoinbase(),
			Inputs:      len(tx.Inputs),
			Outputs:     len(tx.Outputs),
			Fee:         tx.Fee,
			Size:        tx.Size(),
			Version:     uint8(tx.Version),
			IsBurn:      isBurn,
			BurnedNAPRO: burned,
			BurnAddress: burnAddress,
		}, nil
	}

	// Check mempool for unconfirmed tx
	if mp, found := s.mempool.Get(hash); found {
		isBurn, burned, burnAddress := txBurnResponseFields(&mp)
		return TxResponse{
			Hash:        args.Hash,
			IsCoinbase:  mp.IsCoinbase(),
			Inputs:      len(mp.Inputs),
			Outputs:     len(mp.Outputs),
			Fee:         mp.Fee,
			Size:        mp.Size(),
			Version:     uint8(mp.Version),
			Pending:     true,
			IsBurn:      isBurn,
			BurnedNAPRO: burned,
			BurnAddress: burnAddress,
		}, nil
	}

	return nil, fmt.Errorf("transaction not found: %s", args.Hash[:16])
}

// ─── apr_estimateFee (2.1.9) ─────────────────────────────────────────────────

func (s *Server) aprEstimateFee(params json.RawMessage) (interface{}, error) {
	var args struct {
		// SizeBytes is the estimated serialized transaction size.
		// If omitted, returns the minimum fee for a typical RingCT tx.
		SizeBytes int `json:"size_bytes"`
	}
	// params may be null — tolerate unmarshal failure
	_ = json.Unmarshal(params, &args)

	// Dynamic EIP-1559 fee: baseFeePerByte × tx_size_bytes.
	// Return the current InitialBaseFeePerByte as a reference rate.
	// Callers should multiply by their actual tx size; use /estimate_fee RPC for precision.
	sizeBytes := args.SizeBytes
	if sizeBytes == 0 {
		sizeBytes = 2000 // default: typical P2P transfer ~2 KB
	}
	estimatedFee := uint64(sizeBytes) * core.InitialBaseFeePerByte
	return map[string]interface{}{
		"fee":               estimatedFee,
		"base_fee_per_byte": core.InitialBaseFeePerByte,
		"size_bytes":        sizeBytes,
		"unit":              "nAPRO",
		"flat":              false,
		"model":             "size_based_eip1559",
	}, nil
}

// ─── helpers ──────────────────────────────────────────────────────────────────

func (s *Server) writeError(w http.ResponseWriter, id interface{}, code int, msg string) {
	if err := json.NewEncoder(w).Encode(rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcError{Code: code, Message: msg},
	}); err != nil {
		s.log.Debug("write RPC error response failed", "err", err)
	}
}
