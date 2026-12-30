package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/mainnetbootstrap"
)

// Network identifies which chain this node is on.
type Network string

// Network names identify the configured chain environment.
const (
	Mainnet Network = "mainnet"
	Testnet Network = "testnet"
	Devnet  Network = "devnet"
)

// ErrMainnetBootstrapUnavailable marks a permanent startup refusal: this
// binary has no valid Mainnet bootstrap signed by its pinned operator key.
// The node process maps it to EX_CONFIG so systemd and the watchdog can avoid
// retrying an unchanged configuration while preserving ordinary crash recovery.
var ErrMainnetBootstrapUnavailable = errors.New(
	"mainnet startup refused: no valid signed operator_1_of_1 Mainnet bootstrap manifest is configured",
)

// ValidateChainBootstrap prevents a node from inventing a local genesis for
// mainnet. Genesis creation signs the block with a local validator key and can
// silently split a clean installation onto a different chain. Mainnet nodes
// must first receive an existing, independently verified chain bootstrap.
func ValidateChainBootstrap(network Network, hasExistingChain bool) error {
	if strings.EqualFold(strings.TrimSpace(string(network)), string(Mainnet)) && !hasExistingChain {
		return fmt.Errorf(
			"%w: refusing to create a local mainnet genesis; install a verified canonical chain bootstrap first",
			ErrMainnetBootstrapUnavailable,
		)
	}
	return nil
}

// validateMainnetBootstrapRelease binds the operator-signed chain statement to
// the exact authority, sale, and LPoD migration artifacts installed for this node.
func validateMainnetBootstrapRelease(
	network Network,
	manifestPath, authorityForkPath, authorityForkSHA256 string,
	saleMigrationPath, lpodWitnessPath string,
) error {
	if network != Mainnet {
		return nil
	}
	if manifestPath == "" || authorityForkPath == "" || authorityForkSHA256 == "" ||
		saleMigrationPath == "" || lpodWitnessPath == "" {
		return ErrMainnetBootstrapUnavailable
	}
	info, err := os.Lstat(manifestPath)
	if err != nil {
		return fmt.Errorf("%w: inspect manifest: %v", ErrMainnetBootstrapUnavailable, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: manifest must be a regular, non-symlink file", ErrMainnetBootstrapUnavailable)
	}
	// #nosec G304 -- Operator-configured startup manifest; no remote filename input reaches config validation.
	file, err := os.Open(manifestPath)
	if err != nil {
		return fmt.Errorf("%w: open manifest: %v", ErrMainnetBootstrapUnavailable, err)
	}
	signed, decodeErr := mainnetbootstrap.ReadStrict(file)
	closeErr := file.Close()
	if decodeErr != nil {
		return fmt.Errorf("%w: decode manifest: %v", ErrMainnetBootstrapUnavailable, decodeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("%w: close manifest: %v", ErrMainnetBootstrapUnavailable, closeErr)
	}
	if err := signed.Verify(); err != nil {
		return fmt.Errorf("%w: %v", ErrMainnetBootstrapUnavailable, err)
	}
	if signed.Statement.ValidatorAuthorityForkSHA256 != authorityForkSHA256 {
		return fmt.Errorf("%w: authority fork pin differs from the signed manifest", ErrMainnetBootstrapUnavailable)
	}
	if _, err := mainnetbootstrap.LoadPinnedAuthorityFork(authorityForkPath, authorityForkSHA256); err != nil {
		return fmt.Errorf("%w: authority fork: %v", ErrMainnetBootstrapUnavailable, err)
	}
	saleMigrationSHA256, err := mainnetbootstrap.FileSHA256(saleMigrationPath)
	if err != nil || saleMigrationSHA256 != signed.Statement.ProtocolSaleMigrationSHA256 {
		return fmt.Errorf("%w: protocol sale migration file is missing or differs from the signed manifest", ErrMainnetBootstrapUnavailable)
	}
	lpodWitnessSHA256, err := mainnetbootstrap.FileSHA256(lpodWitnessPath)
	if err != nil || lpodWitnessSHA256 != signed.Statement.LPoDMigrationWitnessSHA256 {
		return fmt.Errorf("%w: LPoD migration witness is missing or differs from the signed manifest", ErrMainnetBootstrapUnavailable)
	}
	return nil
}

// MainnetSecurityHardeningActivationHeight is the height required by this
// release candidate's validator configuration, not proof of the effective
// activation height of a deployed Mainnet binary. Change it only after a
// full staging replay and an explicitly coordinated consensus release.
const MainnetSecurityHardeningActivationHeight uint64 = 3_800_000

// MainnetFinalityVoteV2ActivationHeight is intentionally unset until a
// coordinated release establishes the observed history and future boundary.
// Zero keeps Mainnet on v1, independently of general block hardening.
// This is not a local configuration switch: all Mainnet nodes must use
// the same boundary.
const MainnetFinalityVoteV2ActivationHeight uint64 = 0

// MainnetLPoDBeneficiaryActivationHeight remains disabled until canonical
// position/recovery audits and a coordinated release approve a future boundary.
// It must not reuse an already-passed general hardening height.
const MainnetLPoDBeneficiaryActivationHeight uint64 = 0

// MainnetLPoDRecoveryActivationHeight requires its own coordinated release.
// It is not inherited from an older beneficiary-address validation schedule.
const MainnetLPoDRecoveryActivationHeight uint64 = 0

// MainnetWitnessActivationHeight is the coordinated version-one header boundary.
// Changing it requires another coordinated release, never an operator override.
const MainnetWitnessActivationHeight uint64 = 4_220_000

// ResolveWitnessActivationHeight validates a requested schedule and resolves
// Mainnet's omitted/zero setting to the compiled consensus boundary. Zero
// cannot disable this rule on Mainnet; it still disables it on development chains.
func ResolveWitnessActivationHeight(network Network, requested uint64) (uint64, error) {
	if requested > uint64(1<<63-1) {
		return 0, fmt.Errorf("witness_activation_height exceeds the supported maximum")
	}
	if network == Mainnet {
		if requested != 0 && requested != MainnetWitnessActivationHeight {
			return 0, fmt.Errorf("mainnet witness_activation_height must match the coordinated height %d",
				MainnetWitnessActivationHeight)
		}
		return MainnetWitnessActivationHeight, nil
	}
	return requested, nil
}

// validateLegacySlashSettlementActivation rejects the retired fixed-10%
// transaction on every configured network. The selected rule requires a
// distinct versioned base-plus-correlation settlement; legacy behavior remains
// available only to explicit unit tests, never to a running node.
func validateLegacySlashSettlementActivation(_ Network, activation uint64) error {
	if activation != 0 {
		return fmt.Errorf(
			"stake_slash_settlement_v1 is retired; fixed 10%% settlement must remain disabled",
		)
	}
	return nil
}

// validateMainnetPenaltyActivations keeps unapproved validator-penalty forks
// disabled on every Mainnet node. A local YAML height is not a coordinated
// consensus release; these values can be enabled only with a future pinned
// Mainnet schedule and compatible migration artifacts.
func validateMainnetPenaltyActivations(
	network Network,
	stakeKeyImage, collateralMigration, validatorPenalty uint64,
) error {
	if network != Mainnet {
		return nil
	}
	for _, activation := range []struct {
		name   string
		height uint64
	}{
		{"stake_key_image_v4_activation_height", stakeKeyImage},
		{"stake_collateral_migration_v1_activation_height", collateralMigration},
		{"validator_penalty_v2_activation_height", validatorPenalty},
	} {
		if activation.height != 0 {
			return fmt.Errorf("mainnet %s must remain disabled until a coordinated release", activation.name)
		}
	}
	return nil
}

// WitnessValidationHeight disallows unilateral Mainnet header-format changes.
func (c *Config) WitnessValidationHeight() uint64 {
	if c.Network == Mainnet {
		return MainnetWitnessActivationHeight
	}
	return c.Consensus.WitnessActivationHeight
}

// LPoDBeneficiaryValidationHeight pins Mainnet to the compiled schedule, not
// a local operator override. Test/development chains may exercise a candidate.
func (c *Config) LPoDBeneficiaryValidationHeight() uint64 {
	if c.Network == Mainnet {
		return MainnetLPoDBeneficiaryActivationHeight
	}
	return c.Consensus.LPoDBeneficiaryActivationHeight
}

// LPoDRecoveryValidationHeight forbids unilateral Mainnet wire-format changes.
func (c *Config) LPoDRecoveryValidationHeight() uint64 {
	if c.Network == Mainnet {
		return MainnetLPoDRecoveryActivationHeight
	}
	return c.Consensus.LPoDRecoveryActivationHeight
}

// FinalityVoteV2ActivationHeight is the production vote-format boundary,
// excluding the explicit non-signing rehearsal override.
func (c *Config) FinalityVoteV2ActivationHeight() uint64 {
	if c.Network == Mainnet {
		return MainnetFinalityVoteV2ActivationHeight
	}
	return c.Consensus.SecurityHardeningActivationHeight
}

// AVMCheckpointPath resolves the checkpoint relative to the node's data
// directory. Both startup and release preflight must use this rule.
func (c *Config) AVMCheckpointPath() string {
	path := c.Consensus.AVMCheckpointFile
	if path == "" {
		path = "avm-state.checkpoint.json"
	}
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(c.DataDir, path)
}

// SnapshotConfig controls snapshot integrity-check behavior.
type SnapshotConfig struct {
	// UTXOCountTolerancePct is the maximum allowed percentage difference
	// between the snapshot's active UTXO count and the count stored in the
	// DB before the snapshot is rejected and a full block scan is triggered.
	// A value of 1.0 means up to 1 % divergence is tolerated (e.g. due to
	// concurrent writes during shutdown).  Set to 0 for an exact-count match.
	// Default: 1.0.
	UTXOCountTolerancePct float64 `yaml:"utxo_count_tolerance_pct"`

	// PeriodicSnapshotInterval is the number of blocks between periodic
	// in-process UTXO snapshots. Snapshot capture uses copy-on-write UTXO records,
	// a bounded pointer view, and a fixed-buffer JSON stream. Only one periodic
	// writer may run at a time, and graceful shutdown waits for it before saving
	// the final tip.
	//
	// The shutdown snapshot (taken on clean exit) is unaffected by this
	// setting; it remains the primary crash-recovery mechanism.
	//
	// Default: 500 blocks. Set to 0 to disable periodic snapshots.
	PeriodicSnapshotInterval uint64 `yaml:"periodic_snapshot_interval"`

	// ScanCheckpointInterval is the number of blocks between intermediate
	// checkpoints saved during the startup block scan. A smaller value means the
	// node can resume from a more recent checkpoint after a crash mid-scan. Each
	// checkpoint captures a bounded pointer view and streams JSON; a larger value
	// reduces checkpoint I/O at the cost of replaying more blocks on restart.
	//
	// Default: 50000.  Must be > 0; a value of 0 is replaced by the default
	// at runtime.
	ScanCheckpointInterval uint64 `yaml:"scan_checkpoint_interval"`

	// MaxMissingBlocks is the maximum number of individual blocks that may be
	// absent from the LevelDB store before the startup block scan returns a
	// fatal error.  Isolated store gaps (e.g. a single block lost during a
	// hard-kill) are logged at ERROR level and skipped; the node still starts.
	// If more than this many blocks are missing the node refuses to start so
	// that severe store corruption is caught rather than silently producing a
	// wrong UTXO set.
	//
	// Default: 10.  Set to 0 to use the default.
	MaxMissingBlocks uint64 `yaml:"max_missing_blocks"`
}

// MaintenanceConfig controls the node's scheduled maintenance window.
type MaintenanceConfig struct {
	// RestartEnabled controls whether the in-process nightly restart scheduler
	// is allowed to run. Default: true. Set false together with RestartAt: ""
	// to disable the in-process scheduler; an explicit restart_at time while
	// disabled is rejected as contradictory configuration.
	RestartEnabled bool `yaml:"restart_enabled"`
	// RestartAt is the UTC time at which the node sends a graceful SIGTERM to
	// itself for a nightly RAM-reclaim restart (HH:MM, 24-hour clock, UTC).
	// Go heap fragmentation accumulates ~1.3 GB/h in production; a nightly
	// restart clears it before memory pressure builds.
	// Default: "04:00". Set to "" to suppress the in-process scheduler; for an
	// explicit node.yaml opt-out, also set restart_enabled: false. The
	// scheduler additionally requires SCHED_RESTART_ENABLED=true in the
	// process environment for compatibility with existing deployments.
	RestartAt string `yaml:"restart_at"`
}

// ParseRestartAt parses a "HH:MM" UTC time string and returns (hour, minute, nil)
// on success, or an error when the format or values are invalid.
// An empty string is rejected; callers must check for empty before calling.
// The function is exported so main.go can extract parsed values after
// Validate() has already confirmed the format.
func ParseRestartAt(s string) (int, int, error) {
	if s == "" {
		return 0, 0, fmt.Errorf("restart_at must not be empty")
	}
	idx := strings.IndexByte(s, ':')
	if idx < 0 || idx == 0 || idx == len(s)-1 {
		return 0, 0, fmt.Errorf("invalid format %q: want HH:MM (e.g. \"04:00\")", s)
	}
	hStr, mStr := s[:idx], s[idx+1:]
	h, err := strconv.Atoi(hStr)
	if err != nil || h < 0 || h > 23 {
		return 0, 0, fmt.Errorf("invalid hour in %q: want 00–23", s)
	}
	m, err := strconv.Atoi(mStr)
	if err != nil || m < 0 || m > 59 {
		return 0, 0, fmt.Errorf("invalid minute in %q: want 00–59", s)
	}
	return h, m, nil
}

// NextRestartAt returns the next occurrence of hour:minute UTC. If now is
// exactly at or after that time, the next occurrence is on the following day.
// Callers must pass a validated hour and minute, normally from ParseRestartAt.
func NextRestartAt(now time.Time, hour, minute int) time.Time {
	now = now.UTC()
	target := time.Date(now.Year(), now.Month(), now.Day(), hour, minute, 0, 0, time.UTC)
	if !target.After(now) {
		target = target.Add(24 * time.Hour)
	}
	return target
}

// PprofConfig controls the Go pprof HTTP diagnostic endpoint.
// The endpoint exposes CPU/heap/goroutine profiles and should only ever
// bind to localhost (127.0.0.1).  It is disabled by default.
type PprofConfig struct {
	// Enabled turns the pprof HTTP server on.  Default: false.
	Enabled bool `yaml:"enabled"`
	// ListenAddr is the address the pprof server binds to.
	// MUST be a loopback address.  Default: "127.0.0.1:8546".
	ListenAddr string `yaml:"listen_addr"`
}

// Config is the top-level node configuration.
type Config struct {
	Network              Network           `yaml:"network"`
	MainnetBootstrapFile string            `yaml:"mainnet_bootstrap_file"`
	DataDir              string            `yaml:"data_dir"`
	LogLevel             string            `yaml:"log_level"`
	P2P                  P2PConfig         `yaml:"p2p"`
	Consensus            ConsensusConfig   `yaml:"consensus"`
	API                  APIConfig         `yaml:"api"`
	Genesis              GenesisRef        `yaml:"genesis"`
	Pruning              PruningConfig     `yaml:"pruning"`
	Snapshot             SnapshotConfig    `yaml:"snapshot"`
	Pprof                PprofConfig       `yaml:"pprof"`
	Maintenance          MaintenanceConfig `yaml:"maintenance"`
	// MemoryLimitBytes, when positive, is passed to runtime/debug.SetMemoryLimit
	// at startup if the GOMEMLIMIT environment variable is not already set.
	// This lets operators running outside of systemd (Docker, bare shell, CI)
	// set a safe memory cap without needing OS-level service configuration.
	// Recommended production value: 5905580032 (≈5.5 GB).
	// Set to 0 (default) to rely solely on the GOMEMLIMIT env var.
	MemoryLimitBytes int64 `yaml:"memory_limit_bytes"`

	// MemoryLimitDisabled, when true, tells the node that running without any
	// memory cap (neither GOMEMLIMIT nor memory_limit_bytes) is intentional.
	// The startup guard then logs the "GOMEMLIMIT is not set" message at DEBUG
	// level instead of WARN, silencing the warning for operators who have
	// deliberately chosen to run uncapped (e.g. containers with an external
	// cgroup limit).  It is contradictory to set this together with a positive
	// memory_limit_bytes; that combination is rejected in Validate().
	// Default: false.
	MemoryLimitDisabled bool `yaml:"memory_limit_disabled"`

	// GCPercent sets the Go garbage-collector target percentage via
	// debug.SetGCPercent.  The runtime triggers a GC cycle when the live
	// heap has grown by this percentage since the previous cycle.
	// Lower values → more frequent GC → lower peak RSS, slightly higher CPU.
	// Higher values → less frequent GC → higher peak RSS, lower CPU overhead.
	//
	// Default: 50.  The Go runtime default is 100 (heap may double between
	// collections); 50 halves the maximum heap growth between GC cycles and
	// is appropriate for long-running validator nodes where low memory
	// variance matters more than minimal GC CPU.
	// Set to -1 to disable the GC entirely (not recommended in production).
	// Set to 0 to use the Go runtime default (100).
	GCPercent int `yaml:"gc_percent"`

	// MaxInMemoryBlocks is the sliding-window size of blocks kept in RAM.
	// Blocks older than (tip − MaxInMemoryBlocks) are evicted from the
	// in-memory maps; they remain available on disk via the LevelDB store.
	// 1 000 blocks at 3 s/block ≈ 50 minutes of reorg history.
	//
	// Operators with very low RAM can lower this value; operators that
	// serve large GetBlock requests to many peers can raise it to reduce
	// disk I/O at the cost of higher baseline RSS.
	// Default: 1000.  Set to 0 to use the default.
	MaxInMemoryBlocks uint64 `yaml:"max_in_memory_blocks"`

	// MempoolEvictIntervalSec is the period between background mempool
	// eviction runs.  Each run removes transactions whose TTL has expired
	// (default TTL: 2 h) and enforces the MaxBytes RAM cap.  Lower values
	// keep the mempool tighter at the cost of slightly more CPU; higher
	// values let old transactions linger longer.
	// Default: 300 (5 minutes).  Set to 0 to use the default.
	MempoolEvictIntervalSec uint64 `yaml:"mempool_evict_interval_sec"`
}

// P2PConfig holds networking settings.
// Bootnodes may be specified as plain "host:port" addresses where host is
// either an IPv4/IPv6 literal or a DNS hostname.  DNS names are resolved
// at connect-time so that node operators can rotate IPs without changing
// their configuration file.
type P2PConfig struct {
	// HandshakeTimeout bounds inbound TLS handshakes so stalled ClientHello
	// connections cannot occupy handshake slots for long. Loaded production
	// default: 3s. Explicit 0 uses the p2p host fallback (10s). Restart to apply.
	HandshakeTimeout time.Duration `yaml:"handshake_timeout"`
	ListenAddr       string        `yaml:"listen_addr"` // e.g. "/ip4/0.0.0.0/tcp/30303"
	Bootnodes        []string      `yaml:"bootnodes"`   // "domain:port" or "ip:port"
	MaxPeers         int           `yaml:"max_peers"`
	MinPeers         int           `yaml:"min_peers"`
	MaxPeersPerIP    int           `yaml:"max_peers_per_ip"` // max inbound connections per source IP (0 = unlimited, recommended: 3)
	// MinOutbound reserves this many peer slots exclusively for outbound dial-outs.
	// Inbound connections are capped at (MaxPeers − MinOutbound) so a validator
	// under an inbound flood can always gossip produced blocks to the network.
	// Recommended: 4.  0 = feature disabled.
	MinOutbound int `yaml:"min_outbound"`
	// AllowedPeers is the required list of hex-encoded SHA-256 SPKI fingerprints
	// when P2P TLS is enabled. Any peer whose TLS fingerprint is not on the list
	// is rejected during the TLS handshake; an empty or malformed list prevents
	// the TLS listener from starting.
	AllowedPeers []string `yaml:"allowed_peers"`
	// PeerWhitelist is an optional list of IP addresses and/or CIDR ranges
	// (e.g. "1.2.3.4", "10.0.0.0/8") whose inbound connections are accepted.
	// When non-empty, any inbound TCP connection whose source IP is not covered
	// by an entry is rejected immediately — before any P2P handshake occurs.
	// Outbound dial-outs to bootnodes and discovery peers are not affected.
	// An empty list means all source IPs are allowed (default behavior).
	PeerWhitelist []string `yaml:"peer_whitelist"`
	// MaxPendingHandshakes caps the number of inbound connections that are
	// concurrently executing the TLS handshake.  A peer that opens many TCP
	// connections but never sends a ClientHello holds one goroutine each for
	// up to 10 s; this cap limits goroutine exhaustion under a connect-flood.
	// 0 = no limit (not recommended).  Default: 20.
	MaxPendingHandshakes int `yaml:"max_pending_handshakes"`
	// IdentityKey is the path to the node's persistent Ed25519 TLS identity key
	// file.  When empty, defaults to <data_dir>/p2p_identity.key.  The file is
	// created on first start and reused on subsequent starts so the node's TLS
	// fingerprint stays stable across restarts.  Pass --reset-p2p-identity on
	// the command line to force regeneration (e.g. after a key compromise).
	IdentityKey string `yaml:"identity_key"`
	// BadBlockHeightLead is how many blocks ahead of our current tip a peer's
	// advertised block height must be before it is counted as an out-of-range
	// (wrong-fork) strike.  Larger values tolerate faster-syncing peers but
	// reduce sensitivity to rogue-fork spam.  Default: 1000.
	BadBlockHeightLead uint64 `yaml:"bad_block_height_lead"`
	// BadBlockBanThreshold is the number of out-of-range blocks a peer may send
	// (within the strike TTL window) before it is temporarily banned.
	// Default: 10.
	BadBlockBanThreshold int `yaml:"bad_block_ban_threshold"`
	// BadBlockBanDuration is how long a peer IP is banned after exceeding
	// BadBlockBanThreshold.  Default: 24h.
	BadBlockBanDuration time.Duration `yaml:"bad_block_ban_duration"`
	// TimestampBanThreshold is the number of MsgBlock messages with a timestamp
	// more than 15 s in the future that a single source IP may send before it is
	// temporarily banned.  Timejacking attacks — where a rogue peer floods
	// future-dated blocks to shift the chain tip's perception of time — are
	// blocked at the P2P dispatch layer once this threshold is crossed.
	// Default: 5.  Set to 0 to disable timestamp-based banning.
	TimestampBanThreshold int `yaml:"timestamp_ban_threshold"`
	// TimestampBanDuration is how long a peer IP stays banned after exceeding
	// TimestampBanThreshold future-timestamp strikes.  Default: 1h.
	TimestampBanDuration time.Duration `yaml:"timestamp_ban_duration"`
	// BanFile is the path to the JSON file where active P2P bans are
	// persisted across restarts.  When empty, defaults to
	// <data_dir>/p2p_bans.json.  Set to "-" to disable persistence.
	BanFile string `yaml:"ban_file"`
	// WhitelistFile is the path to a JSON file where admin-added peer
	// whitelist entries are persisted across restarts.  When empty,
	// defaults to <data_dir>/p2p_whitelist.json.  Set to "-" to disable
	// persistence (whitelist changes via Admin Panel are lost on restart).
	WhitelistFile string `yaml:"whitelist_file"`
	// KeepaliveInterval is how often the keepalive goroutine sends a MsgPing
	// to each connected peer.  The peer's ReadTimeout (30 s) must never fire
	// due to silence from our side; the interval must therefore be well below
	// ReadTimeout.  Allowed range: [1s, 15s].  Default: 10s (0 = use default).
	// Operators on high-latency links may lower this value; operators on fast
	// LANs may raise it to reduce traffic.
	KeepaliveInterval time.Duration `yaml:"keepalive_interval"`
	// MaxBlockIngestPerSec caps the number of blocks per second that any single
	// peer may deliver to this node.  When a syncing peer pushes blocks faster
	// than this limit the dispatch goroutine sleeps just long enough to restore
	// the token count, creating TCP-level backpressure without dropping blocks.
	// Burst is fixed at the same value (one second worth of tokens).
	// Default: 50.  Set to 0 to disable rate limiting (not recommended on
	// resource-constrained nodes).
	MaxBlockIngestPerSec int `yaml:"max_block_ingest_per_sec"`
	// TxRateBurst is the per-source-IP token-bucket capacity for incoming P2P
	// transactions: up to this many transactions may arrive back-to-back from
	// one IP before throttling kicks in.  Protects block-production latency
	// from slow mempool floods that force constant eviction churn.
	// Default: 50.  Set to 0 to disable tx rate limiting.
	TxRateBurst int `yaml:"tx_rate_burst"`
	// TxRateSustained is the sustained transaction rate (tx/sec) each source
	// IP may maintain once its burst allowance is used up.
	// Only effective when tx_rate_burst > 0.  Default: 10.
	TxRateSustained int `yaml:"tx_rate_sustained"`
	// TxRateBanThreshold is the number of throttled (dropped) transactions
	// after which the flooding IP is temporarily banned.  The counter resets
	// as soon as the peer drops back below the rate limit, so only sustained
	// flooding accumulates toward a ban.  Whitelisted IPs are throttled but
	// never banned.  Default: 100.  Set to 0 to throttle without banning.
	TxRateBanThreshold int `yaml:"tx_rate_ban_threshold"`
	// TxRateBanDuration is how long a tx-flooding IP stays banned after
	// exceeding tx_rate_ban_threshold.  Default: 1h.
	TxRateBanDuration time.Duration `yaml:"tx_rate_ban_duration"`
	// MaxStaleBootnodeAge is the maximum time a bootnode may go without a
	// successful DNS resolution before a WARN is emitted on every discovery
	// tick.  The warning includes the bootnode address and the exact age since
	// last successful resolution so operators can identify and fix stale
	// entries before the peer count silently drops to zero.
	// Default: 24h.  Set to 0 to use the default.
	MaxStaleBootnodeAge time.Duration `yaml:"max_stale_bootnode_age"`
	// GetBlockStallTimeout is how long the node waits for a MsgBlock reply
	// after sending MsgGetBlock before the request is considered stalled.  On
	// stall detection a WARN is logged and MsgGetHeaders is re-issued to
	// restart the sync pipeline from the current tip.
	//
	// Tradeoff: lower values recover from a silently-dropped response faster
	// but may produce false-stall warnings on high-latency or congested links.
	// Higher values are safer on slow networks but delay recovery if a peer
	// drops the response without disconnecting.
	//
	// Default: 15s.  Set to 0 to use the default.
	GetBlockStallTimeout time.Duration `yaml:"get_block_stall_timeout"`
	// MaxDialBackoff is the maximum interval between successive dial attempts
	// to an unreachable bootnode.  After each failed dial the wait grows
	// exponentially from 5 s and is capped at MaxDialBackoff so the relay
	// always reconnects within a bounded window when the validator comes back.
	// Default: 5m.  Set to 0 to use the default.
	MaxDialBackoff time.Duration `yaml:"max_dial_backoff"`
}

// ConsensusConfig holds PoA settings.
type ConsensusConfig struct {
	ValidatorAuthorityForkFile   string        `yaml:"validator_authority_fork_file"`
	ValidatorAuthorityForkSHA256 string        `yaml:"validator_authority_fork_sha256"`
	ValidatorKey                 string        `yaml:"validator_key"`      // path to ED25519 key file
	ViewKey                      string        `yaml:"view_key"`           // deprecated; retained for config compatibility, never exposed through unauthenticated REST
	RewardAddress                string        `yaml:"reward_address"`     // APRO wallet address for block rewards
	BlockRewardNAPR              uint64        `yaml:"block_reward_napro"` // legacy pre-authorization reward in nAPRO; ignored after reward authorization activation.
	BlockTime                    time.Duration `yaml:"block_time"`
	OracleURL                    string        `yaml:"oracle_url"`           // HTTP endpoint returning {"price_usd": <float>}; empty = skip
	OracleMaxDeviation           float64       `yaml:"oracle_max_deviation"` // pre-hardening local-feed deviation; post-fork consensus uses a fixed 5% parent-price limit
	// StopProducingAtHeight is an operator safety barrier: this validator will
	// not propose blocks at or above this height. Zero disables the barrier.
	// Relay/non-validator nodes should leave this unset.
	StopProducingAtHeight uint64 `yaml:"stop_producing_at_height"`
	// NonValidator, when true, disables block production on this node. The node
	// still validates and relays all blocks, maintains a full chain copy, and
	// participates in P2P gossip — it simply never proposes or signs blocks.
	// Use this for sync/relay/RPC nodes that should not interfere with consensus.
	// validator_key is still loaded for API identity if specified, but is not
	// passed to the consensus engine.
	NonValidator bool `yaml:"non_validator"`

	// StakingPoolNAPR is the total pre-allocated validator reward pool in nAPRO.
	// When > 0, block rewards are drawn from this pool instead of minting new
	// tokens, keeping Total Supply at 10 B during the pool phase.  After the
	// pool is exhausted, tail_reward_napro is minted per block instead. These
	// fields are legacy-only and stop affecting rewards at authorization activation.
	// Default: 200_000_000_000_000_000 (= 2 000 000 000 APRO × 10^8 nAPRO/APRO).
	// Set to 0 to disable pool-based rewards and use the legacy mint schedule.
	StakingPoolNAPR uint64 `yaml:"staking_pool_napro"`

	// TailRewardNAPR is the per-block mint amount in nAPRO once the staking pool
	// is exhausted.  Unlike pool rewards, tail rewards ARE minted (create new
	// supply).  0 uses the default: 100_000_000 nAPRO = 1 APRO/block.
	TailRewardNAPR uint64 `yaml:"tail_reward_napro"`
	// RingCTV4ActivationHeight is the first block height allowed to contain
	// commitment-binding v4 transfers. Zero activates v4 immediately.
	RingCTV4ActivationHeight uint64 `yaml:"ringct_v4_activation_height"`
	// RingCTCLSAGActivationHeight is the first height requiring RingCT v5.
	// Zero deliberately disables v5 rather than activating it immediately.
	RingCTCLSAGActivationHeight uint64 `yaml:"ring_ct_clsag_activation_height"`
	// RingCTAmountBindingActivationHeight is the first height requiring
	// verifiable encrypted-amount proofs in transaction versions 13/14.
	// It must be coordinated across validators; zero disables this fork.
	RingCTAmountBindingActivationHeight uint64 `yaml:"ring_ct_amount_binding_activation_height"`
	// StakedCollateralRingExclusionActivationHeight is the first block height
	// whose CLSAG rings must exclude staked collateral. Zero disables this fork.
	StakedCollateralRingExclusionActivationHeight uint64 `yaml:"staked_collateral_ring_exclusion_activation_height"`
	// RewardAuthorizationActivationHeight is an optional explicit first block
	// height for authorized rewards. Zero defers to the security hardening height.
	RewardAuthorizationActivationHeight uint64 `yaml:"reward_authorization_activation_height"`
	// SecurityHardeningActivationHeight activates deterministic validator tie
	// breaking, output-key uniqueness, block limits, a fixed 5% oracle limit
	// against the parent price, and reward authorization when its explicit
	// height is zero. Mainnet validators must use the coordinated height. A
	// non-validator staging node may test a candidate height before that value is
	// coordinated for validators.
	SecurityHardeningActivationHeight uint64 `yaml:"security_hardening_activation_height"`
	// LPoDBeneficiaryActivationHeight adds strict wallet-key/network checks for
	// new deposit/top-up actions, preserving legacy withdrawals and old replay.
	LPoDBeneficiaryActivationHeight uint64 `yaml:"lpod_beneficiary_activation_height"`
	// LPoDRecoveryActivationHeight independently gates version-15 full exits.
	LPoDRecoveryActivationHeight uint64 `yaml:"lpod_recovery_activation_height"`
	// WitnessActivationHeight requires versioned full transaction commitments.
	// On Mainnet, omitted/zero means the compiled network schedule, not disabled.
	// Zero disables it only on development networks.
	WitnessActivationHeight uint64 `yaml:"witness_activation_height"`
	// RehearsalFinalityV2Height overrides only finality vote encoding for an
	// isolated, non-signing rehearsal. Zero preserves the existing schedule.
	RehearsalFinalityV2Height uint64 `yaml:"rehearsal_finality_v2_height"`
	// AVMActivationHeight is the first block allowed to execute native Wasm
	// contracts. Zero disables AVM consensus to prevent an uncoordinated fork.
	AVMActivationHeight uint64 `yaml:"avm_activation_height"`
	// AVMCheckpointFile is the signed, versioned state snapshot used to bound
	// AVM recovery replay. Relative paths are resolved under data_dir.
	AVMCheckpointFile string `yaml:"avm_checkpoint_file"`
	// AVMCheckpointTrustAuthorities are explicit Ed25519 public-key pins for
	// AVM state witnesses. Private keys must not be stored in node.yaml.
	AVMCheckpointTrustAuthorities []string `yaml:"avm_checkpoint_trust_authorities"`
	// AVMCheckpointWitnessThreshold is the required number of distinct
	// signatures on a v2 checkpoint. A threshold of 1 is allowed only when
	// exactly one trusted authority is configured; larger authority sets
	// require at least 2 signatures.
	AVMCheckpointWitnessThreshold int `yaml:"avm_checkpoint_witness_threshold"`
	// AVMGasBurnActivationHeight is the first block that burns the mandatory
	// AVM gas fee instead of paying it as a validator tip. Zero disables the
	// new rule and preserves historical block reward accounting. This is
	// consensus-critical: coordinate the same future height on every validator.
	AVMGasBurnActivationHeight uint64 `yaml:"avm_gas_burn_activation_height"`
	// GuardianFundActivationHeight activates the one-off locked 1B APRO
	// nominal-supply materialization. Zero disables it.
	GuardianFundActivationHeight uint64 `yaml:"guardian_fund_activation_height"`
	// GuardianFundChainAnchor is the 32-byte canonical genesis block hash.
	// Startup verifies it against the stored chain. It must be set together
	// with a non-zero activation height.
	GuardianFundChainAnchor string `yaml:"guardian_fund_chain_anchor"`
	// LPoDMigrationFile is a complete, height/genesis-bound reconciliation witness.
	// Empty disables the fork. Merely setting a target amount never funds the pool.
	LPoDMigrationFile string `yaml:"lpod_migration_file"`
	// LPoDDailyUpgradeHeight activates signed position top-ups and daily 20:00
	// Moscow payout processing. Zero leaves the historical per-block rules intact.
	LPoDDailyUpgradeHeight uint64 `yaml:"lpod_daily_upgrade_height"`
	// LPoDValidatorDailyUpgradeHeight activates deferred validator rewards at
	// the 20:00 Moscow settlement boundary. It is consensus-critical and must
	// be coordinated at one future height across all validators; zero disables it.
	LPoDValidatorDailyUpgradeHeight uint64 `yaml:"lpod_validator_daily_upgrade_height"`
	// FinalityMigrationFile is a signed, versioned attestation for one exact
	// historical finality certificate. Empty leaves ordinary quorum checks intact.
	FinalityMigrationFile string `yaml:"finality_migration_file"`
	// FinalityMigrationTrustAuthorities are pinned validator identities allowed
	// to authorize that one-certificate migration. They are not genesis validators.
	FinalityMigrationTrustAuthorities []string `yaml:"finality_migration_trust_authorities"`
	// StakeKeyImageV4ActivationHeight requires v4 stake deposits to prove that
	// collateral's key image has never been spent. It is consensus-critical and
	// must use the same future height on every validator; zero leaves legacy
	// deposit formats enabled.
	StakeKeyImageV4ActivationHeight uint64 `yaml:"stake_key_image_v4_activation_height"`
	// StakeCollateralMigrationV1ActivationHeight enables owner-authorized
	// retained-collateral recovery metadata. Zero keeps migration transactions
	// disabled; monetary slash settlement is a separate protocol transition.
	StakeCollateralMigrationV1ActivationHeight uint64 `yaml:"stake_collateral_migration_v1_activation_height"`
	// Deprecated legacy gate for the fixed 10% transaction. It must remain zero
	// on every running node; the selected Ethereum-style model needs a new wire
	// version and independent coordinated activation.
	StakeSlashSettlementV1ActivationHeight uint64 `yaml:"stake_slash_settlement_v1_activation_height"`
	// ValidatorPenaltyV2ActivationHeight enables canonical participation
	// receipts and inactivity-score accounting. Zero keeps them off.
	ValidatorPenaltyV2ActivationHeight uint64 `yaml:"validator_penalty_v2_activation_height"`
	// StakeSlashSettlementV2ActivationHeight independently gates monetary
	// double-block penalties. A trusted historical proof verifier is required
	// by consensus before a nonzero value can start.
	StakeSlashSettlementV2ActivationHeight uint64 `yaml:"stake_slash_settlement_v2_activation_height"`
	// ViewChangeActivationHeight enables BFT round-change certificates with
	// prepared-lock safety enforcement. Zero keeps view-change disabled.
	ViewChangeActivationHeight uint64 `yaml:"view_change_activation_height"`
	// SaleMigrationFile is a local signed checkpoint and disjoint allocation
	// witness. Empty disables sales; it is not an amount or payment-server flag.
	SaleMigrationFile string `yaml:"sale_migration_file"`
	// Future, coordinated activation of the fixed annual Development Fund schedule.
	GenesisVestingActivationHeight uint64 `yaml:"genesis_vesting_activation_height"`
	GenesisVestingFundingFile      string `yaml:"genesis_vesting_funding_file"`
	// LPoDV2TrustAuthorities is the explicit version-2 checkpoint trust anchor.
	// Values are exact 32-byte Ed25519 public-key hex strings; empty disables v2.
	// It is independent of genesis validators and never changes the consensus
	// validator list. Private signing keys must not be placed in node config.
	LPoDV2TrustAuthorities []string `yaml:"lpod_v2_trust_authorities"`
	// LPoDV3TrustAuthorities explicitly authorize the trust-attested nominal
	// reclassification. They do not change the consensus validator set.
	LPoDV3TrustAuthorities []string `yaml:"lpod_v3_trust_authorities"`
	// RegistryBootstrap is an explicit operator-attested offline recovery anchor.
	// It is not independent historical committee authentication.
	RegistryBootstrap *RegistryBootstrapConfig `yaml:"registry_bootstrap"`
}

// RegistryBootstrapConfig describes operator-attested offline recovery inputs.
// It is not independent authentication of the historical committee.
type RegistryBootstrapConfig struct {
	Trust        string `yaml:"trust"`
	SnapshotFile string `yaml:"snapshot_file"`
	SHA256       string `yaml:"sha256"`
	Height       uint64 `yaml:"height"`
	// Optional separately pinned public KI export from a DB at this exact anchor.
	// Old DB-backed snapshots intentionally omit historical key images.
	KeyImageFile   string `yaml:"key_image_file"`
	KeyImageSHA256 string `yaml:"key_image_sha256"`
}

// APIConfig holds RPC/REST settings.
type APIConfig struct {
	Enabled    bool     `yaml:"enabled"`
	ListenAddr string   `yaml:"listen_addr"`
	CORS       []string `yaml:"cors"`
	// Key gates every privileged RPC, admin, and network-mutation method.
	// Privileged methods fail closed when this is empty.
	Key string `yaml:"key"`
}

// GenesisRef points to the genesis file.
type GenesisRef struct {
	File string `yaml:"file"`
}

// PruningConfig controls how much historical block data is kept on disk.
type PruningConfig struct {
	// Mode is either "archive" (keep all data forever) or "light" (strip old tx
	// data, keeping only block headers + height index).  Default: "archive".
	Mode string `yaml:"mode"`
	// KeepBlocks is the number of recent blocks whose full transaction data is
	// retained.  Blocks older than (tip − KeepBlocks) have their TxData erased.
	// Only effective in "light" mode.  Default: 100_000 (~3.5 days at 3 s/block).
	KeepBlocks uint64 `yaml:"keep_blocks"`
}

// DefaultConfig returns sensible defaults for a testnet node.
func DefaultConfig() *Config {
	return &Config{
		Network:  Testnet,
		DataDir:  "./data",
		LogLevel: "info",
		P2P: P2PConfig{
			ListenAddr:            "/ip4/0.0.0.0/tcp/30303",
			MaxPeers:              50,
			MinPeers:              4,
			MaxPeersPerIP:         3,  // eclipse/partition guard: max 3 connections per source IP
			MinOutbound:           4,  // always keep 4 slots free for outbound dial-outs
			MaxPendingHandshakes:  20, // goroutine-exhaustion guard: cap in-flight TLS handshakes
			HandshakeTimeout:      3 * time.Second,
			BadBlockHeightLead:    1000,
			BadBlockBanThreshold:  5,
			BadBlockBanDuration:   24 * time.Hour,
			TimestampBanThreshold: 5, // ban peers that send 5+ future-timestamped blocks
			TimestampBanDuration:  time.Hour,
			MaxBlockIngestPerSec:  50,  // cap sync-peer block delivery to prevent CPU spikes
			TxRateBurst:           50,  // per-IP tx burst allowance (mempool-flood guard)
			TxRateSustained:       10,  // per-IP sustained tx/sec after burst is spent
			TxRateBanThreshold:    100, // sustained violations before a temporary ban
			TxRateBanDuration:     time.Hour,
			MaxStaleBootnodeAge:   24 * time.Hour,  // warn when a bootnode DNS hasn't resolved for this long
			MaxDialBackoff:        5 * time.Minute, // cap per-bootnode retry interval so relay always recovers
		},
		Consensus: ConsensusConfig{
			BlockTime: time.Second,
		},
		API: APIConfig{
			Enabled:    true,
			ListenAddr: "127.0.0.1:8545",
		},
		Genesis: GenesisRef{
			File: "config/genesis-testnet.yaml",
		},
		Pruning: PruningConfig{
			Mode:       "archive",
			KeepBlocks: 100_000,
		},
		Snapshot: SnapshotConfig{
			UTXOCountTolerancePct:    1.0,
			PeriodicSnapshotInterval: 500,
			ScanCheckpointInterval:   50_000,
		},
		Pprof: PprofConfig{
			Enabled:    false,
			ListenAddr: "127.0.0.1:8546",
		},
		MaxInMemoryBlocks:       1_000,
		MempoolEvictIntervalSec: 300,
		Maintenance: MaintenanceConfig{
			RestartEnabled: true,
			RestartAt:      "04:00",
		},
	}
}

// Load reads a YAML config file and overlays environment variables.
func Load(path string) (*Config, error) {
	cfg := DefaultConfig()

	// #nosec G304 -- Explicit local startup configuration path selected by the node operator.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}

	// Environment overrides
	if v := os.Getenv("APEROD_DATA_DIR"); v != "" {
		cfg.DataDir = v
	}
	if v := os.Getenv("APEROD_LOG_LEVEL"); v != "" {
		cfg.LogLevel = v
	}
	if v := os.Getenv("APEROD_P2P_ADDR"); v != "" {
		cfg.P2P.ListenAddr = v
	}
	if v := os.Getenv("APEROD_VALIDATOR_KEY"); v != "" {
		cfg.Consensus.ValidatorKey = v
	}
	if v := os.Getenv("APEROD_REWARD_ADDRESS"); v != "" {
		cfg.Consensus.RewardAddress = v
	}

	return cfg, nil
}

// Warnings returns a list of non-fatal configuration warnings that operators
// should investigate but that do not prevent the node from starting.
func (c *Config) Warnings() []string {
	var ws []string
	if len(c.P2P.AllowedPeers) > 0 && len(c.P2P.Bootnodes) == 0 {
		ws = append(ws, "allowed_peers is set but bootnodes is empty — node may be isolated (no peers to connect to)")
	}
	// Rogue-peer ban safety checks.  These are warnings (not hard failures) because
	// operators may have deliberate reasons to raise the thresholds (e.g. a private
	// test network with a single trusted peer that produces many chain-fork messages).
	// However, values well above the safe defaults effectively disable the rogue-fork
	// ban and leave the node unprotected against adversarial peers.
	const safeBanThreshold = 50
	const safeHeightLead = 10_000
	if c.P2P.BadBlockBanThreshold > safeBanThreshold {
		ws = append(ws, fmt.Sprintf(
			"p2p.bad_block_ban_threshold is %d, which is above the recommended safe maximum of %d — "+
				"a very large threshold effectively disables the rogue-fork ban and allows adversarial peers "+
				"to send wrong-fork blocks indefinitely without being banned; recommended value: 5–10",
			c.P2P.BadBlockBanThreshold, safeBanThreshold,
		))
	}
	if c.P2P.BadBlockHeightLead > safeHeightLead {
		ws = append(ws, fmt.Sprintf(
			"p2p.bad_block_height_lead is %d, which is above the recommended safe maximum of %d — "+
				"a very large height lead reduces sensitivity to rogue-fork spam and may allow adversarial "+
				"peers to avoid ban detection for extended periods; recommended value: 500–2000",
			c.P2P.BadBlockHeightLead, safeHeightLead,
		))
	}
	// A very short ban duration means a rogue peer is unbanned within seconds
	// of each strike window and effectively faces no penalty.  Warn when the
	// operator has explicitly set bad_block_ban_duration to a value below the
	// safe minimum (1 hour).  The zero value means "use the default" (24 h)
	// and is therefore never flagged.
	const safeBanDuration = time.Hour
	if c.P2P.BadBlockBanDuration > 0 && c.P2P.BadBlockBanDuration < safeBanDuration {
		ws = append(ws, fmt.Sprintf(
			"p2p.bad_block_ban_duration is %s, which is below the recommended safe minimum of %s — "+
				"a very short ban duration effectively disables the rogue-fork ban because a misbehaving "+
				"peer is unbanned almost immediately after each strike window; recommended value: 24h",
			c.P2P.BadBlockBanDuration, safeBanDuration,
		))
	}
	// Bootnode-whitelist cross-check: when the bad-block ban is active and
	// bootnodes are configured, every bootnode IP should appear in peer_whitelist.
	// If a relay node falls significantly behind the validator, gossip blocks from
	// the validator will arrive above the relay's tip, accumulate bad-block strikes,
	// and trigger a ban that severs the only sync path.  DNS bootnodes are skipped
	// because they cannot be resolved at config-load time.
	if len(c.P2P.Bootnodes) > 0 && c.P2P.BadBlockBanThreshold != 0 {
		var wlIPs []net.IP
		var wlNets []*net.IPNet
		for _, entry := range c.P2P.PeerWhitelist {
			if ip := net.ParseIP(entry); ip != nil {
				wlIPs = append(wlIPs, ip)
			} else if _, cidr, err := net.ParseCIDR(entry); err == nil {
				wlNets = append(wlNets, cidr)
			}
		}
		banDur := c.P2P.BadBlockBanDuration
		if banDur == 0 {
			banDur = 24 * time.Hour
		}
		for _, bn := range c.P2P.Bootnodes {
			host, _, err := net.SplitHostPort(bn)
			if err != nil {
				continue
			}
			ip := net.ParseIP(host)
			if ip == nil {
				continue // DNS bootnode — cannot resolve at config-load time
			}
			covered := false
			for _, wlIP := range wlIPs {
				if wlIP.Equal(ip) {
					covered = true
					break
				}
			}
			if !covered {
				for _, cidr := range wlNets {
					if cidr.Contains(ip) {
						covered = true
						break
					}
				}
			}
			if !covered {
				ws = append(ws, fmt.Sprintf(
					"bootnode %s is not in p2p.peer_whitelist — if this relay node falls "+
						"behind the validator, gossip blocks from %s will accumulate "+
						"bad-block strikes and trigger a %s ban that blocks all header-sync; "+
						"add %q to p2p.peer_whitelist",
					host, host, banDur, host,
				))
			}
		}
	}
	return ws
}

// Validate checks that required fields are present and valid.
func (c *Config) Validate() error {
	if c.MempoolEvictIntervalSec > maxMempoolEvictIntervalSec {
		return fmt.Errorf("mempool_evict_interval_sec exceeds time.Duration range (maximum %d)", maxMempoolEvictIntervalSec)
	}
	switch c.Network {
	case Mainnet, Testnet, Devnet:
		// Only the exact canonical spellings are supported. In particular,
		// aliases such as " MAINNET " must not bypass network-specific guards.
	default:
		if c.Network == "" {
			return fmt.Errorf("network must be set")
		}
		return fmt.Errorf("unsupported network %q; use mainnet, testnet, or devnet", c.Network)
	}
	if anchor := c.Consensus.RegistryBootstrap; anchor != nil {
		if anchor.KeyImageFile != "" || anchor.KeyImageSHA256 != "" {
			digest, err := hex.DecodeString(anchor.KeyImageSHA256)
			if anchor.KeyImageFile == "" || err != nil || len(digest) != 32 {
				return fmt.Errorf("registry_bootstrap key-image file requires a SHA-256 digest")
			}
		}
		digest, err := hex.DecodeString(anchor.SHA256)
		if !c.Consensus.NonValidator || anchor.Trust != "operator_attested" ||
			anchor.Height == 0 || anchor.SnapshotFile == "" || err != nil || len(digest) != 32 {
			return fmt.Errorf("registry_bootstrap requires non_validator, trust: operator_attested, snapshot_file, height > 0 and a SHA-256 digest")
		}
	}
	if c.DataDir == "" {
		return fmt.Errorf("data_dir must be set")
	}
	if c.P2P.MaxPeers < c.P2P.MinPeers {
		return fmt.Errorf("max_peers (%d) must be >= min_peers (%d)", c.P2P.MaxPeers, c.P2P.MinPeers)
	}
	if c.Consensus.BlockTime <= 0 {
		return fmt.Errorf("block_time must be positive")
	}
	if c.Consensus.StopProducingAtHeight > uint64(1<<63-1) {
		return fmt.Errorf("stop_producing_at_height (%d) exceeds the supported maximum (%d)",
			c.Consensus.StopProducingAtHeight, uint64(1<<63-1))
	}
	if c.Consensus.LPoDDailyUpgradeHeight > uint64(1<<63-1) {
		return fmt.Errorf("lpod_daily_upgrade_height exceeds the supported maximum")
	}
	if c.Consensus.LPoDValidatorDailyUpgradeHeight > uint64(1<<63-1) {
		return fmt.Errorf("lpod_validator_daily_upgrade_height exceeds the supported maximum")
	}
	if c.Consensus.StopProducingAtHeight > 0 && c.Consensus.NonValidator {
		return fmt.Errorf("stop_producing_at_height is only valid for validator nodes")
	}
	rewardActivation := c.Consensus.RewardAuthorizationActivationHeight
	securityHardeningActivation := c.Consensus.SecurityHardeningActivationHeight
	beneficiaryActivation := c.Consensus.LPoDBeneficiaryActivationHeight
	recoveryActivation := c.Consensus.LPoDRecoveryActivationHeight
	if recoveryActivation > uint64(1<<63-1) {
		return fmt.Errorf("lpod_recovery_activation_height exceeds the supported maximum")
	}
	if c.Network == Mainnet && recoveryActivation != MainnetLPoDRecoveryActivationHeight {
		return fmt.Errorf("mainnet lpod_recovery_activation_height must match the coordinated height %d",
			MainnetLPoDRecoveryActivationHeight)
	}
	if _, err := ResolveWitnessActivationHeight(c.Network, c.Consensus.WitnessActivationHeight); err != nil {
		return err
	}
	if beneficiaryActivation > uint64(1<<63-1) {
		return fmt.Errorf("lpod_beneficiary_activation_height exceeds the supported maximum")
	}
	if c.Network == Mainnet && beneficiaryActivation != MainnetLPoDBeneficiaryActivationHeight {
		return fmt.Errorf("mainnet lpod_beneficiary_activation_height must match the coordinated height %d",
			MainnetLPoDBeneficiaryActivationHeight)
	}
	if h := c.Consensus.RehearsalFinalityV2Height; h != 0 {
		if c.Network != Mainnet || !c.Consensus.NonValidator {
			return fmt.Errorf("rehearsal_finality_v2_height is only valid for non-signing Mainnet rehearsals")
		}
		if c.Consensus.ValidatorKey != "" {
			return fmt.Errorf("rehearsal_finality_v2_height does not accept a validator_key")
		}
		if h > uint64(1<<63-1) || h < securityHardeningActivation {
			return fmt.Errorf("rehearsal_finality_v2_height must be supported and not precede security_hardening_activation_height")
		}
	}
	ringCTActivation := c.Consensus.RingCTV4ActivationHeight
	clsagActivation := c.Consensus.RingCTCLSAGActivationHeight
	amountBindingActivation := c.Consensus.RingCTAmountBindingActivationHeight
	if c.Network == Mainnet {
		if !c.Consensus.NonValidator && strings.TrimSpace(c.Consensus.ValidatorKey) == "" {
			return fmt.Errorf(
				"mainnet validator requires an explicit consensus.validator_key; refusing to generate a new unregistered key",
			)
		}
		if securityHardeningActivation == 0 {
			return fmt.Errorf("mainnet security_hardening_activation_height must be explicitly configured")
		}
		if !c.Consensus.NonValidator &&
			securityHardeningActivation != MainnetSecurityHardeningActivationHeight {
			return fmt.Errorf(
				"mainnet validator security_hardening_activation_height must match the coordinated height %d",
				MainnetSecurityHardeningActivationHeight,
			)
		}
	}
	if securityHardeningActivation > 0 && ringCTActivation > 0 &&
		securityHardeningActivation < ringCTActivation {
		return fmt.Errorf(
			"security_hardening_activation_height (%d) must be >= ringct_v4_activation_height (%d)",
			securityHardeningActivation, ringCTActivation,
		)
	}
	if c.Network == Mainnet && securityHardeningActivation > 0 {
		if c.Consensus.OracleMaxDeviation <= 0 {
			return fmt.Errorf("oracle_max_deviation must be set for mainnet security hardening")
		}
		if !c.Consensus.NonValidator && c.Consensus.OracleURL == "" {
			return fmt.Errorf("oracle_url must be set for mainnet validators with security hardening")
		}
	}
	stakedRingActivation := c.Consensus.StakedCollateralRingExclusionActivationHeight
	if c.Network == "mainnet" && stakedRingActivation == 0 {
		return fmt.Errorf("mainnet nodes must configure staked_collateral_ring_exclusion_activation_height")
	}
	if clsagActivation > 0 && ringCTActivation > 0 && clsagActivation < ringCTActivation {
		return fmt.Errorf(
			"ring_ct_clsag_activation_height (%d) must be >= ringct_v4_activation_height (%d)",
			clsagActivation, ringCTActivation,
		)
	}
	if amountBindingActivation > 0 && clsagActivation == 0 {
		return fmt.Errorf("ring_ct_amount_binding_activation_height requires ring_ct_clsag_activation_height")
	}
	if amountBindingActivation > 0 && amountBindingActivation < clsagActivation {
		return fmt.Errorf(
			"ring_ct_amount_binding_activation_height (%d) must be >= ring_ct_clsag_activation_height (%d)",
			amountBindingActivation, clsagActivation,
		)
	}
	if amountBindingActivation > uint64(1<<63-1) {
		return fmt.Errorf("ring_ct_amount_binding_activation_height exceeds the supported maximum")
	}
	if stakedRingActivation > 0 && clsagActivation == 0 {
		return fmt.Errorf("staked_collateral_ring_exclusion_activation_height requires ring_ct_clsag_activation_height")
	}
	if stakedRingActivation > 0 && stakedRingActivation < clsagActivation {
		return fmt.Errorf(
			"staked_collateral_ring_exclusion_activation_height (%d) must be >= ring_ct_clsag_activation_height (%d)",
			stakedRingActivation, clsagActivation,
		)
	}
	if rewardActivation > 0 && ringCTActivation > 0 && rewardActivation < ringCTActivation {
		return fmt.Errorf(
			"reward_authorization_activation_height (%d) must be >= ringct_v4_activation_height (%d)",
			rewardActivation, ringCTActivation,
		)
	}
	avmActivation := c.Consensus.AVMActivationHeight
	avmGasBurnActivation := c.Consensus.AVMGasBurnActivationHeight
	if avmGasBurnActivation > 0 {
		if avmActivation == 0 {
			return fmt.Errorf("avm_gas_burn_activation_height requires avm_activation_height")
		}
		if avmGasBurnActivation <= avmActivation {
			return fmt.Errorf(
				"avm_gas_burn_activation_height (%d) must be strictly greater than avm_activation_height (%d)",
				avmGasBurnActivation, avmActivation,
			)
		}
		if rewardActivation == 0 {
			return fmt.Errorf("avm_gas_burn_activation_height requires reward_authorization_activation_height")
		}
		if avmGasBurnActivation < rewardActivation {
			return fmt.Errorf(
				"avm_gas_burn_activation_height (%d) must be >= reward_authorization_activation_height (%d)",
				avmGasBurnActivation, rewardActivation,
			)
		}
	}
	guardianActivation := c.Consensus.GuardianFundActivationHeight
	if c.Consensus.LPoDDailyUpgradeHeight > 0 && c.Consensus.LPoDMigrationFile == "" {
		return fmt.Errorf("lpod_daily_upgrade_height requires a canonical LPoD migration")
	}
	if c.Consensus.LPoDValidatorDailyUpgradeHeight > 0 && c.Consensus.LPoDMigrationFile == "" {
		return fmt.Errorf("lpod_validator_daily_upgrade_height requires a canonical LPoD migration")
	}
	if c.Consensus.StakeCollateralMigrationV1ActivationHeight > 0 && c.Consensus.LPoDMigrationFile == "" {
		return fmt.Errorf("stake_collateral_migration_v1_activation_height requires a canonical LPoD migration")
	}
	if err := validateMainnetPenaltyActivations(
		c.Network,
		c.Consensus.StakeKeyImageV4ActivationHeight,
		c.Consensus.StakeCollateralMigrationV1ActivationHeight,
		c.Consensus.ValidatorPenaltyV2ActivationHeight,
	); err != nil {
		return err
	}
	if err := validateLegacySlashSettlementActivation(
		c.Network, c.Consensus.StakeSlashSettlementV1ActivationHeight,
	); err != nil {
		return err
	}
	if c.Consensus.StakeSlashSettlementV1ActivationHeight > 0 {
		if c.Consensus.LPoDMigrationFile == "" {
			return fmt.Errorf("stake_slash_settlement_v1_activation_height requires a canonical LPoD migration")
		}
		if c.Consensus.StakeCollateralMigrationV1ActivationHeight == 0 ||
			c.Consensus.StakeSlashSettlementV1ActivationHeight < c.Consensus.StakeCollateralMigrationV1ActivationHeight {
			return fmt.Errorf("stake_slash_settlement_v1_activation_height requires non-later stake_collateral_migration_v1_activation_height")
		}
	}
	if c.Consensus.ValidatorPenaltyV2ActivationHeight > uint64(1<<63-1) {
		return fmt.Errorf("validator_penalty_v2_activation_height exceeds the supported maximum")
	}
	if c.Consensus.ValidatorPenaltyV2ActivationHeight > 0 {
		if c.Consensus.ValidatorPenaltyV2ActivationHeight%100 != 0 {
			return fmt.Errorf("validator_penalty_v2_activation_height must be an epoch boundary")
		}
		if c.Consensus.LPoDMigrationFile == "" {
			return fmt.Errorf("validator_penalty_v2_activation_height requires a canonical LPoD migration")
		}
		if c.Consensus.StakeCollateralMigrationV1ActivationHeight == 0 ||
			c.Consensus.ValidatorPenaltyV2ActivationHeight < c.Consensus.StakeCollateralMigrationV1ActivationHeight {
			return fmt.Errorf("validator_penalty_v2_activation_height requires non-later stake_collateral_migration_v1_activation_height")
		}
	}
	if c.Consensus.StakeSlashSettlementV2ActivationHeight > uint64(1<<63-1) {
		return fmt.Errorf("stake_slash_settlement_v2_activation_height exceeds the supported maximum")
	}
	if c.Consensus.StakeSlashSettlementV2ActivationHeight > 0 {
		if c.Consensus.StakeSlashSettlementV2ActivationHeight%100 != 0 {
			return fmt.Errorf("stake_slash_settlement_v2_activation_height must be an epoch boundary")
		}
		if c.Consensus.LPoDMigrationFile == "" {
			return fmt.Errorf("stake_slash_settlement_v2_activation_height requires a canonical LPoD migration")
		}
		if c.Consensus.StakeCollateralMigrationV1ActivationHeight == 0 ||
			c.Consensus.StakeSlashSettlementV2ActivationHeight < c.Consensus.StakeCollateralMigrationV1ActivationHeight {
			return fmt.Errorf("stake_slash_settlement_v2_activation_height requires non-later stake_collateral_migration_v1_activation_height")
		}
	}
	if c.Consensus.LPoDValidatorDailyUpgradeHeight > 0 &&
		c.Consensus.LPoDDailyUpgradeHeight > c.Consensus.LPoDValidatorDailyUpgradeHeight {
		return fmt.Errorf("lpod_validator_daily_upgrade_height must not precede lpod_daily_upgrade_height")
	}
	if c.Consensus.GenesisVestingActivationHeight > 0 && c.Consensus.LPoDMigrationFile == "" {
		return fmt.Errorf("genesis_vesting_activation_height requires a canonical LPoD migration")
	}
	if (c.Consensus.GenesisVestingActivationHeight > 0) != (c.Consensus.GenesisVestingFundingFile != "") {
		return fmt.Errorf("genesis vesting activation height and purpose-bound funding file must be set together")
	}
	guardianAnchor := c.Consensus.GuardianFundChainAnchor
	if (guardianActivation == 0) != (guardianAnchor == "") {
		return fmt.Errorf("guardian_fund_activation_height and guardian_fund_chain_anchor must be set together")
	}
	if guardianActivation > 0 {
		raw, err := hex.DecodeString(guardianAnchor)
		if err != nil || len(raw) != 32 {
			return fmt.Errorf("guardian_fund_chain_anchor must be exactly 32-byte hex")
		}
		var zero = make([]byte, 32)
		if string(raw) == string(zero) {
			return fmt.Errorf("guardian_fund_chain_anchor must not be zero")
		}
	}
	if avmActivation > 0 && clsagActivation == 0 {
		return fmt.Errorf("avm_activation_height requires ring_ct_clsag_activation_height")
	}
	if avmActivation > 0 && avmActivation < clsagActivation {
		return fmt.Errorf(
			"avm_activation_height (%d) must be >= ring_ct_clsag_activation_height (%d)",
			avmActivation, clsagActivation,
		)
	}
	if c.Consensus.AVMCheckpointFile != "" && len(c.Consensus.AVMCheckpointTrustAuthorities) == 0 {
		return fmt.Errorf("avm_checkpoint_file requires avm_checkpoint_trust_authorities")
	}
	if c.Consensus.FinalityMigrationFile != "" && len(c.Consensus.FinalityMigrationTrustAuthorities) == 0 {
		return fmt.Errorf("finality_migration_file requires finality_migration_trust_authorities")
	}
	if c.Consensus.FinalityMigrationFile == "" && len(c.Consensus.FinalityMigrationTrustAuthorities) != 0 {
		return fmt.Errorf("finality_migration_trust_authorities requires finality_migration_file")
	}
	if len(c.Consensus.FinalityMigrationTrustAuthorities) > 256 {
		return fmt.Errorf("finality migration has too many trust authorities")
	}
	if c.Consensus.AVMCheckpointWitnessThreshold != 0 &&
		len(c.Consensus.AVMCheckpointTrustAuthorities) == 0 {
		return fmt.Errorf("avm_checkpoint_witness_threshold requires avm_checkpoint_trust_authorities")
	}
	if len(c.Consensus.AVMCheckpointTrustAuthorities) > 0 {
		if avmActivation == 0 {
			return fmt.Errorf("avm_checkpoint_trust_authorities requires avm_activation_height")
		}
		threshold := c.Consensus.AVMCheckpointWitnessThreshold
		authorityCount := len(c.Consensus.AVMCheckpointTrustAuthorities)
		if threshold < 1 ||
			(threshold == 1 && authorityCount != 1) ||
			(threshold > 1 && threshold > authorityCount) {
			return fmt.Errorf(
				"avm_checkpoint_witness_threshold must be 1 for one authority or between 2 and the authority count (%d)",
				authorityCount,
			)
		}
		seen := make(map[string]struct{}, len(c.Consensus.AVMCheckpointTrustAuthorities))
		for i, encoded := range c.Consensus.AVMCheckpointTrustAuthorities {
			raw, err := hex.DecodeString(encoded)
			if err != nil || len(raw) != 32 {
				return fmt.Errorf("avm_checkpoint_trust_authorities[%d] must be exactly 32-byte hex", i)
			}
			allZero := true
			for _, b := range raw {
				if b != 0 {
					allZero = false
					break
				}
			}
			if allZero {
				return fmt.Errorf("avm_checkpoint_trust_authorities[%d] must not be zero", i)
			}
			if _, duplicate := seen[string(raw)]; duplicate {
				return fmt.Errorf("avm_checkpoint_trust_authorities contains a duplicate key")
			}
			seen[string(raw)] = struct{}{}
		}
	}
	rewardAuthorizationEnforcementActivation := rewardActivation
	if rewardAuthorizationEnforcementActivation == 0 {
		rewardAuthorizationEnforcementActivation = securityHardeningActivation
	}
	if rewardAuthorizationEnforcementActivation > 0 &&
		!c.Consensus.NonValidator && c.Consensus.RewardAddress == "" {
		return fmt.Errorf(
			"reward_address must be set for validators when reward authorization is active",
		)
	}
	if rewardAuthorizationEnforcementActivation > 0 && !c.Consensus.NonValidator {
		rewardNetwork, _, _, err := crypto.DecodeAddress(crypto.Address(c.Consensus.RewardAddress))
		if err != nil {
			return fmt.Errorf("invalid reward_address for reward authorization: %w", err)
		}
		expectedNetwork := crypto.MainnetByte
		switch c.Network {
		case Testnet:
			expectedNetwork = crypto.TestnetByte
		case Devnet:
			expectedNetwork = crypto.DevnetByte
		}
		if rewardNetwork != expectedNetwork {
			return fmt.Errorf(
				"reward_address network byte 0x%02x does not match configured network %q",
				byte(rewardNetwork), c.Network,
			)
		}
	}
	if c.Pruning.Mode != "" && c.Pruning.Mode != "archive" && c.Pruning.Mode != "light" {
		return fmt.Errorf("pruning.mode must be \"archive\" or \"light\", got %q", c.Pruning.Mode)
	}
	// memory_limit_bytes = 0 means "not set"; negative values panic debug.SetMemoryLimit;
	// values below 512 MiB cause immediate GC thrash before the UTXO set can load.
	const minSafeMemoryLimit int64 = 512 * 1024 * 1024 // 512 MiB
	if c.MemoryLimitBytes < 0 {
		return fmt.Errorf(
			"memory_limit_bytes (%d) must not be negative — use 0 to disable or set a value >= %d (512 MiB)",
			c.MemoryLimitBytes, minSafeMemoryLimit,
		)
	}
	if c.MemoryLimitBytes > 0 && c.MemoryLimitBytes < minSafeMemoryLimit {
		return fmt.Errorf(
			"memory_limit_bytes (%d) is below the safe floor of %d (512 MiB) — "+
				"values this small cause instant GC thrash; set 0 to disable or use >= 512 MiB",
			c.MemoryLimitBytes, minSafeMemoryLimit,
		)
	}
	// memory_limit_disabled says "running uncapped is intentional"; it is
	// contradictory to also request an in-process cap via memory_limit_bytes.
	// Reject the combination rather than silently ignoring one of the two
	// settings, so the operator's intent is never ambiguous.
	if c.MemoryLimitDisabled && c.MemoryLimitBytes > 0 {
		return fmt.Errorf(
			"memory_limit_disabled is true but memory_limit_bytes (%d) is also set — "+
				"these are contradictory; set memory_limit_disabled: false to apply the cap, "+
				"or memory_limit_bytes: 0 to run intentionally uncapped",
			c.MemoryLimitBytes,
		)
	}
	// Peer whitelist: every entry must be a valid IP address or CIDR range.
	// A single malformed entry would silently fail-open (the entry is ignored
	// at runtime but the operator believes the whitelist is active), so we
	// refuse to start rather than silently degrading to an open network.
	for _, entry := range c.P2P.PeerWhitelist {
		if net.ParseIP(entry) == nil {
			if _, _, err := net.ParseCIDR(entry); err != nil {
				return fmt.Errorf(
					"p2p.peer_whitelist entry %q is not a valid IP address or CIDR range — "+
						"fix or remove this entry; the node will not start with a malformed whitelist",
					entry,
				)
			}
		}
	}

	// MaxBlockIngestPerSec: 0 = disabled (no throttle), positive = cap in
	// blocks/sec, negative = configuration error.
	if c.P2P.MaxBlockIngestPerSec < 0 {
		return fmt.Errorf(
			"p2p.max_block_ingest_per_sec (%d) must not be negative — "+
				"use 0 to disable rate limiting or set a positive value (recommended: 50)",
			c.P2P.MaxBlockIngestPerSec,
		)
	}

	// Rogue-peer ban knob validation.  Zero means "use the built-in default"
	// (applied in p2p.NewHost); only explicit non-default values are validated.
	if c.P2P.BadBlockBanThreshold < 0 {
		return fmt.Errorf(
			"p2p.bad_block_ban_threshold (%d) must not be negative — "+
				"negative values ban peers on the very first strike; use 0 for the default (10)",
			c.P2P.BadBlockBanThreshold,
		)
	}
	if c.P2P.BadBlockBanDuration < 0 {
		return fmt.Errorf(
			"p2p.bad_block_ban_duration (%v) must not be negative — "+
				"negative durations create instantly-expired bans; use 0 for the default (24h)",
			c.P2P.BadBlockBanDuration,
		)
	}
	// A height lead above 1 billion blocks would overflow the uint64 tip+lead
	// comparison in p2p.Host, wrapping to a small value and silently disabling
	// the rogue-fork ban.  Cap at a value that is orders of magnitude above any
	// realistic chain height.
	const maxSafeHeightLead uint64 = 1_000_000_000
	if c.P2P.BadBlockHeightLead > maxSafeHeightLead {
		return fmt.Errorf(
			"p2p.bad_block_height_lead (%d) exceeds the safe maximum of %d — "+
				"values this large can overflow the tip+lead comparison and disable the rogue-fork ban",
			c.P2P.BadBlockHeightLead, maxSafeHeightLead,
		)
	}
	// Timestamp-ban knob validation.
	if c.P2P.TimestampBanThreshold < 0 {
		return fmt.Errorf(
			"p2p.timestamp_ban_threshold (%d) must not be negative — "+
				"use 0 to disable timestamp banning or a positive value (recommended: 5)",
			c.P2P.TimestampBanThreshold,
		)
	}
	if c.P2P.TimestampBanDuration < 0 {
		return fmt.Errorf(
			"p2p.timestamp_ban_duration (%v) must not be negative — "+
				"negative durations create instantly-expired bans; use 0 for the default (1h)",
			c.P2P.TimestampBanDuration,
		)
	}

	// GetBlockStallTimeout: zero means "use the built-in default (15s)".
	// Negative values would reach p2p.NewHost and cause time.NewTicker to panic
	// on the first connection; reject them at config-load time instead.
	if c.P2P.GetBlockStallTimeout < 0 {
		return fmt.Errorf(
			"p2p.get_block_stall_timeout (%v) must not be negative — "+
				"negative durations panic when the stall-detection ticker is created; "+
				"use 0 for the default (15s) or set a positive value (e.g. \"30s\")",
			c.P2P.GetBlockStallTimeout,
		)
	}

	if c.P2P.HandshakeTimeout < 0 {
		return fmt.Errorf("p2p.handshake_timeout (%v) must not be negative; use a positive duration (e.g. \"3s\") or 0 for the host fallback (10s)", c.P2P.HandshakeTimeout)
	}

	// KeepaliveInterval validation.  Zero means "use the built-in default (10s)"
	// so it is accepted without complaint.  Explicit values must be in [1s, 15s]:
	//   • < 1s would flood slow peers with pings and may saturate a CPU core.
	//   • > 15s (ReadTimeout/2 = 15s) risks the peer's 30s ReadTimeout firing
	//     during a quiet period before the next ping is sent.
	const keepaliveMin = 1 * time.Second
	const keepaliveMax = 15 * time.Second // ReadTimeout / 2
	if c.P2P.KeepaliveInterval != 0 && (c.P2P.KeepaliveInterval < keepaliveMin || c.P2P.KeepaliveInterval > keepaliveMax) {
		return fmt.Errorf(
			"p2p.keepalive_interval (%v) is out of the allowed range [%v, %v] — "+
				"values shorter than 1s flood peers; values longer than 15s risk the peer's 30s ReadTimeout firing; use 0 for the default (10s)",
			c.P2P.KeepaliveInterval, keepaliveMin, keepaliveMax,
		)
	}
	if !c.Maintenance.RestartEnabled && c.Maintenance.RestartAt != "" {
		return fmt.Errorf(
			"maintenance.restart_enabled is false but maintenance.restart_at is %q; "+
				"set maintenance.restart_at to an empty string or set restart_enabled to true",
			c.Maintenance.RestartAt,
		)
	}
	if c.Maintenance.RestartAt != "" {
		if _, _, err := ParseRestartAt(c.Maintenance.RestartAt); err != nil {
			return fmt.Errorf("maintenance.restart_at %w", err)
		}
	}
	if c.API.Enabled {
		host, _, splitErr := net.SplitHostPort(c.API.ListenAddr)
		if splitErr != nil {
			return fmt.Errorf("api.listen_addr %q is not a valid host:port address: %w", c.API.ListenAddr, splitErr)
		}
		ip := net.ParseIP(host)
		publicBind := host == "" || ip == nil || !ip.IsLoopback()
		if publicBind && strings.TrimSpace(c.API.Key) == "" {
			return fmt.Errorf(
				"api.key must be non-empty when api.listen_addr %q is not loopback; "+
					"refusing to expose privileged RPC methods without authentication",
				c.API.ListenAddr,
			)
		}
	}
	if c.Pprof.Enabled {
		addr := c.Pprof.ListenAddr
		if addr == "" {
			addr = "127.0.0.1:8546"
		}
		host, _, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			return fmt.Errorf("pprof.listen_addr %q is not a valid host:port address: %w", addr, splitErr)
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf(
				"pprof.listen_addr %q must bind to a loopback address (127.x.x.x or ::1) — "+
					"binding pprof to a non-loopback interface exposes unauthenticated runtime diagnostics",
				addr,
			)
		}
	}
	if err := validateMainnetBootstrapRelease(
		c.Network,
		c.MainnetBootstrapFile,
		c.Consensus.ValidatorAuthorityForkFile,
		c.Consensus.ValidatorAuthorityForkSHA256,
		c.Consensus.SaleMigrationFile,
		c.Consensus.LPoDMigrationFile,
	); err != nil {
		return err
	}
	return nil
}

const maxMempoolEvictIntervalSec = uint64(math.MaxInt64) / uint64(time.Second)

// ResolveMempoolEvictInterval converts MempoolEvictIntervalSec into a
// time.Duration, applying the 5-minute default when the value is zero.
// A zero value arises either because the field was omitted from node.yaml
// (YAML leaves the field at its zero value, overriding the DefaultConfig
// value of 300) or because the operator explicitly wrote
// mempool_evict_interval_sec: 0 to request the default behavior.
// It panics on an out-of-range direct argument; Config.Validate rejects such
// operator configuration before node startup, without reaching this resolver.
func ResolveMempoolEvictInterval(sec uint64) time.Duration {
	if sec == 0 {
		return 5 * time.Minute
	}
	if sec > maxMempoolEvictIntervalSec {
		panic("mempool eviction interval exceeds time.Duration range")
	}
	return time.Duration(sec) * time.Second
}
