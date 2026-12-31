package consensus

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/internal/testutil"
	"github.com/aperod/aperod/store"
)

// archiveRoot is on the source filesystem because saving an archive keeps a
// 5 GiB disk reserve that a small tmpfs cannot satisfy.
func archiveRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(".", ".slash-archive-test-")
	testutil.NoError(t, err)
	t.Cleanup(func() { testutil.NoError(t, os.RemoveAll(dir)) })
	return dir
}

func buildPositionCandidate(t *testing.T, e *Engine, priv crypto.ValidatorPrivKey, elapsed int64, ops ...core.Transaction) core.Block {
	t.Helper()
	parent := e.chain.Tip()
	b := &core.Block{Header: core.BlockHeader{Height: parent.Header.Height + 1, Round: parent.Header.Round + 1,
		PrevHash: parent.Hash(), Timestamp: parent.Header.Timestamp + elapsed, ValidatorPub: priv.Public(),
		BaseFee: nextBaseFee(parent.Header.BaseFee, parent.Size()), OraclePrice: 46_000_000}, Txs: ops}
	r, c, payments, err := e.prepareLPoD(b, crypto.Address(e.cfg.RewardAddress))
	testutil.NoError(t, err)
	payout, err := e.cfg.Store.PayoutLPoD(b.Header.Height, r, c, payments)
	testutil.NoError(t, err)
	b.Txs = []core.Transaction{payout, core.LPoDCheckpointTx(c.Digest())}
	b.Txs = append(b.Txs, ops...)
	b.Header.MerkleRoot = core.MerkleRoot(b.Txs)
	testutil.NoError(t, b.Header.Sign(priv))
	return *b
}

func acceptCandidate(t *testing.T, e *Engine, priv crypto.ValidatorPrivKey, ops ...core.Transaction) *core.Block {
	t.Helper()
	b := buildPositionCandidate(t, e, priv, 3_000_000_000, ops...)
	testutil.NoError(t, e.handleIncomingBlock(&b))
	return &b
}

func captureRoot(t *testing.T, e *Engine) (*store.SlashStateExport, string, crypto.Hash32) {
	t.Helper()
	capture, err := e.CaptureSlashState(0, nil)
	testutil.NoError(t, err)
	defer capture.Release()
	dir := filepath.Join(t.TempDir(), "export")
	export, err := capture.Export(dir)
	testutil.NoError(t, err)
	root, err := core.ComputeSlashStateRoot(export.Sections)
	testutil.NoError(t, err)
	return export, dir, root
}

func TestSlashStateRestorerRequiresFullReplayVerifierBeforeLoading(t *testing.T) {
	restorer := SlashStateRestorer{
		Rules:   Config{StakeSlashSettlementV2ActivationHeight: 6_542_500},
		WorkDir: t.TempDir(),
	}
	loaded := false
	_, err := restorer.start(func(string) (*store.DB, store.SlashStateMemory, error) {
		loaded = true
		return nil, store.SlashStateMemory{}, nil
	})
	if err == nil {
		t.Fatal("V2 replay started without full candidate-body verification")
	}
	if loaded {
		t.Fatal("V2 replay touched the checkpoint before checking verifier capability")
	}
}

func TestSlashStateFutureActivationRulesBindBothV2Gates(t *testing.T) {
	const activation = uint64(6_542_500)
	raw, err := slashStateRulesForFutureV2Activation(Config{}, activation, 0, nil)
	testutil.NoError(t, err)
	var rules struct {
		ValidatorPenaltyV2     uint64 `json:"validator_penalty_v2"`
		StakeSlashSettlementV2 uint64 `json:"stake_slash_settlement_v2"`
	}
	testutil.NoError(t, json.Unmarshal(raw, &rules))
	if rules.ValidatorPenaltyV2 != activation ||
		rules.StakeSlashSettlementV2 != activation {
		t.Fatalf("future activation rules = %+v", rules)
	}

	cfg := Config{StakeSlashSettlementV2ActivationHeight: activation + core.EpochLength}
	if _, err := slashStateRulesForFutureV2Activation(cfg, activation, 0, nil); err == nil {
		t.Fatal("checkpoint accepted a conflicting configured activation")
	}
	if _, err := slashStateRulesForFutureV2Activation(Config{}, activation+1, 0, nil); err == nil {
		t.Fatal("checkpoint accepted a non-epoch activation")
	}
}

func TestSlashStateFutureActivationCaptureRequiresExactParent(t *testing.T) {
	e, _, _, _, _, _, _ := positionEngine(t)
	if _, err := e.CaptureSlashStateForActivationInCallback(100, 0, nil); err == nil {
		t.Fatal("checkpoint capture accepted a tip that is not activation-1")
	}
}

func TestSlashStateExportRestoreReplayMatchesLiveNode(t *testing.T) {
	e, _, deposit, _, _, priv, _ := positionEngine(t)
	e.cfg.SecurityHardeningActivationHeight = 3
	e.cfg.Registry.SetSecurityHardeningActivationHeight(3)
	e.SetTxVerifier(e.txVerifier, e.utxos)
	rules := e.cfg
	acceptCandidate(t, e, priv, *deposit)

	// Checkpoint at H-1.
	export, dir, root := captureRoot(t, e)
	again, _, rootAgain := captureRoot(t, e)
	if root != rootAgain || again.Hash != export.Hash {
		t.Fatal("export is not deterministic")
	}
	activation := export.Height + 1
	checkpoint, err := core.NewSlashStateCheckpoint(export.Genesis, activation, export.Height, export.Hash, export.Sections)
	testutil.NoError(t, err)
	committee := []crypto.ValidatorPubKey{priv.Public()}
	message, err := core.SlashStateCheckpointMessage(checkpoint, committee, 666_667)
	testutil.NoError(t, err)
	signature, err := priv.Sign(message)
	testutil.NoError(t, err)
	signed := checkpoint
	signed.Attestations = []core.SlashStateAttestation{{Validator: priv.Public(), Signature: signature}}
	checkpoint, err = core.MergeSlashStateAttestations([]core.SlashStateCheckpoint{signed}, committee, 666_667)
	testutil.NoError(t, err)

	var payloads []store.SlashStateCheckpointPayload
	for i, name := range core.SlashStateCheckpointSections() {
		file, err := os.Open(filepath.Join(dir, name+".bin"))
		testutil.NoError(t, err)
		t.Cleanup(func() { _ = file.Close() })
		payloads = append(payloads, store.SlashStateCheckpointPayload{Name: name, Size: export.Sizes[i], Reader: file})
	}
	path := filepath.Join(archiveRoot(t), "archive")
	if err := store.SaveSlashStateCheckpointArchive(context.Background(), path, checkpoint,
		export.Genesis, activation, export.Hash, committee, 666_667, payloads); err != nil {
		t.Fatalf("save checkpoint archive: %v", err)
	}

	// The live node advances; the replay must reach the same state on its own.
	first := acceptCandidate(t, e, priv)
	second := acceptCandidate(t, e, priv)
	_, _, liveRoot := captureRoot(t, e)
	liveTip := e.chain.Tip().Hash()

	work := t.TempDir()
	open := func(rules Config) (store.SlashReplaySession, error) {
		restorer := SlashStateRestorer{Rules: rules, WorkDir: work}
		return store.NewSlashStateCheckpointReplayOpener(path, export.Genesis, activation,
			committee, 666_667, restorer.Restore)(checkpoint)
	}
	wrong := rules
	wrong.AVMActivationHeight = 99
	if _, err := open(wrong); err == nil {
		t.Fatal("replay under other consensus rules accepted")
	}

	session, err := open(rules)
	testutil.NoError(t, err)
	if session.ApplyCanonicalBlock(*second) == nil {
		t.Fatal("skipped canonical block accepted")
	}
	testutil.NoError(t, session.ApplyCanonicalBlock(*first))
	testutil.NoError(t, session.ApplyCanonicalBlock(*second))
	height, hash := session.Tip()
	replayRoot, err := session.StateRoot()
	testutil.NoError(t, err)
	if hash != liveTip || replayRoot != liveRoot {
		t.Fatalf("replay diverged from live node at %d: tip match %t", height, hash == liveTip)
	}

	candidates := []core.Block{
		buildPositionCandidate(t, e, priv, 3_000_000_000),
		buildPositionCandidate(t, e, priv, 6_000_000_000),
	}
	for i, candidate := range candidates {
		branch, err := session.ForkAtTip()
		testutil.NoError(t, err)
		testutil.NoError(t, branch.ValidateCandidate(candidate))
		forged := candidate
		forged.Txs = forged.Txs[:1]
		if branch.ValidateCandidate(forged) == nil {
			t.Fatal("forged candidate accepted")
		}
		branchRoot, err := branch.StateRoot()
		testutil.NoError(t, err)
		if branchRoot != liveRoot {
			t.Fatalf("candidate %d validation mutated state", i)
		}
		testutil.NoError(t, branch.Close())
	}
	testutil.NoError(t, session.Close())
	if left, err := os.ReadDir(work); err != nil || len(left) != 0 {
		t.Fatalf("disposable state left behind: %d %v", len(left), err)
	}
	if _, _, after := captureRoot(t, e); after != liveRoot {
		t.Fatal("replay touched the live node")
	}
}

func TestSlashReplayPersistsCommitteeAtEpochBoundary(t *testing.T) {
	e, db, _, _, _, _, _ := positionEngine(t)
	indexErr := error(nil)
	session := &slashStateSession{engine: e, indexErr: &indexErr}
	if err := session.ApplyCanonicalBlock(core.Block{
		Header: core.BlockHeader{Height: core.EpochLength},
	}); err == nil {
		t.Fatal("invalid block unexpectedly accepted")
	}

	snapshot, err := db.LoadFinalityCommitteeSnapshot(1)
	testutil.NoError(t, err)
	if snapshot == nil {
		t.Fatal("replay did not persist the epoch committee")
		return
	}
	active := e.cfg.Registry.GetActiveValidators()
	if len(snapshot.Validators) != len(active) {
		t.Fatalf("committee has %d members, active registry has %d", len(snapshot.Validators), len(active))
	}
	for i := range active {
		if !snapshot.Validators[i].Equals(active[i]) {
			t.Fatalf("committee member %d differs from active registry", i)
		}
	}
	wantThreshold := uint32(math.Round(e.cfg.BFTThreshold * 1_000_000))
	if snapshot.BFTThresholdPPM != wantThreshold {
		t.Fatalf("committee threshold = %d, want %d", snapshot.BFTThresholdPPM, wantThreshold)
	}
}

func TestSlashStateExportAndImportFailClosed(t *testing.T) {
	e, db, _, _, _, _, _ := positionEngine(t)
	_, dir, _ := captureRoot(t, e)
	importWith := func(rename func(string) string, truncate string) error {
		var files []*os.File
		defer func() {
			for _, f := range files {
				_ = f.Close()
			}
		}()
		imported, _, err := store.ImportSlashState(filepath.Join(t.TempDir(), "db"), func(name string) (io.Reader, error) {
			f, err := os.Open(filepath.Join(dir, rename(name)+".bin"))
			if err != nil {
				return nil, err
			}
			files = append(files, f)
			info, err := f.Stat()
			if err != nil {
				return nil, err
			}
			if name == truncate {
				return io.LimitReader(f, info.Size()-1), nil
			}
			return f, nil
		})
		if imported != nil {
			_ = imported.Close()
		}
		return err
	}
	same := func(name string) string { return name }
	testutil.NoError(t, importWith(same, ""))
	if importWith(func(name string) string {
		if name == "utxo-state" {
			return "tip-state"
		}
		return name
	}, "") == nil {
		t.Fatal("mixed sections accepted")
	}
	if importWith(same, "tip-state") == nil {
		t.Fatal("truncated section accepted")
	}

	testutil.NoError(t, db.PutMeta("some_new_consensus_key", []byte{1}))
	capture, err := e.CaptureSlashState(0, nil)
	testutil.NoError(t, err)
	defer capture.Release()
	out := filepath.Join(t.TempDir(), "export")
	if _, err := capture.Export(out); err == nil {
		t.Fatal("unclassified key exported")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("partial export left behind")
	}
}

type testStateSigner struct{ key crypto.ValidatorPrivKey }

func (s testStateSigner) Public() crypto.ValidatorPubKey       { return s.key.Public() }
func (s testStateSigner) Sign(h crypto.Hash32) ([]byte, error) { return s.key.Sign(h) }

func TestSlashStateAssemblyNeedsQuorumOfMatchingExports(t *testing.T) {
	e, _, _, _, _, priv, _ := positionEngine(t)
	other, _, err := crypto.GenerateValidatorKey()
	testutil.NoError(t, err)
	outsider, _, err := crypto.GenerateValidatorKey()
	testutil.NoError(t, err)
	members := []crypto.ValidatorPubKey{priv.Public(), other.Public()}
	slices.SortFunc(members, func(a, b crypto.ValidatorPubKey) int { return bytes.Compare(a, b) })
	capture, err := e.CaptureSlashState(0, nil)
	testutil.NoError(t, err)
	defer capture.Release()
	committee := store.FinalityCommitteeSnapshot{Version: 1, Validators: members, BFTThresholdPPM: 666_667}
	write := func(key crypto.ValidatorPrivKey) string {
		dir := filepath.Join(t.TempDir(), "export")
		testutil.NoError(t, WriteSlashStateExport(dir, capture, capture.Height+1, committee, testStateSigner{key}))
		return dir
	}
	first, second, unauthorized := write(priv), write(other), write(outsider)
	assemble := func(dirs ...string) error {
		_, err := AssembleSlashStateArchive(context.Background(), filepath.Join(archiveRoot(t), "archive"), dirs)
		return err
	}
	if assemble(first) == nil || assemble(first, first) == nil || assemble(first, unauthorized) == nil {
		t.Fatal("archive assembled without quorum")
	}
	testutil.NoError(t, assemble(first, second))
	if WriteSlashStateExport(filepath.Join(t.TempDir(), "x"), capture, capture.Height+2, committee, nil) == nil {
		t.Fatal("export away from activation-1 accepted")
	}
}

// Mainnet indexes its genesis under a pre-OraclePrice header encoding.
func TestSlashStateExportAcceptsHistoricallyIndexedGenesis(t *testing.T) {
	e, db, _, _, _, priv, _ := positionEngine(t)
	genesis := e.chain.Genesis()
	legacy := core.HistoricalHeaderHash(genesis.Header, false, false)
	if legacy == genesis.Hash() {
		t.Fatal("fixture does not exercise a historical encoding")
	}
	signature, err := priv.Sign(legacy)
	testutil.NoError(t, err)
	indexed := *genesis
	indexed.Header.Signature = signature
	raw, err := json.Marshal(&indexed)
	testutil.NoError(t, err)
	tip, height, err := db.GetTip()
	testutil.NoError(t, err)
	tipRaw, err := db.GetRawBlockByHeight(height)
	testutil.NoError(t, err)
	testutil.NoError(t, db.CommitRawBlockWithAVM(legacy, 0, raw, nil, crypto.Hash32{}))
	testutil.NoError(t, db.CommitRawBlockWithAVM(tip, height, tipRaw, nil, crypto.Hash32{}))
	export, _, _ := captureRoot(t, e)
	if export.Genesis != genesis.Hash() {
		t.Fatal("export must name the genesis identity used by consensus rules")
	}
}
