package api_test

// Integration tests for the new stake-registration REST endpoints:
//   GET  /api/v1/utxo/{txhash}/{idx}  — UTXO AmountCommit lookup
//   POST /api/v1/stake                 — broadcast pre-signed v2 stake deposit

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aperod/aperod/api"
	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

// ─── helpers ──────────────────────────────────────────────────────────────────

// stakeServerFixture holds everything the stake broadcast tests need to build
// a payload whose Pedersen commitment matches the UTXO stored in the server.
type stakeServerFixture struct {
	srv        *api.Server
	mp         *core.Mempool
	utxoTxHash crypto.Hash32
	outIdx     uint32
	commit     crypto.Commitment
	priv       crypto.ValidatorPrivKey
	pub        crypto.ValidatorPubKey
	blind      crypto.BlindFactor
	amount     uint64
}

// buildStakeServerFull creates a minimal server with an empty chain, mempool, and
// a pre-populated UTXOSet containing one known UTXO, and returns all the details
// needed to build a properly-committed v2 stake payload.
func buildStakeServerFull(t *testing.T) stakeServerFixture {
	t.Helper()

	chain := core.NewChain()
	mp := core.NewMempool(core.DefaultMempoolConfig())
	utxos := core.NewUTXOSet()

	// Synthesize a deterministic UTXO (amount = 100 000 APRO = 10_000_000_000_000 nAPRO).
	const amount uint64 = 10_000_000_000_000
	priv, pub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatalf("GenerateValidatorKey: %v", err)
	}

	// Derive the deterministic blind the same way the CLI does.
	var spendPub crypto.Point32
	copy(spendPub[:], []byte(pub))
	blind, err := crypto.LegacyMintBlind(spendPub, amount)
	if err != nil {
		t.Fatalf("DeterministicMintBlind: %v", err)
	}
	c, err := crypto.Commit(amount, blind)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// Build a fake UTXO key (txhash = 32-byte sequence of 0xAB, outIdx = 0).
	var txHash crypto.Hash32
	for i := range txHash {
		txHash[i] = 0xAB
	}
	const outIdx uint32 = 0

	utxo := &core.UTXO{
		TxHash:       txHash,
		OutputIndex:  outIdx,
		OneTimePub:   spendPub,
		AmountCommit: c,
	}
	utxos.Add(utxo)

	srv := api.NewServer(":0", chain, mp, utxos, testLogger())
	srv.SetAPIKey(testStakeAPIKey)
	return stakeServerFixture{
		srv:        srv,
		mp:         mp,
		utxoTxHash: txHash,
		outIdx:     outIdx,
		commit:     c,
		priv:       priv,
		pub:        pub,
		blind:      blind,
		amount:     amount,
	}
}

const testStakeAPIKey = "test-stake-api-key"

// buildStakeServer is a backward-compatible wrapper for tests that only need
// the server, txhash, outIdx, and commitment.
func buildStakeServer(t *testing.T) (
	srv *api.Server,
	utxoTxHash crypto.Hash32,
	outIdx uint32,
	commit crypto.Commitment,
) {
	t.Helper()
	f := buildStakeServerFull(t)
	return f.srv, f.utxoTxHash, f.outIdx, f.commit
}

// makeV2StakeExtraFor builds a 173-byte v2 stake extra payload whose Pedersen
// commitment matches the UTXO stored in the fixture.  The handler now verifies
// Commit(amount, blind) == UTXO.AmountCommit before accepting the tx, so the
// blind must be the same one used when building the fixture UTXO.
func makeV2StakeExtraFor(t *testing.T, f stakeServerFixture) []byte {
	t.Helper()
	msg := core.StakeSignMsgV2(core.StakeDeposit, f.pub, f.amount, f.utxoTxHash, f.outIdx)
	sig, err := f.priv.Sign(msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	extra, err := core.EncodeStakeExtraV2(
		core.StakeDeposit, f.pub, f.amount, sig,
		f.utxoTxHash, f.outIdx, f.blind,
	)
	if err != nil {
		t.Fatalf("EncodeStakeExtraV2: %v", err)
	}
	return extra
}

// makeV2StakeExtra builds a structurally-valid 173-byte v2 stake extra payload
// with its own independent keypair and blind.  Used only for tests that don't
// go through the broadcast endpoint commitment check (e.g. direct mempool tests).
func makeV2StakeExtra(t *testing.T) ([]byte, crypto.ValidatorPubKey) {
	t.Helper()
	priv, pub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatalf("GenerateValidatorKey: %v", err)
	}

	const amount uint64 = 10_000_000_000_000
	var burnTxHash crypto.Hash32
	for i := range burnTxHash {
		burnTxHash[i] = 0xAB
	}
	const burnOutIdx uint32 = 0

	msg := core.StakeSignMsgV2(core.StakeDeposit, pub, amount, burnTxHash, burnOutIdx)
	sig, err := priv.Sign(msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	var spendPub crypto.Point32
	copy(spendPub[:], []byte(pub))
	blind, err := crypto.LegacyMintBlind(spendPub, amount)
	if err != nil {
		t.Fatalf("DeterministicMintBlind: %v", err)
	}

	extra, err := core.EncodeStakeExtraV2(
		core.StakeDeposit, pub, amount, sig,
		burnTxHash, burnOutIdx, blind,
	)
	if err != nil {
		t.Fatalf("EncodeStakeExtraV2: %v", err)
	}
	return extra, pub
}

func restPost(t *testing.T, srv *api.Server, path string, body string) (int, map[string]interface{}) {
	return restPostWithAPIKey(t, srv, path, body, testStakeAPIKey)
}

func restPostWithAPIKey(t *testing.T, srv *api.Server, path string, body, apiKey string) (int, map[string]interface{}) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	var resp map[string]interface{}
	_ = json.NewDecoder(rr.Body).Decode(&resp)
	return rr.Code, resp
}

// ─── GET /api/v1/utxo/{txhash}/{idx} ─────────────────────────────────────────

func TestREST_UTXO_Found(t *testing.T) {
	srv, txHash, outIdx, commit := buildStakeServer(t)

	path := fmt.Sprintf("/api/v1/utxo/%x/%d", txHash[:], outIdx)
	code, resp := restGet(t, srv, path)

	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200; resp = %v", code, resp)
	}
	commitHex, _ := resp["amount_commit_hex"].(string)
	want := fmt.Sprintf("%x", commit[:])
	if commitHex != want {
		t.Errorf("amount_commit_hex = %q, want %q", commitHex, want)
	}
	if exists, _ := resp["exists"].(bool); !exists {
		t.Errorf("exists = false, want true")
	}
}

func TestREST_UTXO_NotFound(t *testing.T) {
	srv, _, _, _ := buildStakeServer(t)

	var missing crypto.Hash32
	path := fmt.Sprintf("/api/v1/utxo/%x/0", missing[:])
	code, resp := restGet(t, srv, path)

	if code != http.StatusNotFound {
		t.Errorf("status = %d, want 404; resp = %v", code, resp)
	}
}

func TestREST_UTXO_BadTxHash(t *testing.T) {
	srv, _, _, _ := buildStakeServer(t)

	code, resp := restGet(t, srv, "/api/v1/utxo/notahex/0")
	if code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400; resp = %v", code, resp)
	}
}

func TestREST_UTXO_BadIdx(t *testing.T) {
	srv, txHash, _, _ := buildStakeServer(t)

	path := fmt.Sprintf("/api/v1/utxo/%x/notanumber", txHash[:])
	code, resp := restGet(t, srv, path)
	if code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400; resp = %v", code, resp)
	}
}

func TestREST_UTXO_MissingIdx(t *testing.T) {
	srv, txHash, _, _ := buildStakeServer(t)

	// Path without /idx component.
	path := fmt.Sprintf("/api/v1/utxo/%x", txHash[:])
	code, _ := restGet(t, srv, path)
	if code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", code)
	}
}

func TestREST_UTXO_MethodNotAllowed(t *testing.T) {
	srv, txHash, outIdx, _ := buildStakeServer(t)

	path := fmt.Sprintf("/api/v1/utxo/%x/%d", txHash[:], outIdx)
	req := httptest.NewRequest(http.MethodPost, path, nil)
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", rr.Code)
	}
}

// ─── POST /api/v1/stake ───────────────────────────────────────────────────────

func TestREST_StakeBroadcast_ValidPayload(t *testing.T) {
	// Use the full fixture so the payload's Pedersen commitment matches the
	// UTXO stored in the server (handler now verifies this pre-mempool).
	f := buildStakeServerFull(t)
	extra := makeV2StakeExtraFor(t, f)
	body := fmt.Sprintf(`{"tx_extra_hex":%q}`, hex.EncodeToString(extra))

	code, resp := restPost(t, f.srv, "/api/v1/stake", body)
	if code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; resp = %v", code, resp)
	}
	txHashHex, _ := resp["tx_hash"].(string)
	if len(txHashHex) != 64 {
		t.Errorf("tx_hash = %q, want 64 hex chars", txHashHex)
	}
	if status, _ := resp["status"].(string); status != "pending" {
		t.Errorf("status = %q, want \"pending\"", status)
	}
}

func TestREST_StatusReportsLocalStakeV4Schedule(t *testing.T) {
	fixture := buildStakeServerFull(t)
	registry := core.NewValidatorRegistry()
	fixture.srv.SetRegistry(registry)
	check := func(want, wantMigration uint64) {
		t.Helper()
		resp := httptest.NewRecorder()
		fixture.srv.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
		var status struct {
			Activation          *uint64 `json:"stake_key_image_v4_activation_height"`
			MigrationActivation *uint64 `json:"stake_collateral_migration_v1_activation_height"`
		}
		if err := json.Unmarshal(resp.Body.Bytes(), &status); err != nil {
			t.Fatal(err)
		}
		if resp.Code != http.StatusOK || status.Activation == nil || *status.Activation != want ||
			status.MigrationActivation == nil || *status.MigrationActivation != wantMigration {
			t.Fatalf("local schedule: status %d, response %s, want activation %d", resp.Code, resp.Body.String(), want)
		}
	}
	check(0, 0)
	if err := registry.ConfigureStakeKeyImageV4(42); err != nil {
		t.Fatal(err)
	}
	genesis := crypto.HashStr("local-stake-migration-schedule")
	if err := registry.ConfigureStakeWithdrawalV2(genesis, 20); err != nil {
		t.Fatal(err)
	}
	if err := registry.ConfigureStakeCollateralMigrationV1(genesis, 42); err != nil {
		t.Fatal(err)
	}
	check(42, 42)
}

func TestREST_StakeBroadcastRoutesCollateralMigrationToRegistry(t *testing.T) {
	validator, pub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	auth := core.StakeCollateralMigrationAuthorizationV1{
		Genesis: crypto.HashStr("stake-migration-api-test"),
		PubKey:  pub, Generation: 1, Nonce: 1, ExpiryHeight: 10,
		Lots: []core.StakeCollateralMigrationLotV1{{
			TxHash: crypto.HashStr("stake-migration-api-utxo"), Amount: 1,
			RecoveryOneTimePub: recovery.Spend.Public,
		}},
	}
	auth.Signature, err = validator.Sign(core.StakeCollateralMigrationSignMsgV1(auth))
	if err != nil {
		t.Fatal(err)
	}
	extra, err := core.EncodeStakeCollateralMigrationExtraV1(auth)
	if err != nil {
		t.Fatal(err)
	}
	server := api.NewServer(":0", core.NewChain(), core.NewMempool(core.DefaultMempoolConfig()), core.NewUTXOSet(), testLogger())
	server.SetAPIKey(testStakeAPIKey)
	response, _ := restPost(t, server, "/api/v1/stake",
		fmt.Sprintf(`{"tx_extra_hex":%q}`, hex.EncodeToString(extra)))
	if response != http.StatusServiceUnavailable {
		t.Fatalf("migration route returned HTTP %d without a registry, want 503", response)
	}
}

func TestREST_StakeBroadcast_V4WalletCollateral(t *testing.T) {
	owner, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	output, err := crypto.CreateStealthOutput(owner.Spend.Public, owner.View.Public)
	if err != nil {
		t.Fatal(err)
	}
	offset, err := crypto.ScanForOutput(owner.View.Private, owner.Spend.Public, output.TxPubKey, output.OneTimePub)
	if err != nil || offset == nil {
		t.Fatalf("wallet did not recognize its output: %v", err)
	}
	secret, err := crypto.AddScalars(owner.Spend.Private, *offset)
	if err != nil {
		t.Fatal(err)
	}
	validator, pub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	amount := core.MinStakeNAPR
	blind := crypto.BlindFactor(crypto.ScalarFromUint64(17))
	commit, err := crypto.Commit(amount, blind)
	if err != nil {
		t.Fatal(err)
	}
	ref := crypto.Hash32{0x41}
	utxos := core.NewUTXOSet()
	utxos.Add(&core.UTXO{TxHash: ref, OneTimePub: output.OneTimePub, TxPubKey: output.TxPubKey, AmountCommit: commit})
	pool := core.NewMempool(core.DefaultMempoolConfig())
	registry := core.NewValidatorRegistry()
	registry.SetUTXOSet(utxos)
	srv := api.NewServer(":0", core.NewChain(), pool, utxos, testLogger())
	srv.SetAPIKey(testStakeAPIKey)

	action := core.StakeDeposit
	msg := core.StakeSignMsgV2(action, pub, amount, ref, 0)
	sig, err := validator.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	context := core.StakeKeyImageProofContext(action, pub, amount, ref, 0, blind)
	image, proof, err := crypto.ProveKeyImage(secret, output.OneTimePub, context)
	if err != nil {
		t.Fatal(err)
	}
	extra, err := core.EncodeStakeExtraV4(action, pub, amount, sig, ref, 0, blind, image, proof)
	if err != nil {
		t.Fatal(err)
	}
	tx := core.Transaction{Version: core.TxVersionStake, Extra: extra}
	body := fmt.Sprintf(`{"tx_extra_hex":%q}`, hex.EncodeToString(extra))
	check := func(want int) {
		t.Helper()
		if got, response := restPost(t, srv, "/api/v1/stake", body); got != want {
			t.Fatalf("HTTP %d, want %d: %v", got, want, response)
		}
	}
	check(http.StatusServiceUnavailable)
	srv.SetRegistry(registry)
	check(http.StatusUnprocessableEntity)
	if _, ok := pool.Get(tx.Hash()); ok {
		t.Fatal("deposit entered the mempool before V4 activation")
	}
	if err := registry.ConfigureStakeKeyImageV4(1); err != nil {
		t.Fatal(err)
	}
	check(http.StatusServiceUnavailable)
	var relayed crypto.Hash32
	srv.SetTransactionBroadcaster(func(tx *core.Transaction) { relayed = tx.Hash() })
	check(http.StatusCreated)
	if relayed != tx.Hash() {
		t.Fatal("verified deposit was not handed off to P2P")
	}
	queued, ok := pool.Get(tx.Hash())
	if !ok {
		t.Fatal("verified deposit was not queued")
	}
	if _, err := registry.ApplyBlockStakeTxs([]core.Transaction{queued}, 1); err != nil {
		t.Fatalf("apply deposit: %v", err)
	}
	entry, ok := registry.GetEntry(pub)
	if !ok || entry.StakeNAPR != amount || registry.IsActive(pub) {
		t.Fatalf("expected locked stake pending activation; got %+v", entry)
	}
	registry.UpdateEpoch(core.EpochLength)
	if !registry.IsActive(pub) {
		t.Fatal("eligible validator did not enter the next epoch's active set")
	}
}

func TestREST_StakeBroadcast_RequiresAPIKey(t *testing.T) {
	f := buildStakeServerFull(t)
	extra := makeV2StakeExtraFor(t, f)
	body := fmt.Sprintf(`{"tx_extra_hex":%q}`, hex.EncodeToString(extra))

	for _, tc := range []struct {
		name string
		key  string
	}{
		{name: "missing key"},
		{name: "wrong key", key: "wrong-api-key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _ := restPostWithAPIKey(t, f.srv, "/api/v1/stake", body, tc.key)
			if code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", code)
			}
			if got := f.mp.Count(); got != 0 {
				t.Fatalf("mempool count = %d after unauthorized request, want 0", got)
			}
		})
	}
}

func TestREST_StakeBroadcast_DuplicateRejected(t *testing.T) {
	// Use the full fixture so the payload's Pedersen commitment matches the
	// UTXO stored in the server (handler now verifies this pre-mempool).
	f := buildStakeServerFull(t)
	extra := makeV2StakeExtraFor(t, f)
	body := fmt.Sprintf(`{"tx_extra_hex":%q}`, hex.EncodeToString(extra))

	// First submission should succeed.
	code, _ := restPost(t, f.srv, "/api/v1/stake", body)
	if code != http.StatusCreated {
		t.Fatalf("first POST status = %d, want 201", code)
	}
	// Second identical submission must fail (duplicate or same sender pending).
	code2, resp2 := restPost(t, f.srv, "/api/v1/stake", body)
	if code2 == http.StatusCreated {
		t.Errorf("duplicate stake tx was accepted; resp = %v", resp2)
	}
}

// TestREST_StakeBroadcast_CommitmentMismatch verifies that the handler rejects
// a payload whose blind produces a commitment that doesn't match the UTXO's
// on-chain AmountCommit (the new pre-mempool C-1 check).
func TestREST_StakeBroadcast_CommitmentMismatch(t *testing.T) {
	f := buildStakeServerFull(t)

	// Build a payload with a wrong (all-zero) blind — commitment will not match.
	var wrongBlind crypto.BlindFactor // all zeros
	msg := core.StakeSignMsgV2(core.StakeDeposit, f.pub, f.amount, f.utxoTxHash, f.outIdx)
	sig, err := f.priv.Sign(msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	extra, err := core.EncodeStakeExtraV2(
		core.StakeDeposit, f.pub, f.amount, sig,
		f.utxoTxHash, f.outIdx, wrongBlind,
	)
	if err != nil {
		t.Fatalf("EncodeStakeExtraV2: %v", err)
	}
	body := fmt.Sprintf(`{"tx_extra_hex":%q}`, hex.EncodeToString(extra))

	code, resp := restPost(t, f.srv, "/api/v1/stake", body)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422; resp = %v", code, resp)
	}
	errMsg, _ := resp["error"].(string)
	if !strings.Contains(errMsg, "commitment mismatch") {
		t.Errorf("error = %q, want it to contain \"commitment mismatch\"", errMsg)
	}
}

func TestREST_StakeBroadcast_NotHex(t *testing.T) {
	srv, _, _, _ := buildStakeServer(t)

	code, resp := restPost(t, srv, "/api/v1/stake", `{"tx_extra_hex":"not-hex"}`)
	if code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400; resp = %v", code, resp)
	}
}

func TestREST_StakeBroadcast_WrongSize(t *testing.T) {
	srv, _, _, _ := buildStakeServer(t)

	// 105-byte v1 payload should be rejected (broadcast only accepts 173-byte v2).
	v1payload := bytes.Repeat([]byte{0x01}, core.StakePayloadSize)
	body := fmt.Sprintf(`{"tx_extra_hex":%q}`, hex.EncodeToString(v1payload))

	code, resp := restPost(t, srv, "/api/v1/stake", body)
	if code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400; resp = %v", code, resp)
	}
}

func TestREST_StakeBroadcast_MethodNotAllowed(t *testing.T) {
	srv, _, _, _ := buildStakeServer(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stake", nil)
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", rr.Code)
	}
}

func TestREST_StakeBroadcast_InvalidJSON(t *testing.T) {
	srv, _, _, _ := buildStakeServer(t)

	code, resp := restPost(t, srv, "/api/v1/stake", `{bad json}`)
	if code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400; resp = %v", code, resp)
	}
}

// ─── Mempool accepts v2 stake tx (zero-input exemption) ──────────────────────

// TestMempool_StakeV2_Accepted verifies that the mempool coinbase-rejection
// guard does not fire for TxVersionStake (zero-input) transactions.
func TestMempool_StakeV2_Accepted(t *testing.T) {
	extra, _ := makeV2StakeExtra(t)
	tx := core.Transaction{
		Version: core.TxVersionStake,
		Extra:   extra,
	}
	mp := core.NewMempool(core.DefaultMempoolConfig())
	if err := mp.Add(tx); err != nil {
		t.Fatalf("mempool.Add v2 stake tx: %v", err)
	}
	if mp.Count() != 1 {
		t.Errorf("mempool.Count() = %d, want 1", mp.Count())
	}
}

// TestMempool_StakeV2_SenderTracked verifies that the per-pubkey rate-limit
// correctly rejects a second v2 deposit from the same validator.
func TestMempool_StakeV2_SenderTracked(t *testing.T) {
	extra, _ := makeV2StakeExtra(t)
	tx := core.Transaction{Version: core.TxVersionStake, Extra: extra}

	mp := core.NewMempool(core.DefaultMempoolConfig())
	if err := mp.Add(tx); err != nil {
		t.Fatalf("first Add: %v", err)
	}

	// Build a second tx with a slightly different blind so the hash differs
	// but the pubkey is the same — this should be rejected by the rate limiter.
	extra2 := make([]byte, len(extra))
	copy(extra2, extra)
	extra2[140] ^= 0xFF // flip a byte in the blind section
	tx2 := core.Transaction{Version: core.TxVersionStake, Extra: extra2}

	if err := mp.Add(tx2); err == nil {
		t.Error("expected second stake tx from same pubkey to be rejected, but it was accepted")
	}
}
