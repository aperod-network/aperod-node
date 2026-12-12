package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/edwards25519"
	"github.com/spf13/cobra"

	"github.com/aperod/aperod/crypto"
)

func runCLIArgs(t *testing.T, args ...string) error {
	t.Helper()
	for _, command := range []*cobra.Command{thresholdDKGInitCmd, thresholdDKGFinalizeCmd} {
		if flag := command.Flags().Lookup("encrypt"); flag != nil {
			_ = flag.Value.Set(flag.DefValue)
			flag.Changed = false
		}
	}
	if flag := thresholdRound1Cmd.Flags().Lookup("recover"); flag != nil {
		_ = flag.Value.Set(flag.DefValue)
		flag.Changed = false
	}
	rootCmd.SetArgs(args)
	return rootCmd.Execute()
}

func runThresholdCLIProcess(t *testing.T, password string, args ...string) (string, error) {
	return runThresholdCLIProcessWithFault(t, password, "", args...)
}

func runThresholdCLIProcessCrashAfterMarker(t *testing.T, password string, args ...string) (string, error) {
	return runThresholdCLIProcessWithFault(t, password, "marker", args...)
}

func runThresholdCLIProcessCrashAfterNonce(t *testing.T, password string, args ...string) (string, error) {
	return runThresholdCLIProcessWithFault(t, password, "nonce", args...)
}

func runThresholdCLIProcessWithFault(t *testing.T, password string, crashPoint string, args ...string) (string, error) {
	t.Helper()
	cmd, output := startThresholdCLIProcess(t, password, crashPoint, "", "", args...)
	err := cmd.Wait()
	return output.String(), err
}

func startThresholdCLIProcess(t *testing.T, password string, crashPoint string, gateDir, worker string, args ...string) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	encodedArgs, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal subprocess args: %v", err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestThresholdCLIProcessHelper$")
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"TMPDIR=" + os.TempDir(),
		"APEROD_THRESHOLD_CLI_TEST_HELPER=1",
		"APEROD_THRESHOLD_CLI_TEST_PASSWORD=" + password,
		"APEROD_THRESHOLD_CLI_TEST_ARGS=" + string(encodedArgs),
		"APEROD_THRESHOLD_CLI_TEST_CRASH_POINT=" + crashPoint,
		"APEROD_THRESHOLD_CLI_TEST_START_GATE=" + gateDir,
		"APEROD_THRESHOLD_CLI_TEST_WORKER=" + worker,
	}
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		t.Fatalf("start threshold CLI subprocess: %v", err)
	}
	return cmd, &output
}

func waitForThresholdCLIBarrier(gateDir, readyName, releaseName string) {
	readyPath := filepath.Join(gateDir, readyName)
	if err := os.WriteFile(readyPath, []byte("ready"), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write subprocess barrier marker: %v\n", err)
		os.Exit(89)
	}
	releasePath := filepath.Join(gateDir, releaseName)
	deadline := time.Now().Add(15 * time.Second)
	for {
		if _, err := os.Stat(releasePath); err == nil {
			return
		} else if !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "wait for subprocess barrier: %v\n", err)
			os.Exit(89)
		}
		if time.Now().After(deadline) {
			fmt.Fprintln(os.Stderr, "timed out waiting for subprocess barrier")
			os.Exit(89)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestThresholdCLIProcessHelper(t *testing.T) {
	if os.Getenv("APEROD_THRESHOLD_CLI_TEST_HELPER") != "1" {
		return
	}
	var args []string
	if err := json.Unmarshal([]byte(os.Getenv("APEROD_THRESHOLD_CLI_TEST_ARGS")), &args); err != nil {
		t.Fatalf("decode subprocess args: %v", err)
	}
	thresholdPasswordPrompt = func(string) (string, error) {
		return os.Getenv("APEROD_THRESHOLD_CLI_TEST_PASSWORD"), nil
	}
	switch os.Getenv("APEROD_THRESHOLD_CLI_TEST_CRASH_POINT") {
	case "marker":
		thresholdNonceAfterMarkerSync = func() {
			os.Exit(86)
		}
	case "nonce":
		thresholdRound1AfterNoncePersist = func() {
			os.Exit(87)
		}
	case "round1-barrier":
		gateDir := os.Getenv("APEROD_THRESHOLD_CLI_TEST_START_GATE")
		worker := os.Getenv("APEROD_THRESHOLD_CLI_TEST_WORKER")
		thresholdRound1BeforeNonceCreate = func() {
			waitForThresholdCLIBarrier(gateDir, worker+".round1.ready", "round1.release")
		}
	case "round1-write-barrier":
		gateDir := os.Getenv("APEROD_THRESHOLD_CLI_TEST_START_GATE")
		worker := os.Getenv("APEROD_THRESHOLD_CLI_TEST_WORKER")
		thresholdRound1AfterNonceCreate = func() {
			waitForThresholdCLIBarrier(gateDir, worker+".nonce-open.ready", "nonce-write.release")
		}
	case "round1-crash-race-winner", "round1-crash-race-loser":
		gateDir := os.Getenv("APEROD_THRESHOLD_CLI_TEST_START_GATE")
		worker := os.Getenv("APEROD_THRESHOLD_CLI_TEST_WORKER")
		thresholdRound1BeforeNonceCreate = func() {
			waitForThresholdCLIBarrier(gateDir, worker+".round1.ready", worker+".round1.release")
		}
		if os.Getenv("APEROD_THRESHOLD_CLI_TEST_CRASH_POINT") == "round1-crash-race-winner" {
			thresholdRound1AfterNoncePersist = func() {
				os.Exit(87)
			}
		}
	}
	if gateDir := os.Getenv("APEROD_THRESHOLD_CLI_TEST_START_GATE"); gateDir != "" {
		worker := os.Getenv("APEROD_THRESHOLD_CLI_TEST_WORKER")
		if worker == "" {
			t.Fatal("subprocess start gate requires a worker name")
		}
		readyPath := filepath.Join(gateDir, worker+".ready")
		if err := os.WriteFile(readyPath, []byte("ready"), 0o600); err != nil {
			t.Fatalf("write subprocess ready marker: %v", err)
		}
		releasePath := filepath.Join(gateDir, "release")
		deadline := time.Now().Add(15 * time.Second)
		for {
			if _, err := os.Stat(releasePath); err == nil {
				break
			} else if !os.IsNotExist(err) {
				t.Fatalf("wait for subprocess release: %v", err)
			}
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for subprocess release")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	if err := runCLIArgs(t, args...); err != nil {
		t.Fatalf("threshold CLI command failed: %v", err)
	}
}

func randomScalar32(t *testing.T) crypto.Scalar32 {
	t.Helper()
	var seed [64]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	sc, err := edwards25519.NewScalar().SetUniformBytes(seed[:])
	if err != nil {
		t.Fatalf("SetUniformBytes: %v", err)
	}
	var out crypto.Scalar32
	copy(out[:], sc.Bytes())
	return out
}

func TestCLI_ThresholdCLSAG_2of3_EndToEndAndSecurityGuards(t *testing.T) {
	dir := t.TempDir()
	password := "test threshold password"
	originalPrompt := thresholdPasswordPrompt
	thresholdPasswordPrompt = func(string) (string, error) { return password, nil }
	t.Cleanup(func() { thresholdPasswordPrompt = originalPrompt })

	// ── 1. Feldman DKG for 2-of-3 across 3 separate participants ─────────────
	sharedViewPriv := randomScalar32(t)
	sharedViewPrivHex := hex.EncodeToString(sharedViewPriv[:])

	var commitPaths []string
	for i := 1; i <= 3; i++ {
		statePath := filepath.Join(dir, fmt.Sprintf("p%d-dkg-state.json", i))
		commitPath := filepath.Join(dir, fmt.Sprintf("p%d-commit.json", i))
		sharesDir := filepath.Join(dir, fmt.Sprintf("p%d-shares", i))
		if err := runCLIArgs(t,
			"wallet", "threshold", "dkg-init",
			"--index", fmt.Sprintf("%d", i),
			"--threshold", "2",
			"--total", "3",
			"--state", statePath,
			"--commitment-out", commitPath,
			"--shares-dir", sharesDir,
			"--encrypt",
		); err != nil {
			t.Fatalf("dkg-init p%d failed: %v", i, err)
		}
		stateBytes, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatalf("read encrypted state p%d: %v", i, err)
		}
		if !strings.Contains(string(stateBytes), cliThresholdSecretFormat) || strings.Contains(string(stateBytes), `"coeffs"`) {
			t.Fatalf("DKG state p%d was not stored as ciphertext", i)
		}
		privatePeerShare := filepath.Join(sharesDir, fmt.Sprintf("share-from-%d-to-%d.json", i, i))
		peerBytes, err := os.ReadFile(privatePeerShare)
		if err != nil {
			t.Fatalf("read encrypted peer share p%d: %v", i, err)
		}
		if !strings.Contains(string(peerBytes), cliThresholdSecretFormat) || strings.Contains(string(peerBytes), `"value"`) {
			t.Fatalf("DKG peer share p%d was not stored as ciphertext", i)
		}
		commitPaths = append(commitPaths, commitPath)
	}

	commitCSV := strings.Join(commitPaths, ",")
	sharePaths := make([]string, 4)
	var groupAddr string
	var groupSpendPub string
	for i := 1; i <= 3; i++ {
		statePath := filepath.Join(dir, fmt.Sprintf("p%d-dkg-state.json", i))
		received := make([]string, 0, 3)
		for from := 1; from <= 3; from++ {
			received = append(received, filepath.Join(dir, fmt.Sprintf("p%d-shares", from), fmt.Sprintf("share-from-%d-to-%d.json", from, i)))
		}
		outShare := filepath.Join(dir, fmt.Sprintf("p%d-final-share.json", i))
		if err := runCLIArgs(t,
			"wallet", "threshold", "dkg-finalize",
			"--state", statePath,
			"--commitments", commitCSV,
			"--shares", strings.Join(received, ","),
			"--shared-view-priv", sharedViewPrivHex,
			"--out", outShare,
			"--encrypt",
		); err != nil {
			t.Fatalf("dkg-finalize p%d failed: %v", i, err)
		}
		shareBytes, err := os.ReadFile(outShare)
		if err != nil {
			t.Fatalf("read encrypted final share p%d: %v", i, err)
		}
		if !strings.Contains(string(shareBytes), cliThresholdSecretFormat) || strings.Contains(string(shareBytes), `"secret_share"`) {
			t.Fatalf("final share p%d was not stored as ciphertext", i)
		}
		// Verify temporary DKG polynomial state was shredded and removed.
		if _, err := os.Stat(statePath); !os.IsNotExist(err) {
			t.Fatalf("expected temporary DKG state %s to be deleted after finalize", statePath)
		}
		sharePaths[i] = outShare

		sh, err := loadThresholdShare(outShare)
		if err != nil {
			t.Fatalf("load finalized share p%d: %v", i, err)
		}
		if i == 1 {
			groupAddr = string(sh.Address)
			groupSpendPub = hex.EncodeToString(sh.GroupSpendPub[:])
		} else {
			if string(sh.Address) != groupAddr {
				t.Fatalf("participant %d address mismatch: %s != %s", i, sh.Address, groupAddr)
			}
			if hex.EncodeToString(sh.GroupSpendPub[:]) != groupSpendPub {
				t.Fatalf("participant %d GroupSpendPub mismatch", i)
			}
		}
	}

	// ── 2. Build a stealth output owned by the threshold group + ring ────────
	p1Share, err := loadThresholdShare(sharePaths[1])
	if err != nil {
		t.Fatalf("load p1 share: %v", err)
	}
	hsScalar := randomScalar32(t)
	hsEd, err := crypto.ScalarFromBytes(hsScalar[:])
	if err != nil {
		t.Fatalf("hs scalar: %v", err)
	}
	groupPt, err := crypto.PointFromBytes(p1Share.GroupSpendPub[:])
	if err != nil {
		t.Fatalf("group point: %v", err)
	}
	realOneTimePt := new(edwards25519.Point).Add((&edwards25519.Point{}).ScalarBaseMult(hsEd), groupPt)
	var realOneTimePub crypto.Point32
	copy(realOneTimePub[:], realOneTimePt.Bytes())

	const amount = uint64(50_000_000)
	inputBlind := crypto.BlindFactor(randomScalar32(t))
	pseudoBlind := crypto.BlindFactor(randomScalar32(t))
	realCommit, err := crypto.Commit(amount, inputBlind)
	if err != nil {
		t.Fatalf("real commit: %v", err)
	}
	pseudoOut, err := crypto.Commit(amount, pseudoBlind)
	if err != nil {
		t.Fatalf("pseudo out: %v", err)
	}

	const realIdx = 4
	ringKeys := make([]string, crypto.RingSize)
	ringCommits := make([]string, crypto.RingSize)
	for i := 0; i < crypto.RingSize; i++ {
		if i == realIdx {
			ringKeys[i] = hex.EncodeToString(realOneTimePub[:])
			ringCommits[i] = hex.EncodeToString(realCommit[:])
		} else {
			rk := randomScalar32(t)
			rp, err := crypto.PublicKeyFromPrivate(rk)
			if err != nil {
				t.Fatalf("decoy pub: %v", err)
			}
			rc, err := crypto.Commit(10_000_000+uint64(i), crypto.BlindFactor(randomScalar32(t)))
			if err != nil {
				t.Fatalf("decoy commit: %v", err)
			}
			ringKeys[i] = hex.EncodeToString(rp[:])
			ringCommits[i] = hex.EncodeToString(rc[:])
		}
	}

	sessionID := crypto.HashBytes([]byte("cli-2of3-session-1"))
	msgHash := crypto.HashBytes([]byte("cli-2of3-tx-message-1"))
	sessionPath := filepath.Join(dir, "session.json")
	sessionFile := cliThresholdSessionFile{
		SessionID:       hex.EncodeToString(sessionID[:]),
		SignerIndices:   []int{1, 3}, // 2-of-3 subset: participants 1 and 3
		Message:         hex.EncodeToString(msgHash[:]),
		RingKeys:        ringKeys,
		RingCommitments: ringCommits,
		PseudoOut:       hex.EncodeToString(pseudoOut[:]),
		RealIdx:         realIdx,
		HsScalar:        hex.EncodeToString(hsScalar[:]),
		InputBlind:      hex.EncodeToString(inputBlind[:]),
		PseudoBlind:     hex.EncodeToString(pseudoBlind[:]),
	}
	if err := writeJSONFile(sessionPath, sessionFile, 0o600); err != nil {
		t.Fatalf("write session: %v", err)
	}
	encryptedSessionPath := filepath.Join(dir, "session-encrypted.json")
	if err := runCLIArgs(t, "wallet", "threshold", "encrypt-session", "--session", sessionPath, "--out", encryptedSessionPath); err != nil {
		t.Fatalf("encrypt signing session: %v", err)
	}
	encryptedSession, err := os.ReadFile(encryptedSessionPath)
	if err != nil {
		t.Fatalf("read encrypted session: %v", err)
	}
	if strings.Contains(string(encryptedSession), `"hs_scalar"`) ||
		strings.Contains(string(encryptedSession), `"input_blind"`) ||
		strings.Contains(string(encryptedSession), `"pseudo_blind"`) ||
		strings.Contains(string(encryptedSession), sessionFile.HsScalar) ||
		strings.Contains(string(encryptedSession), sessionFile.InputBlind) ||
		strings.Contains(string(encryptedSession), sessionFile.PseudoBlind) {
		t.Fatal("encrypted signing session exposed private scalar or blinding values")
	}
	sessionPath = encryptedSessionPath

	// ── 3. Partial key images + aggregation ──────────────────────────────────
	pki1Path := filepath.Join(dir, "pki-1.json")
	pki3Path := filepath.Join(dir, "pki-3.json")
	if err := runCLIArgs(t, "wallet", "threshold", "partial-ki", "--share", sharePaths[1], "--session", sessionPath, "--out", pki1Path); err != nil {
		t.Fatalf("partial-ki p1 failed: %v", err)
	}
	if err := runCLIArgs(t, "wallet", "threshold", "partial-ki", "--share", sharePaths[3], "--session", sessionPath, "--out", pki3Path); err != nil {
		t.Fatalf("partial-ki p3 failed: %v", err)
	}
	pkiCSV := pki1Path + "," + pki3Path
	aggKIPath := filepath.Join(dir, "agg-ki.json")
	if err := runCLIArgs(t, "wallet", "threshold", "aggregate-ki", "--share", sharePaths[1], "--session", sessionPath, "--partial-kis", pkiCSV, "--out", aggKIPath); err != nil {
		t.Fatalf("aggregate-ki failed: %v", err)
	}

	// ── 4. Generate decoys + Round 1 (with nonce-reuse guard check) ──────────
	decoysPath := filepath.Join(dir, "decoys.json")
	if err := runCLIArgs(t, "wallet", "threshold", "generate-decoys", "--real-idx", fmt.Sprintf("%d", realIdx), "--out", decoysPath); err != nil {
		t.Fatalf("generate-decoys failed: %v", err)
	}

	nonceDir1 := filepath.Join(dir, "nonces-p1")
	nonceDir3 := filepath.Join(dir, "nonces-p3")
	r1Path1 := filepath.Join(dir, "r1-1.json")
	r1Path3 := filepath.Join(dir, "r1-3.json")
	crashOutput, crashErr := runThresholdCLIProcessCrashAfterNonce(t, password,
		"wallet", "threshold", "round1", "--share", sharePaths[1], "--session", sessionPath, "--nonce-dir", nonceDir1, "--out", r1Path1,
	)
	exitErr, isExitErr := crashErr.(*exec.ExitError)
	if !isExitErr || exitErr.ExitCode() != 87 {
		t.Fatalf("round1 crash hook process error = %v, output %q; want forced exit 87", crashErr, crashOutput)
	}
	if _, err := os.Stat(r1Path1); !os.IsNotExist(err) {
		t.Fatalf("Round 1 commitment exists despite crash before write: %v", err)
	}
	noncePath1, _ := nonceFilePaths(nonceDir1, sessionID)
	nonceBytesBeforeRecovery, err := os.ReadFile(noncePath1)
	if err != nil || !strings.Contains(string(nonceBytesBeforeRecovery), cliThresholdSecretFormat) {
		t.Fatalf("persisted nonce missing or unencrypted after Round 1 interruption: err=%v", err)
	}
	recoverRound1Args := []string{
		"wallet", "threshold", "round1", "--recover",
		"--share", sharePaths[1], "--session", sessionPath,
		"--nonce-dir", nonceDir1, "--out", r1Path1,
	}
	if output, err := runThresholdCLIProcess(t, password, recoverRound1Args...); err != nil {
		t.Fatalf("recover Round 1 commitment: %v\n%s", err, output)
	}
	recoveredCommitment, err := os.ReadFile(r1Path1)
	if err != nil {
		t.Fatalf("read recovered Round 1 commitment: %v", err)
	}
	nonceBytesAfterRecovery, err := os.ReadFile(noncePath1)
	if err != nil || !bytes.Equal(nonceBytesAfterRecovery, nonceBytesBeforeRecovery) {
		t.Fatalf("recovery changed or removed the existing nonce: err=%v", err)
	}
	recoveryCopyPath := filepath.Join(dir, "r1-1-recovered-again.json")
	recoverRound1Args[len(recoverRound1Args)-1] = recoveryCopyPath
	if output, err := runThresholdCLIProcess(t, password, recoverRound1Args...); err != nil {
		t.Fatalf("repeat Round 1 recovery: %v\n%s", err, output)
	}
	recoveredCommitmentAgain, err := os.ReadFile(recoveryCopyPath)
	if err != nil || !bytes.Equal(recoveredCommitmentAgain, recoveredCommitment) {
		t.Fatalf("repeated recovery produced a different commitment: err=%v", err)
	}
	nonceBytesAfterRepeat, err := os.ReadFile(noncePath1)
	if err != nil || !bytes.Equal(nonceBytesAfterRepeat, nonceBytesBeforeRecovery) {
		t.Fatalf("repeated recovery changed or removed the nonce: err=%v", err)
	}
	if err := runCLIArgs(t, "wallet", "threshold", "round1", "--share", sharePaths[3], "--session", sessionPath, "--nonce-dir", nonceDir3, "--out", r1Path3); err != nil {
		t.Fatalf("round1 p3 failed: %v", err)
	}
	nonceBytes, err := os.ReadFile(noncePath1)
	if err != nil {
		t.Fatalf("read encrypted nonce: %v", err)
	}
	if !strings.Contains(string(nonceBytes), cliThresholdSecretFormat) || strings.Contains(string(nonceBytes), `"d"`) || strings.Contains(string(nonceBytes), `"e"`) {
		t.Fatal("pending signing nonce was not stored as ciphertext")
	}
	nonceInfo, err := os.Stat(noncePath1)
	if err != nil || nonceInfo.Mode().Perm() != 0o600 {
		t.Fatalf("encrypted nonce mode = %v, err = %v; want 0600", nonceInfo, err)
	}

	// Duplicate Round 1 for the same session must be refused.
	if err := runCLIArgs(t, "wallet", "threshold", "round1", "--share", sharePaths[1], "--session", sessionPath, "--nonce-dir", nonceDir1, "--out", r1Path1); err == nil {
		t.Fatal("expected duplicate round1 for same session to fail")
	}

	// ── 5. Round 2 + Combine + Verify CLSAG ──────────────────────────────────
	r1CSV := r1Path1 + "," + r1Path3
	r2Path1 := filepath.Join(dir, "r2-1.json")
	r2Path3 := filepath.Join(dir, "r2-3.json")
	if output, err := runThresholdCLIProcess(t, password, "wallet", "threshold", "round2",
		"--share", sharePaths[1], "--session", sessionPath, "--nonce-dir", nonceDir1,
		"--partial-kis", pkiCSV, "--round1s", r1CSV, "--decoys", decoysPath, "--out", r2Path1,
	); err != nil {
		t.Fatalf("round2 p1 subprocess failed: %v\n%s", err, output)
	}
	if err := runCLIArgs(t, "wallet", "threshold", "round2",
		"--share", sharePaths[3], "--session", sessionPath, "--nonce-dir", nonceDir3,
		"--partial-kis", pkiCSV, "--round1s", r1CSV, "--decoys", decoysPath, "--out", r2Path3,
	); err != nil {
		t.Fatalf("round2 p3 failed: %v", err)
	}

	// Nonce file must be deleted and .used sentinel present; replay must fail.
	nonceFile1, usedFile1 := nonceFilePaths(nonceDir1, sessionID)
	if _, err := os.Stat(nonceFile1); !os.IsNotExist(err) {
		t.Fatal("expected single-use nonce file to be deleted after round2")
	}
	if _, err := os.Stat(usedFile1); err != nil {
		t.Fatalf("expected .used marker after round2: %v", err)
	}
	if output, err := runThresholdCLIProcess(t, password, "wallet", "threshold", "round2",
		"--share", sharePaths[1], "--session", sessionPath, "--nonce-dir", nonceDir1,
		"--partial-kis", pkiCSV, "--round1s", r1CSV, "--decoys", decoysPath, "--out", r2Path1,
	); err == nil || !strings.Contains(output, "already completed") {
		t.Fatalf("replay in a new CLI process = %v, output %q; want consumed-session rejection", err, output)
	}

	// Stop a separate Round 2 process after the consumed marker and its directory
	// entry are synced, but before the encrypted nonce file is removed.
	crashSessionID := crypto.HashBytes([]byte("cli-2of3-crash-after-consumed-marker"))
	crashSession := sessionFile
	crashSession.SessionID = hex.EncodeToString(crashSessionID[:])
	defer clearThresholdSessionFile(&crashSession)
	crashSessionPath := filepath.Join(dir, "session-crash-after-marker.json")
	if err := writeThresholdSecretFile(crashSessionPath, "signing-session", crashSession, password); err != nil {
		t.Fatalf("write crash-test session: %v", err)
	}
	crashNonceDir := filepath.Join(dir, "nonces-crash-after-marker")
	crashRound1Path := filepath.Join(dir, "r1-crash-after-marker.json")
	if output, err := runThresholdCLIProcess(t, password,
		"wallet", "threshold", "round1", "--share", sharePaths[1],
		"--session", crashSessionPath, "--nonce-dir", crashNonceDir,
		"--out", crashRound1Path,
	); err != nil {
		t.Fatalf("round1 crash test failed: %v\n%s", err, output)
	}
	crashNoncePath, crashUsedPath := nonceFilePaths(crashNonceDir, crashSessionID)
	crashRound2Args := []string{
		"wallet", "threshold", "round2", "--share", sharePaths[1],
		"--session", crashSessionPath, "--nonce-dir", crashNonceDir,
		"--partial-kis", pkiCSV, "--round1s", r1CSV, "--decoys", decoysPath,
		"--out", filepath.Join(dir, "r2-crash-after-marker.json"),
	}
	markerCrashOutput, markerCrashErr := runThresholdCLIProcessCrashAfterMarker(t, password, crashRound2Args...)
	markerExitErr, isMarkerExitErr := markerCrashErr.(*exec.ExitError)
	if !isMarkerExitErr || markerExitErr.ExitCode() != 86 {
		t.Fatalf("crash hook process error = %v, output %q; want forced exit 86", markerCrashErr, markerCrashOutput)
	}
	usedBytes, err := os.ReadFile(crashUsedPath)
	if err != nil || string(usedBytes) != "consumed\n" {
		t.Fatalf("durable consumed marker = %q, err = %v", usedBytes, err)
	}
	usedInfo, err := os.Stat(crashUsedPath)
	if err != nil || usedInfo.Mode().Perm() != 0o600 {
		t.Fatalf("consumed marker mode = %v, err = %v; want 0600", usedInfo, err)
	}
	nonceBytesAfterCrash, err := os.ReadFile(crashNoncePath)
	if err != nil || !strings.Contains(string(nonceBytesAfterCrash), cliThresholdSecretFormat) {
		t.Fatalf("nonce should still exist encrypted at crash boundary: err=%v", err)
	}
	if output, err := runThresholdCLIProcess(t, password, crashRound2Args...); err == nil || !strings.Contains(output, "already completed") {
		t.Fatalf("Round 2 after crash = %v, output %q; want consumed-session rejection", err, output)
	}
	if output, err := runThresholdCLIProcess(t, password,
		"wallet", "threshold", "round1", "--share", sharePaths[1],
		"--session", crashSessionPath, "--nonce-dir", crashNonceDir,
		"--out", filepath.Join(dir, "r1-crash-after-marker-retry.json"),
	); err == nil || !strings.Contains(output, "already completed") {
		t.Fatalf("Round 1 after crash = %v, output %q; want consumed-session rejection", err, output)
	}

	// Start two independent Round 2 processes behind a filesystem barrier so
	// both race to consume the same participant nonce.
	concurrentSessionID := crypto.HashBytes([]byte("cli-2of3-concurrent-round2"))
	concurrentSession := sessionFile
	concurrentSession.SessionID = hex.EncodeToString(concurrentSessionID[:])
	defer clearThresholdSessionFile(&concurrentSession)
	concurrentSessionPath := filepath.Join(dir, "session-concurrent-round2.json")
	if err := writeThresholdSecretFile(concurrentSessionPath, "signing-session", concurrentSession, password); err != nil {
		t.Fatalf("write concurrent-session fixture: %v", err)
	}
	concurrentPKI1Path := filepath.Join(dir, "pki-concurrent-1.json")
	concurrentPKI3Path := filepath.Join(dir, "pki-concurrent-3.json")
	if err := runCLIArgs(t, "wallet", "threshold", "partial-ki", "--share", sharePaths[1], "--session", concurrentSessionPath, "--out", concurrentPKI1Path); err != nil {
		t.Fatalf("partial-ki concurrent p1 failed: %v", err)
	}
	if err := runCLIArgs(t, "wallet", "threshold", "partial-ki", "--share", sharePaths[3], "--session", concurrentSessionPath, "--out", concurrentPKI3Path); err != nil {
		t.Fatalf("partial-ki concurrent p3 failed: %v", err)
	}
	concurrentPKICSV := concurrentPKI1Path + "," + concurrentPKI3Path
	concurrentNonceDir1 := filepath.Join(dir, "nonces-concurrent-p1")
	concurrentNonceDir3 := filepath.Join(dir, "nonces-concurrent-p3")
	if err := os.MkdirAll(concurrentNonceDir1, 0o700); err != nil {
		t.Fatalf("create concurrent Round 1 nonce directory: %v", err)
	}
	concurrentR1Path1A := filepath.Join(dir, "r1-concurrent-1-a.json")
	concurrentR1Path1B := filepath.Join(dir, "r1-concurrent-1-b.json")
	concurrentR1Path3 := filepath.Join(dir, "r1-concurrent-3.json")
	concurrentRound1GateDir := filepath.Join(dir, "round1-create-gate")
	if err := os.MkdirAll(concurrentRound1GateDir, 0o700); err != nil {
		t.Fatalf("create concurrent Round 1 gate: %v", err)
	}
	concurrentRound1Args := func(outPath string) []string {
		return []string{
			"wallet", "threshold", "round1", "--share", sharePaths[1],
			"--session", concurrentSessionPath, "--nonce-dir", concurrentNonceDir1,
			"--out", outPath,
		}
	}
	cmdRound1A, outputRound1A := startThresholdCLIProcess(t, password, "round1-barrier", concurrentRound1GateDir, "a", concurrentRound1Args(concurrentR1Path1A)...)
	t.Cleanup(func() {
		_ = cmdRound1A.Process.Kill()
		_ = cmdRound1A.Wait()
	})
	cmdRound1B, outputRound1B := startThresholdCLIProcess(t, password, "round1-barrier", concurrentRound1GateDir, "b", concurrentRound1Args(concurrentR1Path1B)...)
	t.Cleanup(func() {
		_ = cmdRound1B.Process.Kill()
		_ = cmdRound1B.Wait()
	})
	round1ReadyDeadline := time.Now().Add(15 * time.Second)
	for {
		_, readyAErr := os.Stat(filepath.Join(concurrentRound1GateDir, "a.ready"))
		_, readyBErr := os.Stat(filepath.Join(concurrentRound1GateDir, "b.ready"))
		if readyAErr == nil && readyBErr == nil {
			break
		}
		if time.Now().After(round1ReadyDeadline) {
			t.Fatalf("Round 1 subprocesses did not both reach start gate: a=%v b=%v", readyAErr, readyBErr)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := os.WriteFile(filepath.Join(concurrentRound1GateDir, "release"), []byte("go"), 0o600); err != nil {
		t.Fatalf("release concurrent Round 1 subprocesses: %v", err)
	}
	nonceCreateDeadline := time.Now().Add(15 * time.Second)
	for {
		_, readyAErr := os.Stat(filepath.Join(concurrentRound1GateDir, "a.round1.ready"))
		_, readyBErr := os.Stat(filepath.Join(concurrentRound1GateDir, "b.round1.ready"))
		if readyAErr == nil && readyBErr == nil {
			break
		}
		if time.Now().After(nonceCreateDeadline) {
			t.Fatalf("Round 1 subprocesses did not both reach nonce creation: a=%v b=%v", readyAErr, readyBErr)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := os.WriteFile(filepath.Join(concurrentRound1GateDir, "round1.release"), []byte("go"), 0o600); err != nil {
		t.Fatalf("release concurrent nonce creation: %v", err)
	}
	errRound1A := cmdRound1A.Wait()
	errRound1B := cmdRound1B.Wait()
	round1SuccessCount := 0
	for _, err := range []error{errRound1A, errRound1B} {
		if err == nil {
			round1SuccessCount++
		}
	}
	if round1SuccessCount != 1 {
		t.Fatalf("concurrent Round 1 success count = %d, errors=(%v,%v), outputs=(%q,%q); want exactly one success",
			round1SuccessCount, errRound1A, errRound1B, outputRound1A.String(), outputRound1B.String())
	}
	round1WinnerPath, round1FailureOutput := concurrentR1Path1A, outputRound1B.String()
	if errRound1A != nil {
		round1WinnerPath, round1FailureOutput = concurrentR1Path1B, outputRound1A.String()
	}
	if !strings.Contains(round1FailureOutput, "create single-use nonce file") ||
		!strings.Contains(round1FailureOutput, "file exists") {
		t.Fatalf("losing Round 1 process did not report the exclusive nonce-file conflict: %q", round1FailureOutput)
	}
	round1OutputCount := 0
	for _, outputPath := range []string{concurrentR1Path1A, concurrentR1Path1B} {
		if _, err := os.Stat(outputPath); err == nil {
			round1OutputCount++
		} else if !os.IsNotExist(err) {
			t.Fatalf("inspect concurrent Round 1 output %s: %v", outputPath, err)
		}
	}
	if round1OutputCount != 1 {
		t.Fatalf("concurrent Round 1 produced %d commitment files; want exactly one", round1OutputCount)
	}
	concurrentNoncePath1, concurrentUsedPath1 := nonceFilePaths(concurrentNonceDir1, concurrentSessionID)
	nonceBytesAfterRace, err := os.ReadFile(concurrentNoncePath1)
	if err != nil || !strings.Contains(string(nonceBytesAfterRace), cliThresholdSecretFormat) ||
		strings.Contains(string(nonceBytesAfterRace), `"d"`) || strings.Contains(string(nonceBytesAfterRace), `"e"`) {
		t.Fatalf("concurrent Round 1 did not leave one encrypted nonce: err=%v", err)
	}
	nonceFiles, err := os.ReadDir(concurrentNonceDir1)
	if err != nil || len(nonceFiles) != 1 || nonceFiles[0].Name() != filepath.Base(concurrentNoncePath1) {
		t.Fatalf("concurrent Round 1 nonce directory contains unexpected files: entries=%v err=%v", nonceFiles, err)
	}
	if _, err := os.Stat(concurrentUsedPath1); !os.IsNotExist(err) {
		t.Fatalf("Round 1 race unexpectedly created a consumed marker: %v", err)
	}
	commitments, err := loadRound1Commitments(round1WinnerPath)
	if err != nil || len(commitments) != 1 || commitments[0].Index != 1 {
		t.Fatalf("concurrent Round 1 winner commitment is invalid: commitments=%v err=%v", commitments, err)
	}
	round1WinnerBytes, err := os.ReadFile(round1WinnerPath)
	if err != nil {
		t.Fatalf("read winning Round 1 commitment: %v", err)
	}
	if output, err := runThresholdCLIProcess(t, password,
		"wallet", "threshold", "round1", "--recover", "--share", sharePaths[1],
		"--session", concurrentSessionPath, "--nonce-dir", concurrentNonceDir1,
		"--out", round1WinnerPath,
	); err != nil {
		t.Fatalf("verify concurrent Round 1 commitment matches persisted nonce: %v\n%s", err, output)
	}
	round1WinnerBytesAfterRecovery, err := os.ReadFile(round1WinnerPath)
	if err != nil || !bytes.Equal(round1WinnerBytesAfterRecovery, round1WinnerBytes) {
		t.Fatalf("Round 1 recovery changed the winning commitment: err=%v", err)
	}
	concurrentNonceBytesAfterRecovery, err := os.ReadFile(concurrentNoncePath1)
	if err != nil || !bytes.Equal(concurrentNonceBytesAfterRecovery, nonceBytesAfterRace) {
		t.Fatalf("Round 1 recovery changed the winner nonce: err=%v", err)
	}
	if err := runCLIArgs(t, "wallet", "threshold", "round1", "--share", sharePaths[3], "--session", concurrentSessionPath, "--nonce-dir", concurrentNonceDir3, "--out", concurrentR1Path3); err != nil {
		t.Fatalf("round1 concurrent p3 failed: %v", err)
	}
	concurrentRound1CSV := round1WinnerPath + "," + concurrentR1Path3
	concurrentGateDir := filepath.Join(dir, "round2-start-gate")
	if err := os.MkdirAll(concurrentGateDir, 0o700); err != nil {
		t.Fatalf("create concurrent Round 2 start gate: %v", err)
	}
	concurrentOut1 := filepath.Join(dir, "r2-concurrent-a.json")
	concurrentOut2 := filepath.Join(dir, "r2-concurrent-b.json")
	concurrentRound2Args := func(outPath string) []string {
		return []string{
			"wallet", "threshold", "round2",
			"--share", sharePaths[1], "--session", concurrentSessionPath,
			"--nonce-dir", concurrentNonceDir1, "--partial-kis", concurrentPKICSV,
			"--round1s", concurrentRound1CSV, "--decoys", decoysPath, "--out", outPath,
		}
	}
	cmdA, outputA := startThresholdCLIProcess(t, password, "", concurrentGateDir, "a", concurrentRound2Args(concurrentOut1)...)
	t.Cleanup(func() {
		_ = cmdA.Process.Kill()
		_ = cmdA.Wait()
	})
	cmdB, outputB := startThresholdCLIProcess(t, password, "", concurrentGateDir, "b", concurrentRound2Args(concurrentOut2)...)
	t.Cleanup(func() {
		_ = cmdB.Process.Kill()
		_ = cmdB.Wait()
	})
	concurrentReadyDeadline := time.Now().Add(15 * time.Second)
	for {
		_, readyAErr := os.Stat(filepath.Join(concurrentGateDir, "a.ready"))
		_, readyBErr := os.Stat(filepath.Join(concurrentGateDir, "b.ready"))
		if readyAErr == nil && readyBErr == nil {
			break
		}
		if time.Now().After(concurrentReadyDeadline) {
			t.Fatalf("Round 2 subprocesses did not both reach start gate: a=%v b=%v", readyAErr, readyBErr)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := os.WriteFile(filepath.Join(concurrentGateDir, "release"), []byte("go"), 0o600); err != nil {
		t.Fatalf("release concurrent Round 2 subprocesses: %v", err)
	}
	errA := cmdA.Wait()
	errB := cmdB.Wait()
	successCount := 0
	for _, err := range []error{errA, errB} {
		if err == nil {
			successCount++
		}
	}
	if successCount != 1 {
		t.Fatalf("concurrent Round 2 success count = %d, errors=(%v,%v), outputs=(%q,%q); want exactly one success",
			successCount, errA, errB, outputA.String(), outputB.String())
	}
	failureOutput := outputA.String()
	if errA == nil {
		failureOutput = outputB.String()
	}
	if !strings.Contains(failureOutput, "already completed") &&
		!strings.Contains(failureOutput, "already consumed") &&
		!strings.Contains(failureOutput, "no pending nonce") {
		t.Fatalf("losing Round 2 process did not report a consumed/missing nonce: %q", failureOutput)
	}
	outputCount := 0
	for _, outputPath := range []string{concurrentOut1, concurrentOut2} {
		if _, err := os.Stat(outputPath); err == nil {
			outputCount++
		} else if !os.IsNotExist(err) {
			t.Fatalf("inspect concurrent Round 2 output %s: %v", outputPath, err)
		}
	}
	if outputCount != 1 {
		t.Fatalf("concurrent Round 2 produced %d response files; want exactly one", outputCount)
	}

	// The Round 1 race winner can persist its nonce and then crash before
	// publishing its commitment. The loser must not replace that nonce.
	crashRaceSessionID := crypto.HashBytes([]byte("cli-2of3-round1-race-winner-crash"))
	crashRaceSession := sessionFile
	crashRaceSession.SessionID = hex.EncodeToString(crashRaceSessionID[:])
	defer clearThresholdSessionFile(&crashRaceSession)
	crashRaceSessionPath := filepath.Join(dir, "session-round1-race-winner-crash.json")
	if err := writeThresholdSecretFile(crashRaceSessionPath, "signing-session", crashRaceSession, password); err != nil {
		t.Fatalf("write Round 1 crash-race session fixture: %v", err)
	}
	crashRaceNonceDir := filepath.Join(dir, "nonces-round1-race-winner-crash")
	if err := os.MkdirAll(crashRaceNonceDir, 0o700); err != nil {
		t.Fatalf("create Round 1 crash-race nonce directory: %v", err)
	}
	crashRaceWinnerOut := filepath.Join(dir, "r1-round1-race-winner-crash.json")
	crashRaceLoserOut := filepath.Join(dir, "r1-round1-race-loser.json")
	crashRaceRecoveredOut := filepath.Join(dir, "r1-round1-race-recovered.json")
	crashRaceGateDir := filepath.Join(dir, "round1-winner-crash-gate")
	if err := os.MkdirAll(crashRaceGateDir, 0o700); err != nil {
		t.Fatalf("create Round 1 crash-race gate: %v", err)
	}
	crashRaceArgs := func(outPath string) []string {
		return []string{
			"wallet", "threshold", "round1", "--share", sharePaths[1],
			"--session", crashRaceSessionPath, "--nonce-dir", crashRaceNonceDir,
			"--out", outPath,
		}
	}
	winnerCrashPoint := "round1-crash-race-winner"
	loserCrashPoint := "round1-crash-race-loser"
	crashRaceWinner, crashRaceWinnerOutput := startThresholdCLIProcess(t, password, winnerCrashPoint, crashRaceGateDir, "winner", crashRaceArgs(crashRaceWinnerOut)...)
	t.Cleanup(func() {
		_ = crashRaceWinner.Process.Kill()
		_ = crashRaceWinner.Wait()
	})
	crashRaceLoser, crashRaceLoserOutput := startThresholdCLIProcess(t, password, loserCrashPoint, crashRaceGateDir, "loser", crashRaceArgs(crashRaceLoserOut)...)
	t.Cleanup(func() {
		_ = crashRaceLoser.Process.Kill()
		_ = crashRaceLoser.Wait()
	})
	waitForCrashRaceMarkers := func(markers ...string) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for {
			allReady := true
			for _, marker := range markers {
				if _, err := os.Stat(filepath.Join(crashRaceGateDir, marker)); err != nil {
					if !os.IsNotExist(err) {
						t.Fatalf("inspect Round 1 crash-race marker %s: %v", marker, err)
					}
					allReady = false
				}
			}
			if allReady {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for Round 1 crash-race markers: %v", markers)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitForCrashRaceMarkers("winner.ready", "loser.ready")
	if err := os.WriteFile(filepath.Join(crashRaceGateDir, "release"), []byte("go"), 0o600); err != nil {
		t.Fatalf("release Round 1 crash-race subprocesses: %v", err)
	}
	waitForCrashRaceMarkers("winner.round1.ready", "loser.round1.ready")
	if err := os.WriteFile(filepath.Join(crashRaceGateDir, "winner.round1.release"), []byte("go"), 0o600); err != nil {
		t.Fatalf("release Round 1 crash-race winner: %v", err)
	}
	winnerCrashErr := crashRaceWinner.Wait()
	winnerExitErr, isWinnerExitErr := winnerCrashErr.(*exec.ExitError)
	if !isWinnerExitErr || winnerExitErr.ExitCode() != 87 {
		t.Fatalf("Round 1 winner crash = %v, output=%q; want forced exit 87", winnerCrashErr, crashRaceWinnerOutput.String())
	}
	crashRaceNoncePath, crashRaceUsedPath := nonceFilePaths(crashRaceNonceDir, crashRaceSessionID)
	crashRaceNonceBeforeLoser, err := os.ReadFile(crashRaceNoncePath)
	if err != nil || !strings.Contains(string(crashRaceNonceBeforeLoser), cliThresholdSecretFormat) ||
		strings.Contains(string(crashRaceNonceBeforeLoser), `"d"`) || strings.Contains(string(crashRaceNonceBeforeLoser), `"e"`) {
		t.Fatalf("crashed winner did not leave one encrypted nonce: err=%v", err)
	}
	if _, err := os.Stat(crashRaceWinnerOut); !os.IsNotExist(err) {
		t.Fatalf("crashed winner wrote a Round 1 commitment: %v", err)
	}
	if err := os.WriteFile(filepath.Join(crashRaceGateDir, "loser.round1.release"), []byte("go"), 0o600); err != nil {
		t.Fatalf("release Round 1 crash-race loser: %v", err)
	}
	loserErr := crashRaceLoser.Wait()
	if loserErr == nil || !strings.Contains(crashRaceLoserOutput.String(), "create single-use nonce file") ||
		!strings.Contains(crashRaceLoserOutput.String(), "file exists") {
		t.Fatalf("Round 1 loser did not reject the winner's nonce: err=%v output=%q", loserErr, crashRaceLoserOutput.String())
	}
	if _, err := os.Stat(crashRaceLoserOut); !os.IsNotExist(err) {
		t.Fatalf("Round 1 loser wrote a commitment: %v", err)
	}
	crashRaceNonceAfterLoser, err := os.ReadFile(crashRaceNoncePath)
	if err != nil || !bytes.Equal(crashRaceNonceAfterLoser, crashRaceNonceBeforeLoser) {
		t.Fatalf("Round 1 loser replaced the crashed winner's nonce: err=%v", err)
	}
	if _, err := os.Stat(crashRaceUsedPath); !os.IsNotExist(err) {
		t.Fatalf("Round 1 race unexpectedly consumed the nonce: %v", err)
	}
	foreignRecoveryOut := filepath.Join(dir, "r1-round1-race-foreign-share.json")
	if output, recoveryErr := runThresholdCLIProcess(t, password,
		"wallet", "threshold", "round1", "--recover", "--share", sharePaths[3],
		"--session", crashRaceSessionPath, "--nonce-dir", crashRaceNonceDir,
		"--out", foreignRecoveryOut,
	); recoveryErr == nil || !strings.Contains(output, "nonce state participant index mismatch") {
		t.Fatalf("recovery with another participant's share = %v, output %q; want participant-index rejection", recoveryErr, output)
	}
	if _, err := os.Stat(foreignRecoveryOut); !os.IsNotExist(err) {
		t.Fatalf("foreign-share recovery wrote a Round 1 commitment: %v", err)
	}
	crashRaceNonceAfterForeignRecovery, err := os.ReadFile(crashRaceNoncePath)
	if err != nil || !bytes.Equal(crashRaceNonceAfterForeignRecovery, crashRaceNonceBeforeLoser) {
		t.Fatalf("foreign-share recovery changed the crashed winner's nonce: err=%v", err)
	}
	if _, err := os.Stat(crashRaceUsedPath); !os.IsNotExist(err) {
		t.Fatalf("foreign-share recovery consumed the winner's nonce: %v", err)
	}
	if recoveryOutput, recoveryErr := runThresholdCLIProcess(t, password,
		"wallet", "threshold", "round1", "--recover", "--share", sharePaths[1],
		"--session", crashRaceSessionPath, "--nonce-dir", crashRaceNonceDir,
		"--out", crashRaceRecoveredOut,
	); recoveryErr != nil {
		t.Fatalf("recover commitment after Round 1 winner crash: %v\n%s", recoveryErr, recoveryOutput)
	}
	crashRaceRecoveredBytes, err := os.ReadFile(crashRaceRecoveredOut)
	if err != nil {
		t.Fatalf("read recovered commitment after Round 1 crash: %v", err)
	}
	if recoveryOutput, recoveryErr := runThresholdCLIProcess(t, password,
		"wallet", "threshold", "round1", "--recover", "--share", sharePaths[1],
		"--session", crashRaceSessionPath, "--nonce-dir", crashRaceNonceDir,
		"--out", crashRaceRecoveredOut,
	); recoveryErr != nil {
		t.Fatalf("verify recovered commitment still matches nonce: %v\n%s", recoveryErr, recoveryOutput)
	}
	crashRaceRecoveredBytesAfterVerify, err := os.ReadFile(crashRaceRecoveredOut)
	if err != nil || !bytes.Equal(crashRaceRecoveredBytesAfterVerify, crashRaceRecoveredBytes) {
		t.Fatalf("commitment changed during verification against the nonce: err=%v", err)
	}
	crashRaceNonceAfterRecovery, err := os.ReadFile(crashRaceNoncePath)
	if err != nil || !bytes.Equal(crashRaceNonceAfterRecovery, crashRaceNonceBeforeLoser) {
		t.Fatalf("recovery changed the crashed winner's nonce: err=%v", err)
	}

	// The recovered commitment must be usable in Round 2 with the exact nonce
	// that survived the winner's crash, and the resulting share must assemble
	// into a valid CLSAG signature.
	crashPKI1Path := filepath.Join(dir, "pki-round1-crash-winner-1.json")
	crashPKI3Path := filepath.Join(dir, "pki-round1-crash-winner-3.json")
	if err := runCLIArgs(t, "wallet", "threshold", "partial-ki",
		"--share", sharePaths[1], "--session", crashRaceSessionPath, "--out", crashPKI1Path,
	); err != nil {
		t.Fatalf("partial-ki crash-recovery p1 failed: %v", err)
	}
	if err := runCLIArgs(t, "wallet", "threshold", "partial-ki",
		"--share", sharePaths[3], "--session", crashRaceSessionPath, "--out", crashPKI3Path,
	); err != nil {
		t.Fatalf("partial-ki crash-recovery p3 failed: %v", err)
	}
	crashPKICSV := crashPKI1Path + "," + crashPKI3Path
	crashNonceDir3 := filepath.Join(dir, "nonces-round1-crash-winner-p3")
	crashRound1Path3 := filepath.Join(dir, "r1-round1-crash-winner-p3.json")
	if output, err := runThresholdCLIProcess(t, password,
		"wallet", "threshold", "round1", "--share", sharePaths[3],
		"--session", crashRaceSessionPath, "--nonce-dir", crashNonceDir3,
		"--out", crashRound1Path3,
	); err != nil {
		t.Fatalf("round1 crash-recovery p3 failed: %v\n%s", err, output)
	}
	crashRound1CSV := crashRaceRecoveredOut + "," + crashRound1Path3
	crashRound2Path1 := filepath.Join(dir, "r2-round1-crash-winner-1.json")
	if output, err := runThresholdCLIProcess(t, password,
		"wallet", "threshold", "round2", "--share", sharePaths[1],
		"--session", crashRaceSessionPath, "--nonce-dir", crashRaceNonceDir,
		"--partial-kis", crashPKICSV, "--round1s", crashRound1CSV,
		"--decoys", decoysPath, "--out", crashRound2Path1,
	); err != nil {
		t.Fatalf("Round 2 with recovered winner commitment failed: %v\n%s", err, output)
	}
	var recoveredRound2 cliRound2ShareFile
	if err := readJSONFile(crashRound2Path1, &recoveredRound2); err != nil {
		t.Fatalf("read Round 2 response produced with recovered commitment: %v", err)
	}
	recoveredResponse, err := decodeHex32(recoveredRound2.Response, "recovered round2 response")
	if err != nil || recoveredRound2.Index != 1 || recoveredResponse == ([32]byte{}) {
		t.Fatalf("Round 2 response from recovered commitment is invalid: index=%d response=%x err=%v",
			recoveredRound2.Index, recoveredResponse, err)
	}
	if _, err := os.Stat(crashRaceNoncePath); !os.IsNotExist(err) {
		t.Fatalf("Round 2 with recovered commitment did not delete the nonce: %v", err)
	}
	if _, err := os.Stat(crashRaceUsedPath); err != nil {
		t.Fatalf("Round 2 with recovered commitment did not persist the used marker: %v", err)
	}
	if output, err := runThresholdCLIProcess(t, password,
		"wallet", "threshold", "round2", "--share", sharePaths[1],
		"--session", crashRaceSessionPath, "--nonce-dir", crashRaceNonceDir,
		"--partial-kis", crashPKICSV, "--round1s", crashRound1CSV,
		"--decoys", decoysPath, "--out", filepath.Join(dir, "r2-round1-crash-winner-replay.json"),
	); err == nil || !strings.Contains(output, "already completed") {
		t.Fatalf("repeated Round 2 with recovered commitment = %v, output %q; want consumed-session rejection", err, output)
	}

	crashRound2Path3 := filepath.Join(dir, "r2-round1-crash-winner-3.json")
	if output, err := runThresholdCLIProcess(t, password,
		"wallet", "threshold", "round2", "--share", sharePaths[3],
		"--session", crashRaceSessionPath, "--nonce-dir", crashNonceDir3,
		"--partial-kis", crashPKICSV, "--round1s", crashRound1CSV,
		"--decoys", decoysPath, "--out", crashRound2Path3,
	); err != nil {
		t.Fatalf("round2 crash-recovery p3 failed: %v\n%s", err, output)
	}
	crashSignaturePath := filepath.Join(dir, "sig-round1-crash-winner.json")
	if err := runCLIArgs(t, "wallet", "threshold", "combine",
		"--share", sharePaths[1], "--session", crashRaceSessionPath,
		"--partial-kis", crashPKICSV, "--round1s", crashRound1CSV,
		"--decoys", decoysPath, "--round2s", crashRound2Path1+","+crashRound2Path3,
		"--out", crashSignaturePath,
	); err != nil {
		t.Fatalf("combine signature using recovered Round 1 commitment: %v", err)
	}
	var crashSignatureFile cliCLSAGSignatureFile
	if err := readJSONFile(crashSignaturePath, &crashSignatureFile); err != nil {
		t.Fatalf("read signature using recovered Round 1 commitment: %v", err)
	}
	crashWalletSession, err := loadThresholdSession(crashRaceSessionPath)
	if err != nil {
		t.Fatalf("reload crash-recovery signing session: %v", err)
	}
	crashC1, err := decodeHex32(crashSignatureFile.C1, "crash recovery signature c1")
	if err != nil {
		t.Fatal(err)
	}
	crashKI, err := decodeHex32(crashSignatureFile.KeyImage, "crash recovery signature key image")
	if err != nil {
		t.Fatal(err)
	}
	crashD, err := decodeHex32(crashSignatureFile.D, "crash recovery signature d")
	if err != nil {
		t.Fatal(err)
	}
	crashSig := &crypto.CLSAGSignature{
		C1:       crashC1,
		S:        make([][32]byte, len(crashSignatureFile.S)),
		KeyImage: crashKI,
		D:        crashD,
	}
	for i, response := range crashSignatureFile.S {
		crashSig.S[i], err = decodeHex32(response, fmt.Sprintf("crash recovery signature s[%d]", i))
		if err != nil {
			t.Fatal(err)
		}
	}
	crashSignatureValid, err := crypto.CLSAGVerify(
		crashWalletSession.Message, crashWalletSession.RingKeys,
		crashWalletSession.RingCommitments, crashWalletSession.PseudoOut, crashSig,
	)
	clearThresholdSession(&crashWalletSession)
	if err != nil || !crashSignatureValid {
		t.Fatalf("signature using recovered Round 1 commitment failed independent verification: valid=%v err=%v",
			crashSignatureValid, err)
	}

	// Recovery must not publish a commitment while the normal Round 1 process
	// has created the nonce file but has not written its encrypted contents.
	inflightSessionID := crypto.HashBytes([]byte("cli-2of3-recovery-during-nonce-write"))
	inflightSession := sessionFile
	inflightSession.SessionID = hex.EncodeToString(inflightSessionID[:])
	defer clearThresholdSessionFile(&inflightSession)
	inflightSessionPath := filepath.Join(dir, "session-recovery-during-write.json")
	if err := writeThresholdSecretFile(inflightSessionPath, "signing-session", inflightSession, password); err != nil {
		t.Fatalf("write recovery-during-write session fixture: %v", err)
	}
	inflightNonceDir := filepath.Join(dir, "nonces-recovery-during-write")
	inflightRound1Path := filepath.Join(dir, "r1-recovery-during-write.json")
	inflightRecoveryPath := filepath.Join(dir, "r1-recovered-after-write.json")
	inflightGateDir := filepath.Join(dir, "round1-recovery-write-gate")
	if err := os.MkdirAll(inflightGateDir, 0o700); err != nil {
		t.Fatalf("create recovery-during-write gate: %v", err)
	}
	inflightRound1Args := []string{
		"wallet", "threshold", "round1", "--share", sharePaths[1],
		"--session", inflightSessionPath, "--nonce-dir", inflightNonceDir,
		"--out", inflightRound1Path,
	}
	inflightWriter, inflightWriterOutput := startThresholdCLIProcess(t, password, "round1-write-barrier", inflightGateDir, "writer", inflightRound1Args...)
	t.Cleanup(func() {
		_ = inflightWriter.Process.Kill()
		_ = inflightWriter.Wait()
	})
	inflightReadyDeadline := time.Now().Add(15 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(inflightGateDir, "writer.ready")); err == nil {
			break
		}
		if time.Now().After(inflightReadyDeadline) {
			t.Fatal("Round 1 writer did not reach process start gate")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := os.WriteFile(filepath.Join(inflightGateDir, "release"), []byte("go"), 0o600); err != nil {
		t.Fatalf("release Round 1 writer: %v", err)
	}
	inflightOpenDeadline := time.Now().Add(15 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(inflightGateDir, "writer.nonce-open.ready")); err == nil {
			break
		}
		if time.Now().After(inflightOpenDeadline) {
			t.Fatal("Round 1 writer did not stop after creating the nonce file")
		}
		time.Sleep(5 * time.Millisecond)
	}
	inflightNoncePath, inflightUsedPath := nonceFilePaths(inflightNonceDir, inflightSessionID)
	nonceBytesWhileWriting, err := os.ReadFile(inflightNoncePath)
	if err != nil || len(nonceBytesWhileWriting) != 0 {
		t.Fatalf("nonce file at the pre-write barrier has %d bytes; err=%v, want empty", len(nonceBytesWhileWriting), err)
	}
	if recoveryOutput, recoveryErr := runThresholdCLIProcess(t, password,
		"wallet", "threshold", "round1", "--recover", "--share", sharePaths[1],
		"--session", inflightSessionPath, "--nonce-dir", inflightNonceDir,
		"--out", inflightRecoveryPath,
	); recoveryErr == nil || !strings.Contains(recoveryOutput, "read pending nonce format") {
		t.Fatalf("recovery did not safely reject the empty nonce: err=%v output=%q", recoveryErr, recoveryOutput)
	}
	if _, err := os.Stat(inflightRecoveryPath); !os.IsNotExist(err) {
		t.Fatalf("recovery wrote a commitment for an incomplete nonce: %v", err)
	}
	nonceBytesAfterFailedRecovery, err := os.ReadFile(inflightNoncePath)
	if err != nil || !bytes.Equal(nonceBytesAfterFailedRecovery, nonceBytesWhileWriting) {
		t.Fatalf("failed recovery changed the incomplete nonce file: err=%v", err)
	}
	if err := os.WriteFile(filepath.Join(inflightGateDir, "nonce-write.release"), []byte("go"), 0o600); err != nil {
		t.Fatalf("release nonce write: %v", err)
	}
	if err := inflightWriter.Wait(); err != nil {
		t.Fatalf("complete Round 1 write after recovery rejection: %v\n%s", err, inflightWriterOutput.String())
	}
	inflightCommitmentBytes, err := os.ReadFile(inflightRound1Path)
	if err != nil {
		t.Fatalf("read completed Round 1 commitment: %v", err)
	}
	if recoveryOutput, recoveryErr := runThresholdCLIProcess(t, password,
		"wallet", "threshold", "round1", "--recover", "--share", sharePaths[1],
		"--session", inflightSessionPath, "--nonce-dir", inflightNonceDir,
		"--out", inflightRecoveryPath,
	); recoveryErr != nil {
		t.Fatalf("recovery after nonce write failed: %v\n%s", recoveryErr, recoveryOutput)
	}
	recoveredCommitmentBytes, err := os.ReadFile(inflightRecoveryPath)
	if err != nil || !bytes.Equal(recoveredCommitmentBytes, inflightCommitmentBytes) {
		t.Fatalf("recovery after nonce write produced a different commitment: err=%v", err)
	}
	inflightNonceBytesAfterRecovery, err := os.ReadFile(inflightNoncePath)
	if err != nil || len(inflightNonceBytesAfterRecovery) == 0 || strings.Contains(string(inflightNonceBytesAfterRecovery), `"d"`) || strings.Contains(string(inflightNonceBytesAfterRecovery), `"e"`) {
		t.Fatalf("completed nonce was not preserved as encrypted data: err=%v", err)
	}
	if _, err := os.Stat(inflightUsedPath); !os.IsNotExist(err) {
		t.Fatalf("recovery during Round 1 unexpectedly consumed the nonce: %v", err)
	}

	sigPath := filepath.Join(dir, "clsag-sig.json")
	if err := runCLIArgs(t, "wallet", "threshold", "combine",
		"--share", sharePaths[1], "--session", sessionPath,
		"--partial-kis", pkiCSV, "--round1s", r1CSV, "--decoys", decoysPath,
		"--round2s", r2Path1+","+r2Path3, "--out", sigPath,
	); err != nil {
		t.Fatalf("combine failed: %v", err)
	}

	// Independently load and verify the assembled CLSAG signature.
	var sf cliCLSAGSignatureFile
	if err := readJSONFile(sigPath, &sf); err != nil {
		t.Fatalf("read sig: %v", err)
	}
	sess, err := loadThresholdSession(sessionPath)
	if err != nil {
		t.Fatalf("reload session: %v", err)
	}
	c1, _ := decodeHex32(sf.C1, "c1")
	ki, _ := decodeHex32(sf.KeyImage, "key_image")
	dPt, _ := decodeHex32(sf.D, "d")
	sig := &crypto.CLSAGSignature{
		C1:       c1,
		S:        make([][32]byte, len(sf.S)),
		KeyImage: ki,
		D:        dPt,
	}
	for i, ss := range sf.S {
		sig.S[i], _ = decodeHex32(ss, "s")
	}
	ok, err := crypto.CLSAGVerify(sess.Message, sess.RingKeys, sess.RingCommitments, sess.PseudoOut, sig)
	if err != nil || !ok {
		t.Fatalf("independent CLSAGVerify failed: ok=%v err=%v", ok, err)
	}

	// A wrong nonce password in a fresh process must still consume the nonce.
	wrongSessionID := crypto.HashBytes([]byte("cli-2of3-wrong-nonce-password"))
	wrongPasswordSession := sessionFile
	wrongPasswordSession.SessionID = hex.EncodeToString(wrongSessionID[:])
	defer clearThresholdSessionFile(&wrongPasswordSession)
	wrongPasswordSessionPath := filepath.Join(dir, "session-wrong-nonce-password.json")
	if err := writeJSONFile(wrongPasswordSessionPath, wrongPasswordSession, 0o600); err != nil {
		t.Fatalf("write wrong-password session: %v", err)
	}
	var plainShareFile cliThresholdShareFile
	if err := readThresholdSecretJSON(sharePaths[1], "participant-share", &plainShareFile); err != nil {
		t.Fatalf("read signer share for wrong-password scenario: %v", err)
	}
	defer func() {
		plainShareFile.SecretShare = ""
		plainShareFile.SharedViewPriv = ""
		for i := range plainShareFile.ParticipantPubs {
			plainShareFile.ParticipantPubs[i] = ""
		}
	}()
	plainSharePath := filepath.Join(dir, "p1-plaintext-share-for-nonce-test.json")
	if err := writeJSONFile(plainSharePath, plainShareFile, 0o600); err != nil {
		t.Fatalf("write plaintext signer share for nonce test: %v", err)
	}
	wrongPasswordNonceDir := filepath.Join(dir, "nonces-wrong-password")
	wrongPasswordRound1 := filepath.Join(dir, "r1-wrong-password.json")
	if output, err := runThresholdCLIProcess(t, password,
		"wallet", "threshold", "round1", "--share", plainSharePath,
		"--session", wrongPasswordSessionPath, "--nonce-dir", wrongPasswordNonceDir,
		"--out", wrongPasswordRound1,
	); err != nil {
		t.Fatalf("round1 wrong-password scenario failed: %v\n%s", err, output)
	}
	wrongNoncePath, wrongUsedPath := nonceFilePaths(wrongPasswordNonceDir, wrongSessionID)
	if nonceBytes, err := os.ReadFile(wrongNoncePath); err != nil ||
		!strings.Contains(string(nonceBytes), cliThresholdSecretFormat) {
		t.Fatalf("wrong-password scenario nonce is not encrypted: err=%v", err)
	}
	if output, err := runThresholdCLIProcess(t, "incorrect nonce password",
		"wallet", "threshold", "round2",
		"--share", plainSharePath, "--session", wrongPasswordSessionPath,
		"--nonce-dir", wrongPasswordNonceDir, "--partial-kis", pkiCSV,
		"--round1s", r1CSV, "--decoys", decoysPath,
		"--out", filepath.Join(dir, "r2-wrong-password.json"),
	); err == nil || !strings.Contains(output, "wrong password or corrupted keystore") {
		t.Fatalf("round2 with wrong nonce password = %v, output %q; want decryption failure", err, output)
	}
	if _, err := os.Stat(wrongNoncePath); !os.IsNotExist(err) {
		t.Fatalf("wrong-password round2 left reusable nonce file: %v", err)
	}
	if _, err := os.Stat(wrongUsedPath); err != nil {
		t.Fatalf("wrong-password round2 did not persist consumed marker: %v", err)
	}
	if output, err := runThresholdCLIProcess(t, password,
		"wallet", "threshold", "round2",
		"--share", plainSharePath, "--session", wrongPasswordSessionPath,
		"--nonce-dir", wrongPasswordNonceDir, "--partial-kis", pkiCSV,
		"--round1s", r1CSV, "--decoys", decoysPath,
		"--out", filepath.Join(dir, "r2-wrong-password-replay.json"),
	); err == nil || !strings.Contains(output, "already completed") {
		t.Fatalf("round2 replay after wrong password = %v, output %q; want consumed-session rejection", err, output)
	}

	// ── 6. Negative test: session mutation between Round 1 and Round 2 ───────
	sessionID2 := crypto.HashBytes([]byte("cli-2of3-session-mutated"))
	sessionFile.SessionID = hex.EncodeToString(sessionID2[:])
	mutSessionPath := filepath.Join(dir, "session2.json")
	if err := writeJSONFile(mutSessionPath, sessionFile, 0o600); err != nil {
		t.Fatalf("write session2: %v", err)
	}
	r1Mut := filepath.Join(dir, "r1-mut.json")
	if err := runCLIArgs(t, "wallet", "threshold", "round1", "--share", sharePaths[1], "--session", mutSessionPath, "--nonce-dir", nonceDir1, "--out", r1Mut); err != nil {
		t.Fatalf("round1 session2 failed: %v", err)
	}
	// Mutate Message after Round 1.
	mutMsg := crypto.HashBytes([]byte("evil-mutated-message"))
	sessionFile.Message = hex.EncodeToString(mutMsg[:])
	if err := writeJSONFile(mutSessionPath, sessionFile, 0o600); err != nil {
		t.Fatalf("rewrite mutated session2: %v", err)
	}
	if err := runCLIArgs(t, "wallet", "threshold", "round2",
		"--share", sharePaths[1], "--session", mutSessionPath, "--nonce-dir", nonceDir1,
		"--partial-kis", pkiCSV, "--round1s", r1Mut+","+r1Path3, "--decoys", decoysPath,
		"--out", filepath.Join(dir, "r2-mut.json"),
	); err == nil {
		t.Fatal("expected round2 to reject session mutation between Round 1 and Round 2")
	}
	// Nonce must still be burned even after rejection.
	nonceFile2, usedFile2 := nonceFilePaths(nonceDir1, sessionID2)
	if _, err := os.Stat(nonceFile2); !os.IsNotExist(err) {
		t.Fatal("expected mutated-session nonce file to be deleted after failed round2")
	}
	if _, err := os.Stat(usedFile2); err != nil {
		t.Fatalf("expected .used marker after failed round2: %v", err)
	}
}

func TestCLIThresholdSessionEncryptionCommandRoundTripAndWrongPassword(t *testing.T) {
	dir := t.TempDir()
	plainPath := filepath.Join(dir, "session.json")
	encryptedPath := filepath.Join(dir, "session-encrypted.json")
	sessionFile := cliThresholdSessionFile{
		SessionID:     strings.Repeat("11", 32),
		SignerIndices: []int{1, 2},
		PseudoOut:     strings.Repeat("22", 32),
		HsScalar:      strings.Repeat("33", 32),
		InputBlind:    strings.Repeat("44", 32),
		PseudoBlind:   strings.Repeat("55", 32),
	}
	if err := writeJSONFile(plainPath, sessionFile, 0o600); err != nil {
		t.Fatalf("write plaintext session: %v", err)
	}
	const password = "correct session password"
	originalPrompt := thresholdPasswordPrompt
	t.Cleanup(func() { thresholdPasswordPrompt = originalPrompt })
	promptCount := 0
	thresholdPasswordPrompt = func(string) (string, error) {
		promptCount++
		return password, nil
	}
	if err := runCLIArgs(t, "wallet", "threshold", "encrypt-session", "--session", plainPath, "--out", encryptedPath); err != nil {
		t.Fatalf("encrypt-session: %v", err)
	}
	if promptCount != 2 {
		t.Fatalf("encrypt-session prompted %d times, want password and confirmation", promptCount)
	}
	if _, err := os.Stat(plainPath); err != nil {
		t.Fatalf("separate output unexpectedly removed source file: %v", err)
	}
	raw, err := os.ReadFile(encryptedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), cliThresholdSecretFormat) {
		t.Fatal("encrypted session format marker is missing")
	}
	for _, secret := range []string{`"hs_scalar"`, `"input_blind"`, `"pseudo_blind"`, sessionFile.HsScalar, sessionFile.InputBlind, sessionFile.PseudoBlind} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("encrypted session exposes %q", secret)
		}
	}
	info, err := os.Stat(encryptedPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("encrypted session mode = %v, err = %v; want 0600", info, err)
	}

	promptCount = 0
	loaded, err := loadThresholdSession(encryptedPath)
	if err != nil {
		t.Fatalf("load encrypted session: %v", err)
	}
	if promptCount != 1 {
		t.Fatalf("encrypted session load prompted %d times, want once", promptCount)
	}
	if hex.EncodeToString(loaded.HsScalar[:]) != sessionFile.HsScalar ||
		hex.EncodeToString(loaded.InputBlind[:]) != sessionFile.InputBlind ||
		hex.EncodeToString(loaded.PseudoBlind[:]) != sessionFile.PseudoBlind {
		t.Fatal("decrypted session secret values do not match the original")
	}
	clearThresholdSession(&loaded)

	thresholdPasswordPrompt = func(string) (string, error) {
		return "wrong session password", nil
	}
	if _, err := loadThresholdSession(encryptedPath); err == nil || !strings.Contains(err.Error(), "wrong password or corrupted keystore") {
		t.Fatalf("loadThresholdSession with wrong password error = %v", err)
	}

	thresholdPasswordPrompt = func(string) (string, error) { return password, nil }
	inPlacePath := filepath.Join(dir, "session-in-place.json")
	if err := writeJSONFile(inPlacePath, sessionFile, 0o600); err != nil {
		t.Fatalf("write in-place session: %v", err)
	}
	if err := runCLIArgs(t, "wallet", "threshold", "encrypt-session", "--session", inPlacePath, "--out", inPlacePath); err != nil {
		t.Fatalf("encrypt session in place: %v", err)
	}
	inPlaceData, err := os.ReadFile(inPlacePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(inPlaceData), cliThresholdSecretFormat) ||
		strings.Contains(string(inPlaceData), sessionFile.HsScalar) ||
		strings.Contains(string(inPlaceData), sessionFile.InputBlind) ||
		strings.Contains(string(inPlaceData), sessionFile.PseudoBlind) {
		t.Fatal("in-place encryption left private session values in the file")
	}
	inPlaceInfo, err := os.Stat(inPlacePath)
	if err != nil || inPlaceInfo.Mode().Perm() != 0o600 {
		t.Fatalf("in-place encrypted session mode = %v, err = %v; want 0600", inPlaceInfo, err)
	}
	loadedInPlace, err := loadThresholdSession(inPlacePath)
	if err != nil {
		t.Fatalf("load in-place encrypted session: %v", err)
	}
	clearThresholdSession(&loadedInPlace)
}

func TestCLIThresholdShareEncryptionWrongPasswordAndKDFLimit(t *testing.T) {
	dir := t.TempDir()
	share := cliThresholdShareFile{
		Version:        1,
		Index:          1,
		Threshold:      2,
		Total:          3,
		SecretShare:    strings.Repeat("11", 32),
		GroupSpendPub:  strings.Repeat("22", 32),
		SharedViewPriv: strings.Repeat("33", 32),
		SharedViewPub:  strings.Repeat("44", 32),
		ParticipantPubs: []string{
			strings.Repeat("55", 32),
			strings.Repeat("66", 32),
			strings.Repeat("77", 32),
		},
		Network: byte(crypto.TestnetByte),
		Address: "threshold-test-address",
	}
	path := filepath.Join(dir, "share.json")
	const correctPassword = "correct threshold password"
	if err := writeThresholdSecretFile(path, "participant-share", share, correctPassword); err != nil {
		t.Fatalf("write encrypted share: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), share.SecretShare) || !strings.Contains(string(raw), cliThresholdSecretFormat) {
		t.Fatal("encrypted share exposed its private scalar or lacked the encrypted format marker")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("encrypted share mode = %v, err = %v; want 0600", info, err)
	}

	originalPrompt := thresholdPasswordPrompt
	t.Cleanup(func() { thresholdPasswordPrompt = originalPrompt })
	thresholdPasswordPrompt = func(string) (string, error) { return "wrong threshold password", nil }
	if _, err := loadThresholdShare(path); err == nil || !strings.Contains(err.Error(), "wrong password or corrupted keystore") {
		t.Fatalf("loadThresholdShare with wrong password error = %v", err)
	}
	thresholdPasswordPrompt = func(string) (string, error) { return correctPassword, nil }
	loaded, err := loadThresholdShare(path)
	if err != nil {
		t.Fatalf("load encrypted share: %v", err)
	}
	if hex.EncodeToString(loaded.SecretShare[:]) != share.SecretShare {
		t.Fatal("decrypted share does not match the original")
	}
	var envelope cliThresholdSecretEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.Keystore.Crypto.KDFParams.Iter = 1_000_001
	tampered, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if err := decodeThresholdSecret(tampered, "participant-share", correctPassword, &cliThresholdShareFile{}); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("decode with excessive PBKDF2 iterations error = %v", err)
	}
}
