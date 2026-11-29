package store

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

func proposalReservationFixture(t *testing.T) (crypto.Hash32, core.BlockHeader, crypto.ValidatorPubKey) {
	t.Helper()
	_, public, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	return crypto.HashStr("proposal-fence-chain"), core.BlockHeader{
		Height: 7, Round: 7, Timestamp: 10, ValidatorPub: public,
		PrevHash: crypto.HashStr("proposal-parent"), MerkleRoot: core.MerkleRoot(nil),
	}, public
}

func TestLocalProposalReservationSurvivesRealReopen(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	genesis, header, authority := proposalReservationFixture(t)
	if err := db.ReserveLocalProposal(genesis, header, authority); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := db.ReserveLocalProposal(genesis, header, authority); err != nil {
		t.Fatalf("exact retry rejected: %v", err)
	}
	for _, field := range []string{"timestamp", "round", "parent", "merkle", "witness", "version", "oracle", "fee"} {
		changed := header
		switch field {
		case "timestamp":
			changed.Timestamp++
		case "round":
			changed.Round++
		case "parent":
			changed.PrevHash[0] ^= 1
		case "merkle":
			changed.MerkleRoot[0] ^= 1
		case "witness":
			changed.Version = core.WitnessHeaderVersion
			changed.WitnessRoot = core.WitnessRootV1(nil)
		case "version":
			changed.Version = 2
		case "oracle":
			changed.OraclePrice++
		case "fee":
			changed.BaseFee++
		}
		if err := db.ReserveLocalProposal(genesis, changed, authority); err == nil {
			t.Fatalf("conflicting %s accepted", field)
		}
	}
	if err := db.ReserveLocalProposal(crypto.HashStr("other-chain"), header, authority); err == nil {
		t.Fatal("chain replacement accepted")
	}
	_, rotated, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ReserveLocalProposal(genesis, header, rotated); err == nil {
		t.Fatal("authority replacement at reserved height accepted")
	}
	header.Height--
	if err := db.ReserveLocalProposal(genesis, header, authority); err == nil {
		t.Fatal("height regression accepted")
	}
	header.Height += 2
	if err := db.ReserveLocalProposal(genesis, header, authority); err != nil {
		t.Fatalf("next height rejected: %v", err)
	}
}

func TestLocalProposalReservationSerializesConflictingWriters(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	genesis, header, authority := proposalReservationFixture(t)
	var wg sync.WaitGroup
	var succeeded atomic.Int32
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			candidate := header
			candidate.Timestamp += int64(i)
			if db.ReserveLocalProposal(genesis, candidate, authority) == nil {
				succeeded.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if succeeded.Load() != 1 {
		t.Fatalf("accepted %d distinct proposals", succeeded.Load())
	}
}

func TestLocalProposalReservationRejectsCorruptStateAndStorageFailures(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	genesis, header, authority := proposalReservationFixture(t)
	valid := LocalProposalReservation{Genesis: genesis, Height: header.Height, BlockHash: header.Hash()}
	copy(valid.Validator[:], header.ValidatorPub)
	copy(valid.Authority[:], authority)
	raw, err := valid.encode()
	if err != nil {
		t.Fatal(err)
	}
	mutations := [][]byte{nil, raw[:len(raw)-1], append(append([]byte{}, raw...), 0),
		append([]byte{2}, raw[1:]...)}
	wrongIdentity := append([]byte{}, raw...)
	_, other, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	copy(wrongIdentity[41:73], other)
	mutations = append(mutations, wrongIdentity)
	for _, corrupt := range mutations {
		// Empty-but-present is corruption, not an absent reservation.
		if corrupt == nil {
			corrupt = []byte{}
		}
		if err := db.putSync(localProposalKey(authority), corrupt); err != nil {
			t.Fatal(err)
		}
		if err := db.ReserveLocalProposal(genesis, header, authority); err == nil {
			t.Fatal("corrupt fence was overwritten")
		}
		got, err := db.get(localProposalKey(authority))
		if err != nil || !bytes.Equal(got, corrupt) {
			t.Fatal("failed check changed corrupt evidence", err)
		}
	}
	if err := db.del(localProposalKey(authority)); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.ReserveLocalProposal(genesis, header, authority); err == nil {
		t.Fatal("closed store allowed signing")
	}
	readOnly, err := OpenReadOnly(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = readOnly.Close() }()
	if err := readOnly.ReserveLocalProposal(genesis, header, authority); err == nil {
		t.Fatal("failed fsync/write allowed signing")
	}
}

func TestLocalProposalReservationAbruptProcessExit(t *testing.T) {
	const helper = "APEROD_PROPOSAL_FENCE_TEST_DIRECTORY"
	if directory := os.Getenv(helper); directory != "" {
		genesis, header, authority := proposalReservationFixture(t)
		raw, err := json.Marshal(struct {
			Genesis   crypto.Hash32
			Header    core.BlockHeader
			Authority crypto.ValidatorPubKey
		}{genesis, header, authority})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, "fixture.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		db, err := Open(filepath.Join(directory, "db"))
		if err != nil {
			t.Fatal(err)
		}
		if err := db.ReserveLocalProposal(genesis, header, authority); err != nil {
			t.Fatal(err)
		}
		// Deliberately do NOT close LevelDB or run test cleanups. The parent
		// must recover the fsynced reservation from its WAL in a new process.
		os.Exit(0)
	}
	directory := t.TempDir()
	child := exec.Command(os.Args[0], "-test.run=^TestLocalProposalReservationAbruptProcessExit$")
	child.Env = append(os.Environ(), helper+"="+directory)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated signing-fence writer: %v: %s", err, output)
	}
	raw, err := os.ReadFile(filepath.Join(directory, "fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Genesis   crypto.Hash32
		Header    core.BlockHeader
		Authority crypto.ValidatorPubKey
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	db, err := Open(filepath.Join(directory, "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	record, err := db.LoadLocalProposal(fixture.Header.ValidatorPub)
	if err != nil || record == nil || record.BlockHash != fixture.Header.Hash() {
		t.Fatal("reservation lost without a graceful DB close", err)
	}
	fixture.Header.Timestamp++
	if err := db.ReserveLocalProposal(fixture.Genesis, fixture.Header, fixture.Authority); err == nil {
		t.Fatal("new process signed over the pre-exit reservation")
	}
}

func TestLocalProposalReservationInvalidInputsNeverCreateFence(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	genesis, header, authority := proposalReservationFixture(t)
	for _, name := range []string{"genesis", "height", "parent", "signature", "identity", "authority"} {
		g, h, signer := genesis, header, authority
		switch name {
		case "genesis":
			g = crypto.Hash32{}
		case "height":
			h.Height = 0
		case "parent":
			h.PrevHash = crypto.Hash32{}
		case "signature":
			h.Signature = make([]byte, 64)
		case "identity":
			h.ValidatorPub = make([]byte, 32)
		case "authority":
			signer = make([]byte, 32)
		}
		if err := db.ReserveLocalProposal(g, h, signer); err == nil {
			t.Fatalf("invalid %s accepted", name)
		}
	}
	record, err := db.LoadLocalProposal(header.ValidatorPub)
	if err != nil || record != nil {
		t.Fatal("invalid request consumed a signing slot", err)
	}
}
