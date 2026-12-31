package store

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

func TestSlashCheckpointUint64FromInt64RejectsNegative(t *testing.T) {
	if _, err := slashCheckpointUint64FromInt64(-1); err == nil {
		t.Fatal("negative byte count was accepted")
	}
	for _, test := range []struct {
		value int64
		want  uint64
	}{
		{value: 0, want: 0},
		{value: 1, want: 1},
		{value: 1 << 20, want: 1 << 20},
	} {
		got, err := slashCheckpointUint64FromInt64(test.value)
		if err != nil || got != test.want {
			t.Fatalf("checked conversion of %d = %d, %v; want %d",
				test.value, got, err, test.want)
		}
	}
}

func slashArchiveFixture(t *testing.T) (
	core.SlashStateCheckpoint,
	[]crypto.ValidatorPubKey,
	[]SlashStateCheckpointPayload,
	[][]byte,
) {
	t.Helper()
	private := make([]crypto.ValidatorPrivKey, 4)
	public := make([]crypto.ValidatorPubKey, 4)
	for i := range private {
		var err error
		private[i], public[i], err = crypto.GenerateValidatorKey()
		if err != nil {
			t.Fatal(err)
		}
	}
	order := []int{0, 1, 2, 3}
	sort.Slice(order, func(i, j int) bool {
		return bytes.Compare(public[order[i]], public[order[j]]) < 0
	})
	sortedPrivate := make([]crypto.ValidatorPrivKey, len(private))
	sortedPublic := make([]crypto.ValidatorPubKey, len(public))
	for i, source := range order {
		sortedPrivate[i], sortedPublic[i] = private[source], public[source]
	}

	names := core.SlashStateCheckpointSections()
	payloads := make([]SlashStateCheckpointPayload, 0, len(names))
	payloadBytes := make([][]byte, 0, len(names))
	sections := make([]core.SlashStateSection, 0, len(names))
	for _, name := range names {
		data := []byte("complete serialized state: " + name)
		digest, err := core.SlashStateSectionDigest(name, data)
		if err != nil {
			t.Fatal(err)
		}
		sections = append(sections, core.SlashStateSection{Name: name, Digest: digest})
		payloads = append(payloads, SlashStateCheckpointPayload{
			Name: name, Size: uint64(len(data)), Reader: bytes.NewReader(data),
		})
		payloadBytes = append(payloadBytes, data)
	}
	root, err := core.ComputeSlashStateRoot(sections)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := core.SlashStateCheckpoint{
		Version: core.SlashStateCheckpointVersion, Genesis: crypto.HashStr("archive-test-genesis"),
		ActivationHeight: 101, Height: 100,
		BlockHash: crypto.HashStr("archive-test-parent"), StateRoot: root,
		Sections: sections,
	}
	message, err := core.SlashStateCheckpointMessage(checkpoint, sortedPublic, 666_667)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		signature, err := sortedPrivate[i].Sign(message)
		if err != nil {
			t.Fatal(err)
		}
		checkpoint.Attestations = append(checkpoint.Attestations, core.SlashStateAttestation{
			Validator: append(crypto.ValidatorPubKey(nil), sortedPublic[i]...),
			Signature: signature,
		})
	}
	return checkpoint, sortedPublic, payloads, payloadBytes
}

func TestSlashStateCheckpointArchiveRoundTripAndTamperDetection(t *testing.T) {
	checkpoint, committee, payloads, want := slashArchiveFixture(t)
	path := filepath.Join(t.TempDir(), "anchor-100")
	if err := saveSlashStateCheckpointArchive(
		func(string) (uint64, error) { return 1 << 40, nil },
		context.Background(), path, checkpoint, checkpoint.Genesis,
		checkpoint.ActivationHeight, checkpoint.BlockHash, committee, 666_667, payloads,
	); err != nil {
		t.Fatalf("save archive: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Fatalf("archive directory permissions = %04o", got)
	}

	archive, err := OpenSlashStateCheckpointArchive(
		path, checkpoint.Genesis, checkpoint.ActivationHeight,
		checkpoint.BlockHash, committee, 666_667,
	)
	if err != nil {
		t.Fatalf("open archive: %v", err)
	}
	for i, name := range core.SlashStateCheckpointSections() {
		readerAt, size, err := archive.Section(name)
		if err != nil {
			t.Fatal(err)
		}
		if size != int64(len(want[i])) {
			t.Fatalf("section %q size = %d, want %d", name, size, len(want[i]))
		}
		got, err := io.ReadAll(io.NewSectionReader(readerAt, 0, size))
		if err != nil || !bytes.Equal(got, want[i]) {
			t.Fatalf("section %q content mismatch: err=%v", name, err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}

	tamperedPath := filepath.Join(path, "utxo-state.bin")
	if err := os.WriteFile(tamperedPath, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSlashStateCheckpointArchive(
		path, checkpoint.Genesis, checkpoint.ActivationHeight,
		checkpoint.BlockHash, committee, 666_667,
	); err == nil {
		t.Fatal("archive with tampered state section was accepted")
	}
}

func TestSlashStateCheckpointArchiveRejectsInvalidInputWithoutLeavingDirectory(t *testing.T) {
	checkpoint, committee, payloads, _ := slashArchiveFixture(t)
	payloads[0].Reader = bytes.NewReader([]byte("wrong state"))
	path := filepath.Join(t.TempDir(), "incomplete")
	err := saveSlashStateCheckpointArchive(
		func(string) (uint64, error) { return 1 << 40, nil },
		context.Background(), path, checkpoint, checkpoint.Genesis,
		checkpoint.ActivationHeight, checkpoint.BlockHash, committee, 666_667, payloads,
	)
	if err == nil {
		t.Fatal("archive with payload that differs from signed checkpoint was accepted")
	}
	if _, statErr := os.Lstat(path); !os.IsNotExist(statErr) {
		t.Fatalf("incomplete archive remains after failed write: stat err=%v", statErr)
	}
}

func TestSlashStateCheckpointArchiveRejectsSymlinkedArchiveAndSection(t *testing.T) {
	checkpoint, committee, payloads, _ := slashArchiveFixture(t)
	path := filepath.Join(t.TempDir(), "anchor-100")
	if err := saveSlashStateCheckpointArchive(
		func(string) (uint64, error) { return 1 << 40, nil },
		context.Background(), path, checkpoint, checkpoint.Genesis,
		checkpoint.ActivationHeight, checkpoint.BlockHash, committee, 666_667, payloads,
	); err != nil {
		t.Fatalf("save archive: %v", err)
	}

	linkPath := filepath.Join(filepath.Dir(path), "archive-link")
	if err := os.Symlink(path, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSlashStateCheckpointArchive(
		linkPath, checkpoint.Genesis, checkpoint.ActivationHeight,
		checkpoint.BlockHash, committee, 666_667,
	); err == nil {
		t.Fatal("symlinked archive directory was accepted")
	}

	outsideDir := t.TempDir()
	outsidePath := filepath.Join(outsideDir, "outside.bin")
	if err := os.WriteFile(outsidePath, []byte("outside archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	sectionPath := filepath.Join(path, core.SlashStateCheckpointSections()[0]+".bin")
	if err := os.Remove(sectionPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsidePath, sectionPath); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSlashStateCheckpointArchive(
		path, checkpoint.Genesis, checkpoint.ActivationHeight,
		checkpoint.BlockHash, committee, 666_667,
	); err == nil {
		t.Fatal("symlinked state section was accepted")
	}
}

func TestSlashStateCheckpointReplayOpenerOwnsArchiveAndChecksRestoredRoot(t *testing.T) {
	checkpoint, committee, payloads, _ := slashArchiveFixture(t)
	path := filepath.Join(t.TempDir(), "anchor-100")
	freeBytes := func(string) (uint64, error) { return 1 << 40, nil }
	if err := saveSlashStateCheckpointArchive(
		freeBytes, context.Background(), path, checkpoint, checkpoint.Genesis,
		checkpoint.ActivationHeight, checkpoint.BlockHash, committee, 666_667, payloads,
	); err != nil {
		t.Fatal(err)
	}

	var restoredArchive *SlashStateCheckpointArchive
	opener := NewSlashStateCheckpointReplayOpener(
		path, checkpoint.Genesis, checkpoint.ActivationHeight, committee, 666_667,
		func(archive *SlashStateCheckpointArchive) (SlashReplaySession, error) {
			restoredArchive = archive
			return &testSlashReplaySession{
				height: checkpoint.Height, hash: checkpoint.BlockHash,
				rootOverride: checkpoint.StateRoot,
			}, nil
		},
	)
	session, err := opener(checkpoint)
	if err != nil {
		t.Fatalf("open replay session: %v", err)
	}
	if _, _, err := restoredArchive.Section("utxo-state"); err != nil {
		t.Fatalf("verified archive closed before replay completed: %v", err)
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := restoredArchive.Section("utxo-state"); err == nil {
		t.Fatal("archive remained open after replay session close")
	}

	wrongRoot := crypto.HashStr("incorrect-restored-root")
	var failedArchive *SlashStateCheckpointArchive
	wrongRootOpener := NewSlashStateCheckpointReplayOpener(
		path, checkpoint.Genesis, checkpoint.ActivationHeight, committee, 666_667,
		func(archive *SlashStateCheckpointArchive) (SlashReplaySession, error) {
			failedArchive = archive
			return &testSlashReplaySession{
				height: checkpoint.Height, hash: checkpoint.BlockHash,
				rootOverride: wrongRoot,
			}, nil
		},
	)
	if _, err := wrongRootOpener(checkpoint); err == nil {
		t.Fatal("restored state with a different complete root was accepted")
	}
	if _, _, err := failedArchive.Section("utxo-state"); err == nil {
		t.Fatal("archive remained open after failed restore validation")
	}
}

func TestCanonicalSlashCheckpointArchiveMustStayOutsideLiveDatabase(t *testing.T) {
	root := t.TempDir()
	dbPath := filepath.Join(root, "chain.db")
	db, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSlashProofDB(t, db)
	checkpoint, committee, payloads, _ := slashArchiveFixture(t)
	destination := filepath.Join(dbPath, "checkpoint-archive")
	err = db.SaveCanonicalSlashStateCheckpointArchive(
		context.Background(), destination, checkpoint, checkpoint.Genesis,
		checkpoint.ActivationHeight, committee, 666_667, payloads,
	)
	if err == nil {
		t.Fatal("checkpoint archive inside the live database was accepted")
	}
	if _, statErr := os.Lstat(destination); !os.IsNotExist(statErr) {
		t.Fatalf("unsafe archive destination was created: %v", statErr)
	}
}
