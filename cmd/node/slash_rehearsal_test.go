package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSlashRehearsalReportUsesRootedPrivateFile(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Errorf("close report root: %v", err)
		}
	})

	want := []byte(`{"step":"capture"}`)
	if err := writeSlashRehearsalReport(root, want); err != nil {
		t.Fatalf("write report: %v", err)
	}
	got, err := root.ReadFile("report.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("report = %q, want %q", got, want)
	}
	info, err := root.Stat("report.json")
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("report permissions = %04o, want 0600", got)
	}
}

func TestSlashRehearsalReportRejectsSymlinkOutsideRoot(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "report.json")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Errorf("close report root: %v", err)
		}
	}()

	if err := writeSlashRehearsalReport(root, []byte("attacker-controlled")); err == nil {
		t.Fatal("report writer followed a symlink outside the rehearsal root")
	}
	got, err := os.ReadFile(outside)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "unchanged" {
		t.Fatalf("outside target changed to %q", got)
	}
}

func TestSlashRehearsalTargetRequiresNonOverflowingSuccessor(t *testing.T) {
	tests := []struct {
		name         string
		exportHeight uint64
		target       uint64
		want         bool
	}{
		{name: "at least two blocks after export", exportHeight: 100, target: 102, want: true},
		{name: "one block after export", exportHeight: 100, target: 101},
		{name: "max height cannot advance", exportHeight: ^uint64(0), target: 0},
		{name: "last representable target is not above successor", exportHeight: ^uint64(0) - 1, target: ^uint64(0)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := slashRehearsalTargetValid(test.exportHeight, test.target); got != test.want {
				t.Fatalf("slashRehearsalTargetValid(%d, %d) = %t, want %t",
					test.exportHeight, test.target, got, test.want)
			}
		})
	}
}
