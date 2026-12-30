package main

import "testing"

func TestParseSlashCheckpointRequestIsOptInAndStrict(t *testing.T) {
	if r, err := parseSlashCheckpointRequest("", ""); err != nil || r.activation != 0 {
		t.Fatal("export must be disabled by default", err)
	}
	if r, err := parseSlashCheckpointRequest("5495000", "/x/new"); err != nil || r.activation != 5_495_000 {
		t.Fatal(err)
	}
	for _, bad := range [][2]string{{"5495000", ""}, {"", "/x"}, {"5495001", "/x"}, {"0", "/x"}, {"abc", "/x"}} {
		if _, err := parseSlashCheckpointRequest(bad[0], bad[1]); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}
