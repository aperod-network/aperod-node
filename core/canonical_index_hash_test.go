package core

import (
	"testing"

	"github.com/aperod/aperod/crypto"
)

func TestMatchesCanonicalIndexHashForLegacySignedHeader(t *testing.T) {
	private, public, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatalf("generate validator key: %v", err)
	}
	header := BlockHeader{
		Height:       1,
		PrevHash:     crypto.HashStr("canonical parent"),
		MerkleRoot:   MerkleRoot(nil),
		Timestamp:    1_000_000_001,
		ValidatorPub: public,
		OraclePrice:  42,
		BaseFee:      50,
	}
	indexedHash := HistoricalHeaderHash(header, true, false)
	if indexedHash == header.Hash() {
		t.Fatal("fixture did not distinguish the legacy ID from the current header hash")
	}
	header.Signature, err = private.Sign(indexedHash)
	if err != nil {
		t.Fatalf("sign historical canonical ID: %v", err)
	}
	if !header.MatchesCanonicalIndexHash(indexedHash, public) {
		t.Fatal("valid historical canonical ID was rejected")
	}
	_, wrongAuthority, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatalf("generate wrong authority: %v", err)
	}
	if header.MatchesCanonicalIndexHash(indexedHash, wrongAuthority) {
		t.Fatal("historical canonical ID accepted under the wrong authority")
	}
}

func TestMatchesCanonicalIndexHashRejectsLegacyFallbackForVersionedHeader(t *testing.T) {
	private, public, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatalf("generate validator key: %v", err)
	}
	header := BlockHeader{
		Version:      1,
		Height:       1,
		PrevHash:     crypto.HashStr("canonical parent"),
		MerkleRoot:   MerkleRoot(nil),
		Timestamp:    1_000_000_001,
		ValidatorPub: public,
		OraclePrice:  42,
		BaseFee:      50,
	}
	legacyHash := HistoricalHeaderHash(header, false, false)
	header.Signature, err = private.Sign(legacyHash)
	if err != nil {
		t.Fatalf("sign historical hash: %v", err)
	}
	if header.MatchesCanonicalIndexHash(legacyHash, public) {
		t.Fatal("versioned header accepted a legacy index hash")
	}
}

func TestCanonicalParentHashCandidatesIncludeLegacyAndCurrentEncodings(t *testing.T) {
	header := BlockHeader{
		Height:      818830,
		MerkleRoot:  MerkleRoot(nil),
		Timestamp:   1_000_000_000,
		OraclePrice: 0,
		BaseFee:     0,
	}
	candidates := CanonicalParentHashCandidates(header)
	if candidates[0] != header.Hash() {
		t.Fatal("current parent hash is missing")
	}
	if candidates[0] == candidates[1] {
		t.Fatal("fixture must distinguish the current hash from the old height-index encoding")
	}
	historical := HistoricalHeaderHashCandidates(header)
	for i, candidate := range historical {
		if candidates[i+1] != candidate {
			t.Fatalf("historical parent candidate %d = %x, want %x", i, candidates[i+1], candidate)
		}
	}

	header.Version = 1
	versioned := CanonicalParentHashCandidates(header)
	for i, candidate := range versioned {
		if candidate != header.Hash() {
			t.Fatalf("versioned parent candidate %d included an unversioned hash", i)
		}
	}
}
