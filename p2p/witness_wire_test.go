package p2p

import (
	"encoding/json"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

type witnessHeaderProvider struct{ header core.BlockHeader }

func (p witnessHeaderProvider) HeadersFrom([]crypto.Hash32, int) []core.BlockHeader {
	return []core.BlockHeader{p.header}
}

func TestWitnessHeaderSyncPreservesCommitment(t *testing.T) {
	priv, pub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	header := core.BlockHeader{Version: core.WitnessHeaderVersion, Height: 100,
		WitnessRoot: core.WitnessRootV1(nil), MerkleRoot: core.MerkleRoot(nil),
		ValidatorPub: pub, Timestamp: 100}
	if err := header.Sign(priv); err != nil {
		t.Fatal(err)
	}
	host := newHeaderRequestTestHost()
	host.SetHeaderProvider(witnessHeaderProvider{header})
	peer, client := newHeaderRequestTestPeer(t)
	done := make(chan error, 1)
	go func() { done <- host.handleGetHeaders(peer, GetHeadersMsg{Limit: 1}) }()
	kind, payload := readHeaderTestMessage(t, client)
	if kind != MsgHeaders {
		t.Fatalf("unexpected message %v", kind)
	}
	var headers HeadersMsg
	if err := json.Unmarshal(payload, &headers); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(headers.Headers) != 1 {
		t.Fatal("missing versioned sync header")
	}
	got := msgToBlock(SerializedBlock{Header: headers.Headers[0]})
	if got.Hash() != header.Hash() || got.Header.Version != header.Version || got.Header.WitnessRoot != header.WitnessRoot {
		t.Fatal("header sync discarded the witness commitment")
	}
	if !got.Header.VerifySignature() {
		t.Fatal("header sync invalidated the signature")
	}
}

func TestWitnessBlockWireRoundTrip(t *testing.T) {
	priv, pub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	b := &core.Block{Header: core.BlockHeader{
		Version: core.WitnessHeaderVersion, Height: 100,
		WitnessRoot: core.WitnessRootV1(nil), MerkleRoot: core.MerkleRoot(nil),
		ValidatorPub: pub, Timestamp: 100,
	}}
	if err := b.Header.Sign(priv); err != nil {
		t.Fatal(err)
	}
	wire := blockToMsg(b)
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	var decoded SerializedBlock
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	got := msgToBlock(decoded)
	if got.Hash() != b.Hash() || got.Header.Version != b.Header.Version || got.Header.WitnessRoot != b.Header.WitnessRoot {
		t.Fatal("block wire conversion lost witness header fields")
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("wire conversion invalidated signed witness block: %v", err)
	}
	decoded.Header.WitnessRoot[0] ^= 1
	if msgToBlock(decoded).Header.VerifySignature() {
		t.Fatal("wire witness root was not part of signed block identity")
	}
}
