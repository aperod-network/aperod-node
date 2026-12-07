package core

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func TestSlashBlockProofWireCanonicalRoundTrip(t *testing.T) {
	private, p, c := slashBlockFixture(t)
	for _, witness := range []bool{false, true} {
		if witness {
			for _, h := range []*BlockHeader{&p.First, &p.Second} {
				h.Version = WitnessHeaderVersion
				h.WitnessRoot = WitnessRootV1(nil)
				if err := h.Sign(private); err != nil {
					t.Fatal(err)
				}
			}
			c.CanonicalHash = p.First.Hash()
			c.InclusionParentHash = c.CanonicalHash
		}
		raw, err := p.MarshalBinary()
		if err != nil || len(raw) != SlashBlockProofSize {
			t.Fatalf("wrong fixed-size wire contract: len=%d err=%v", len(raw), err)
		}
		decoded, err := DecodeSlashBlockProof(raw)
		if err != nil {
			t.Fatal(err)
		}
		verified, err := VerifySlashBlockProof(decoded, c)
		if err != nil {
			t.Fatal(err)
		}
		reencoded, err := decoded.MarshalBinary()
		if err != nil || !bytes.Equal(raw, reencoded) {
			t.Fatalf("wire bytes did not round-trip: %v", err)
		}
		swapped, err := (SlashBlockProof{First: p.Second, Second: p.First}).MarshalBinary()
		if err != nil || !bytes.Equal(raw, swapped) {
			t.Fatalf("swapping pair changed content address: %v", err)
		}
		raw[100] ^= 1
		if !reflect.DeepEqual(decoded, verified.Evidence()) {
			t.Fatal("decoded proof aliases input wire buffer")
		}
	}
}

func TestSlashBlockProofWireRejectsEveryMutationAndWrongLength(t *testing.T) {
	_, p, c := slashBlockFixture(t)
	raw, err := p.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	for offset := range raw {
		mutated := append([]byte(nil), raw...)
		mutated[offset] ^= 1
		decoded, err := DecodeSlashBlockProof(mutated)
		if err == nil {
			if result, err := VerifySlashBlockProof(decoded, c); err == nil ||
				result.EventID() != (crypto.Hash32{}) {
				t.Fatalf("mutated byte %d authorized evidence", offset)
			}
		}
	}
	for length := 0; length < len(raw); length++ {
		if _, err := DecodeSlashBlockProof(raw[:length]); err == nil {
			t.Fatalf("accepted truncated proof at %d bytes", length)
		}
	}
	if _, err := DecodeSlashBlockProof(append(raw, 0)); err == nil {
		t.Fatal("accepted trailing data")
	}
	reversed := append([]byte(nil), raw...)
	copy(reversed[1:233], raw[233:])
	copy(reversed[233:], raw[1:233])
	if _, err := DecodeSlashBlockProof(reversed); err == nil {
		t.Fatal("accepted reversed noncanonical pair")
	}
}
