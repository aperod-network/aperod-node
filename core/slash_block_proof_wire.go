package core

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/aperod/aperod/crypto"
)

const (
	// SlashBlockProofVersion describes the evidence encoding only, not an
	// activated transaction or a change to historical block signature rules.
	SlashBlockProofVersion byte = 1
	// SlashBlockProofSize bounds the version and two complete fixed-size headers.
	SlashBlockProofSize = 1 + 2*232
)

// This layout deliberately contains no slices, lengths or optional fields.
// Timestamp remains int64 so signed historical values round-trip exactly.
type slashBlockHeaderWire struct {
	Version      uint32
	WitnessRoot  crypto.Hash32
	Height       uint64
	PrevHash     crypto.Hash32
	MerkleRoot   crypto.Hash32
	Timestamp    int64
	Round        uint32
	ValidatorPub [32]byte
	OraclePrice  uint64
	BaseFee      uint64
	Signature    [64]byte
}

func slashHeaderToWire(h BlockHeader) slashBlockHeaderWire {
	w := slashBlockHeaderWire{
		Version: h.Version, WitnessRoot: h.WitnessRoot, Height: h.Height,
		PrevHash: h.PrevHash, MerkleRoot: h.MerkleRoot, Timestamp: h.Timestamp,
		Round: h.Round, OraclePrice: h.OraclePrice, BaseFee: h.BaseFee,
	}
	copy(w.ValidatorPub[:], h.ValidatorPub)
	copy(w.Signature[:], h.Signature)
	return w
}

func (w slashBlockHeaderWire) header() BlockHeader {
	return BlockHeader{
		Version: w.Version, WitnessRoot: w.WitnessRoot, Height: w.Height,
		PrevHash: w.PrevHash, MerkleRoot: w.MerkleRoot, Timestamp: w.Timestamp,
		Round: w.Round, OraclePrice: w.OraclePrice, BaseFee: w.BaseFee,
		ValidatorPub: append(crypto.ValidatorPubKey(nil), w.ValidatorPub[:]...),
		Signature:    append([]byte(nil), w.Signature[:]...),
	}
}

// MarshalBinary sorts headers by block hash to produce one bounded encoding.
// Encoding is not authentication and has no canonical chain or monetary effects.
func (p SlashBlockProof) MarshalBinary() ([]byte, error) {
	if err := p.checkShape(); err != nil {
		return nil, err
	}
	firstHash, secondHash := p.First.Hash(), p.Second.Hash()
	if bytes.Compare(firstHash[:], secondHash[:]) > 0 {
		p.First, p.Second = p.Second, p.First
	}
	var out bytes.Buffer
	out.Grow(SlashBlockProofSize)
	out.WriteByte(SlashBlockProofVersion)
	for _, header := range []BlockHeader{p.First, p.Second} {
		if err := binary.Write(&out, binary.BigEndian, slashHeaderToWire(header)); err != nil {
			return nil, fmt.Errorf("encode slash block header: %w", err)
		}
	}
	return out.Bytes(), nil
}

// DecodeSlashBlockProof accepts only the exact canonical fixed-size encoding.
// It never accepts trailing fields, truncated signatures or reversed headers.
func DecodeSlashBlockProof(raw []byte) (SlashBlockProof, error) {
	if len(raw) != SlashBlockProofSize || raw[0] != SlashBlockProofVersion {
		return SlashBlockProof{}, fmt.Errorf("slash block proof: unsupported size/version")
	}
	reader := bytes.NewReader(raw[1:])
	var headers [2]slashBlockHeaderWire
	for i := range headers {
		if err := binary.Read(reader, binary.BigEndian, &headers[i]); err != nil {
			return SlashBlockProof{}, fmt.Errorf("decode slash block header: %w", err)
		}
	}
	p := SlashBlockProof{First: headers[0].header(), Second: headers[1].header()}
	if err := p.checkShape(); err != nil {
		return SlashBlockProof{}, err
	}
	firstHash, secondHash := p.First.Hash(), p.Second.Hash()
	if bytes.Compare(firstHash[:], secondHash[:]) >= 0 {
		return SlashBlockProof{}, fmt.Errorf("slash block proof: noncanonical header order")
	}
	return p, nil
}
