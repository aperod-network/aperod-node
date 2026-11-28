package core

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"

	"github.com/aperod/aperod/crypto"
)

// WitnessHeaderVersion is a future, activation-gated block header format.
// Transaction IDs remain unchanged: signatures cannot commit to themselves.
const WitnessHeaderVersion uint32 = 1

// witnessEncoder streams the v1 canonical binary encoding into SHA-256.
// Integers and collection lengths are unsigned little-endian; optional
// objects have a one-byte presence tag. Nil and empty collections are equal,
// but nil proof objects and present zero-valued proofs are distinct.
// Do not change this encoding in place: a new format needs a new version.
type witnessEncoder struct{ h hash.Hash }

func (w witnessEncoder) raw(b []byte) { _, _ = w.h.Write(b) }
func (w witnessEncoder) u8(v byte)    { w.raw([]byte{v}) }
func (w witnessEncoder) u64(v uint64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	w.raw(b[:])
}
func (w witnessEncoder) count(n int) {
	if n < 0 {
		panic("negative witness collection length")
	}
	w.u64(uint64(n))
}
func (w witnessEncoder) bytes(b []byte) {
	w.count(len(b))
	w.raw(b)
}
func (w witnessEncoder) present(ok bool) bool {
	if ok {
		w.u8(1)
	} else {
		w.u8(0)
	}
	return ok
}
func (w witnessEncoder) scalars(ss [][32]byte) {
	w.count(len(ss))
	for _, s := range ss {
		w.raw(s[:])
	}
}
func (w witnessEncoder) rangeProof(p *crypto.RangeProof) {
	if !w.present(p != nil) {
		return
	}
	w.u8(p.Bits)
	for _, b := range [][32]byte{p.V, p.A, p.S, p.T1, p.T2, p.Taux, p.Mu, p.Tx} {
		w.raw(b[:])
	}
	for _, b := range p.Ls {
		w.raw(b[:])
	}
	for _, b := range p.Rs {
		w.raw(b[:])
	}
	w.raw(p.AFin[:])
	w.raw(p.BFin[:])
	w.raw(p.ValueCommit[:])
}

// WitnessHashV1 commits to every transaction field, including all signature,
// range-proof, encrypted-amount proof and AVM authorization bytes. This is not
// Transaction.Hash, a transaction signing message, or a validity check.
func (tx *Transaction) WitnessHashV1() crypto.Hash32 {
	w := witnessEncoder{sha256.New()}
	w.raw([]byte("aperod/tx-witness/v1"))
	w.u8(byte(tx.Version))
	w.count(len(tx.Inputs))
	for _, in := range tx.Inputs {
		w.raw(in.KeyImage[:])
		w.count(len(in.Ring))
		for _, p := range in.Ring {
			w.raw(p[:])
		}
		w.raw(in.AmountCommit[:])
		w.count(len(in.RingCommitments))
		for _, c := range in.RingCommitments {
			w.raw(c[:])
		}
		w.raw(in.PseudoOut[:])
		w.u8(in.RealIndex)
	}
	w.count(len(tx.Outputs))
	for _, out := range tx.Outputs {
		w.raw(out.OneTimePub[:])
		w.raw(out.TxPubKey[:])
		w.raw(out.AmountCommit[:])
		w.raw(out.EncAmount[:])
		if w.present(out.AmountBinding != nil) {
			for _, chunk := range out.AmountBinding.Chunks {
				w.raw(chunk.Commitment[:])
				w.raw(chunk.R[:])
				w.raw(chunk.E[:])
				w.rangeProof(chunk.RangeProof)
				p := chunk.LinkProof
				for _, b := range [][32]byte{p.TCommit, p.TCipher, p.TRandom, p.ZBlind, p.ZValue, p.ZRandom} {
					w.raw(b[:])
				}
			}
		}
	}
	w.u64(tx.Fee)
	w.raw(tx.FeeCommit[:])
	w.count(len(tx.RangeProofs))
	for _, p := range tx.RangeProofs {
		w.rangeProof(p)
	}
	w.count(len(tx.Signatures))
	for _, p := range tx.Signatures {
		if w.present(p != nil) {
			w.raw(p.C0[:])
			w.scalars(p.SS)
			w.raw(p.KeyImage[:])
			w.scalars(p.BlindSS)
			w.scalars(p.ValueSS)
			w.raw(p.LinkR[:])
			w.raw(p.LinkS[:])
		}
	}
	w.count(len(tx.CLSAGSignatures))
	for _, p := range tx.CLSAGSignatures {
		if w.present(p != nil) {
			w.raw(p.C1[:])
			w.scalars(p.S)
			w.raw(p.KeyImage[:])
			w.raw(p.D[:])
		}
	}
	w.bytes(tx.Extra)
	if w.present(tx.AVM != nil) {
		p := tx.AVM
		w.u8(byte(p.Action))
		w.raw(p.ContractID[:])
		w.bytes(p.Code)
		w.bytes([]byte(p.Entry))
		w.bytes(p.Calldata)
		w.u64(p.GasLimit)
		w.u64(p.Nonce)
		w.raw(p.Signer[:])
		w.raw(p.Signature[:])
		w.count(len(p.AccessList))
		for _, a := range p.AccessList {
			w.bytes(a.Key)
			w.present(a.Write)
		}
	}
	var result crypto.Hash32
	copy(result[:], w.h.Sum(nil))
	return result
}

// WitnessRootV1 is a count-bound, ordered commitment, not the legacy Merkle
// tree. Including the transaction count avoids duplicate-last-leaf ambiguity.
func WitnessRootV1(txs []Transaction) crypto.Hash32 {
	w := witnessEncoder{sha256.New()}
	w.raw([]byte("aperod/block-witness/v1"))
	w.count(len(txs))
	for i := range txs {
		h := txs[i].WitnessHashV1()
		w.raw(h[:])
	}
	var result crypto.Hash32
	copy(result[:], w.h.Sum(nil))
	return result
}

// ValidateWitnessActivation enforces one coordinated header version at every
// height. Zero explicitly disables the fork; it never means "from genesis".
func (b *Block) ValidateWitnessActivation(activation uint64) error {
	want := uint32(0)
	if activation != 0 && b.Header.Height >= activation {
		want = WitnessHeaderVersion
	}
	if b.Header.Version != want {
		return fmt.Errorf("block %d: witness header version %d, required %d",
			b.Header.Height, b.Header.Version, want)
	}
	return b.validateWitness()
}

func (b *Block) validateWitness() error {
	switch b.Header.Version {
	case 0:
		if b.Header.WitnessRoot != (crypto.Hash32{}) {
			return fmt.Errorf("block %d: legacy header must not carry a witness root", b.Header.Height)
		}
	case WitnessHeaderVersion:
		if b.Header.WitnessRoot != WitnessRootV1(b.Txs) {
			return fmt.Errorf("block %d: witness root mismatch", b.Header.Height)
		}
	default:
		return fmt.Errorf("block %d: unsupported witness header version %d", b.Header.Height, b.Header.Version)
	}
	return nil
}
