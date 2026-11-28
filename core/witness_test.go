package core

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func TestWitnessIndependentEncodingVectors(t *testing.T) {
	// Independently calculated with Python hashlib.sha256 and struct.pack
	// from the documented binary layout, not from this Go encoder.
	tx := Transaction{}
	for _, tc := range []struct {
		got  crypto.Hash32
		want string
	}{
		{tx.WitnessHashV1(), "ba23ed49cc85d219203b717b56cc76982bb1944218211dcc57fc620249d954b0"},
		{WitnessRootV1(nil), "3bb02b02e463f448106b06312b1d28a038c4868ebd8500cbd2ef927bad2cc053"},
		{WitnessRootV1([]Transaction{tx}), "23f90f3facfea52693e7a8eadebb772a48a251ed42f818e6bc98cedbf5d9555d"},
	} {
		if hex.EncodeToString(tc.got[:]) != tc.want {
			t.Fatalf("v1 binary contract changed: got %x, want %s", tc.got, tc.want)
		}
	}
}

// Populate every exported field, including nested optional proofs. This is
// deliberately independent of the encoder: adding a field to any wire struct
// without including it in v1 must fail the mutation coverage test.
func populateWitnessTest(v reflect.Value) {
	switch v.Kind() {
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			populateWitnessTest(v.Field(i))
		}
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		populateWitnessTest(v.Elem())
	case reflect.Array:
		for i := 0; i < v.Len(); i++ {
			populateWitnessTest(v.Index(i))
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		populateWitnessTest(v.Index(0))
	case reflect.Uint8, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.String:
		v.SetString("a")
	case reflect.Bool:
		v.SetBool(true)
	default:
		panic(fmt.Sprintf("unhandled witness field %v", v.Type()))
	}
}

func TestWitnessEveryTransactionFieldIsCommitted(t *testing.T) {
	var tx Transaction
	populateWitnessTest(reflect.ValueOf(&tx).Elem())
	original := tx.WitnessHashV1()
	cases := 0
	var walk func(reflect.Value, string)
	check := func(v reflect.Value, path string, mutate func()) {
		t.Helper()
		// Restore exact typed values after every mutation; JSON is not the
		// witness encoding and is not used to compute either hash.
		saved := reflect.New(v.Type()).Elem()
		saved.Set(v)
		mutate()
		if tx.WitnessHashV1() == original {
			t.Errorf("uncommitted transaction field: %s", path)
		}
		v.Set(saved)
		cases++
	}
	walk = func(v reflect.Value, path string) {
		switch v.Kind() {
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				walk(v.Field(i), path+"."+v.Type().Field(i).Name)
			}
		case reflect.Pointer:
			walk(v.Elem(), path)
			check(v, path+".presence", func() { v.SetZero() })
		case reflect.Array:
			// Each fixed point/scalar must bind both end bytes. Outer
			// proof arrays are visited element by element.
			if v.Type().Elem().Kind() == reflect.Uint8 {
				walk(v.Index(0), path+"[0]")
				if v.Len() > 1 {
					walk(v.Index(v.Len()-1), path+"[last]")
				}
			} else {
				for i := 0; i < v.Len(); i++ {
					walk(v.Index(i), fmt.Sprintf("%s[%d]", path, i))
				}
			}
		case reflect.Slice:
			walk(v.Index(0), path+"[0]")
			check(v, path+".length", func() { v.Set(v.Slice(0, 0)) })
		case reflect.Uint8, reflect.Uint32, reflect.Uint64:
			check(v, path, func() { v.SetUint(2) })
		case reflect.String:
			check(v, path, func() { v.SetString("b") })
		case reflect.Bool:
			check(v, path, func() { v.SetBool(false) })
		default:
			t.Fatalf("unhandled witness type %v at %s", v.Type(), path)
		}
	}
	walk(reflect.ValueOf(&tx).Elem(), "tx")
	if tx.WitnessHashV1() != original {
		t.Fatal("mutation test did not restore the control")
	}
	t.Logf("verified %d independent field/presence/length mutations", cases)
}

func TestWitnessCanonicalBoundariesAndRoundTrip(t *testing.T) {
	var tx Transaction
	empty := tx.WitnessHashV1()
	tx.Inputs, tx.Outputs = []RingInput{}, []Output{}
	tx.RangeProofs, tx.Signatures = []*crypto.RangeProof{}, []*crypto.MLSAGSignature{}
	tx.CLSAGSignatures, tx.Extra = []*crypto.CLSAGSignature{}, []byte{}
	if tx.WitnessHashV1() != empty {
		t.Fatal("nil/empty lists have different canonical encodings")
	}
	a := Transaction{Extra: []byte("ab"), AVM: &AVMPayload{Entry: "c"}}
	b := Transaction{Extra: []byte("a"), AVM: &AVMPayload{Entry: "bc"}}
	if a.WitnessHashV1() == b.WitnessHashV1() {
		t.Fatal("adjacent variable-length fields are ambiguous")
	}
	populateWitnessTest(reflect.ValueOf(&tx).Elem())
	data, err := json.Marshal(tx)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Transaction
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if tx.WitnessHashV1() != decoded.WitnessHashV1() {
		t.Fatal("network/storage round trip changed the witness hash")
	}
	x, y := Transaction{Fee: 1}, Transaction{Fee: 2}
	roots := []crypto.Hash32{
		WitnessRootV1(nil), WitnessRootV1([]Transaction{x}),
		WitnessRootV1([]Transaction{x, y}), WitnessRootV1([]Transaction{y, x}),
		WitnessRootV1([]Transaction{x, y, y}), WitnessRootV1([]Transaction{x, y, y, y}),
	}
	for i := range roots {
		if roots[i] == (crypto.Hash32{}) {
			t.Fatal("empty/uninitialized root ambiguity")
		}
		for j := 0; j < i; j++ {
			if roots[i] == roots[j] {
				t.Fatalf("root order/count collision %d/%d", i, j)
			}
		}
	}
}

func TestWitnessHeaderHistoricalHashAndSignedRoot(t *testing.T) {
	priv, pub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	b := Block{Header: BlockHeader{
		Height: 100, PrevHash: crypto.HashStr("parent"),
		MerkleRoot: MerkleRoot(nil), Timestamp: 100, Round: 2,
		ValidatorPub: pub, OraclePrice: 3, BaseFee: 4,
	}}
	h := b.Header
	legacy := crypto.HashBytes(encodeUint64(h.Height), h.PrevHash[:], h.MerkleRoot[:],
		encodeInt64(h.Timestamp), encodeUint32(h.Round), h.ValidatorPub,
		encodeUint64(h.OraclePrice), encodeUint64(h.BaseFee))
	if h.Hash() != legacy {
		t.Fatal("historical header hash changed")
	}
	raw, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "Version") || strings.Contains(string(raw), "WitnessRoot") {
		t.Fatal("legacy JSON now includes extension fields")
	}
	b.Header.Version, b.Header.WitnessRoot = WitnessHeaderVersion, WitnessRootV1(nil)
	if b.Header.Hash() == legacy {
		t.Fatal("versioned header did not change block identity")
	}
	if err := b.Header.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := b.Validate(); err != nil {
		t.Fatalf("valid signed versioned block rejected: %v", err)
	}
	b.Header.WitnessRoot[0] ^= 1
	if b.Header.VerifySignature() {
		t.Fatal("validator signature did not bind witness root")
	}
	if err := b.Header.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := b.Validate(); err == nil || !strings.Contains(err.Error(), "witness root mismatch") {
		t.Fatalf("re-signed incorrect witness root accepted: %v", err)
	}
}

func TestWitnessActivationAndVerifier(t *testing.T) {
	v := NewTxVerifier(NewUTXOSet())
	v.SetWitnessActivationHeight(100)
	for _, height := range []uint64{99, 100, 101} {
		for _, version := range []uint32{0, WitnessHeaderVersion, 2} {
			b := &Block{Header: BlockHeader{Height: height, Version: version}}
			if version != 0 {
				b.Header.WitnessRoot = WitnessRootV1(nil)
			}
			wantValid := height < 100 && version == 0 || height >= 100 && version == WitnessHeaderVersion
			if err := v.VerifyBlock(b); (err == nil) != wantValid {
				t.Errorf("height %d version %d: %v; want valid=%t", height, version, err, wantValid)
			}
		}
	}
	v.SetWitnessActivationHeight(0)
	b := &Block{Header: BlockHeader{Height: 100, Version: WitnessHeaderVersion, WitnessRoot: WitnessRootV1(nil)}}
	if err := v.VerifyBlock(b); err == nil {
		t.Fatal("disabled gate accepted future header")
	}
	b.Header.Version = 0
	if err := v.VerifyBlock(b); err == nil || !strings.Contains(err.Error(), "legacy header") {
		t.Fatalf("unsigned legacy witness field accepted: %v", err)
	}
}
