package core

import (
	"encoding/binary"
	"math"
	"math/big"
	"math/rand/v2"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func TestFeeQuotes_IntegerBoundsAndOrdinaryParity(t *testing.T) {
	for _, tc := range []struct {
		name            string
		inputs, outputs int
		rate            uint64
	}{
		{"ordinary", 2, 2, 3},
		{"default rate", 1, 1, 0},
		{"negative inputs", -1, 1, 3},
		{"negative outputs", 1, -1, 3},
		{"input count overflow", math.MaxInt, 1, 1},
		{"output count overflow", 1, math.MaxInt, 1},
		{"fee overflow", 1, 1, math.MaxUint64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := uint64(math.MaxUint64)
			if tc.inputs >= 0 && tc.outputs >= 0 {
				size := new(big.Int).Mul(big.NewInt(int64(tc.inputs)), big.NewInt(txBytesPerInput))
				size.Add(size, new(big.Int).Mul(big.NewInt(int64(tc.outputs)), big.NewInt(txBytesPerOutput)))
				size.Add(size, big.NewInt(txOverheadBytes))
				rate := tc.rate
				if rate == 0 {
					rate = 1
				}
				fee := new(big.Int).Mul(new(big.Int).Set(size), new(big.Int).SetUint64(rate))
				if size.Cmp(big.NewInt(math.MaxInt)) <= 0 && fee.IsUint64() {
					want = fee.Uint64()
				}
			}
			if got := ExportedEstimateFee(tc.inputs, tc.outputs, tc.rate); got != want {
				t.Fatalf("quote=%d want %d", got, want)
			}
		})
	}
	for _, version := range []TxVersion{1, TxVersionCLSAG, TxVersionAmountBinding} {
		if got := ExportedEstimateFeeForVersion(version, -1, 1, 1); got != math.MaxUint64 {
			t.Fatalf("version %d accepted negative counts: %d", version, got)
		}
		if got := ExportedEstimateFeeForVersion(version, math.MaxInt, 1, 1); got != math.MaxUint64 {
			t.Fatalf("version %d wrapped a count: %d", version, got)
		}
		if got := ExportedEstimateFeeForVersion(version, 1, 1, math.MaxUint64); got != math.MaxUint64 {
			t.Fatalf("version %d wrapped a fee: %d", version, got)
		}
	}
}

func referenceFeeQuote(version TxVersion, inputs, outputs int, rate uint64) uint64 {
	if inputs < 0 || outputs < 0 {
		return math.MaxUint64
	}
	inputBytes, outputBytes := txBytesPerInput, txBytesPerOutput
	switch version {
	case TxVersionCLSAG, TxVersionAVM, TxVersionAmountBinding, TxVersionAVMAmountBinding:
		inputBytes = 576 + crypto.RingSize*32 + 32 + 608
	}
	switch version {
	case TxVersionAmountBinding, TxVersionAVMAmountBinding:
		outputBytes += AmountBindingExtraBytesPerOutput
	}

	size := big.NewInt(int64(txOverheadBytes))
	size.Add(size, new(big.Int).Mul(big.NewInt(int64(inputs)), big.NewInt(int64(inputBytes))))
	size.Add(size, new(big.Int).Mul(big.NewInt(int64(outputs)), big.NewInt(int64(outputBytes))))
	if size.Sign() < 0 || size.Cmp(big.NewInt(int64(math.MaxInt))) > 0 {
		return math.MaxUint64
	}
	if rate == 0 {
		rate = 1
	}
	fee := new(big.Int).Mul(size, new(big.Int).SetUint64(rate))
	if !fee.IsUint64() {
		return math.MaxUint64
	}
	return fee.Uint64()
}

func assertFeeQuoteMatchesReference(t testing.TB, version TxVersion, inputs, outputs int, rate uint64) {
	t.Helper()
	want := referenceFeeQuote(version, inputs, outputs, rate)
	got := ExportedEstimateFeeForVersion(version, inputs, outputs, rate)
	if got != want {
		t.Fatalf("version=%d inputs=%d outputs=%d rate=%d: quote=%d want %d",
			version, inputs, outputs, rate, got, want)
	}
	if version == TxVersionBase {
		if legacy := ExportedEstimateFee(inputs, outputs, rate); legacy != want {
			t.Fatalf("legacy inputs=%d outputs=%d rate=%d: quote=%d want %d",
				inputs, outputs, rate, legacy, want)
		}
	}
}

func TestFeeQuotes_DeterministicPropertyBounds(t *testing.T) {
	versions := []TxVersion{
		TxVersionBase, TxVersionGameAsset, TxVersionCLSAG, TxVersionAVM,
		TxVersionAmountBinding, TxVersionAVMAmountBinding,
	}
	counts := []int{math.MinInt, -1, 0, 1, 2, 17, math.MaxInt / 2, math.MaxInt}
	rates := []uint64{0, 1, 50, InitialBaseFeePerByte, math.MaxUint64}
	for _, version := range versions {
		for _, inputs := range counts {
			for _, outputs := range counts {
				for _, rate := range rates {
					assertFeeQuoteMatchesReference(t, version, inputs, outputs, rate)
				}
			}
		}
	}

	random := rand.New(rand.NewPCG(0x464545, 0x424f554e4453))
	for range 5000 {
		version := versions[random.IntN(len(versions))]
		inputs, outputs := int(int64(random.Uint64())), int(int64(random.Uint64()))
		rate := random.Uint64()
		assertFeeQuoteMatchesReference(t, version, inputs, outputs, rate)
	}

	for _, version := range versions {
		for rate := uint64(0); rate <= 1000; rate += 37 {
			prev := ExportedEstimateFeeForVersion(version, 0, 0, rate)
			for count := 1; count <= 128; count++ {
				next := ExportedEstimateFeeForVersion(version, count, count, rate)
				if next < prev {
					t.Fatalf("fee decreased as counts grew: version=%d rate=%d count=%d: %d < %d",
						version, rate, count, next, prev)
				}
				prev = next
			}
		}
		prev := ExportedEstimateFeeForVersion(version, 5, 7, 1)
		for rate := uint64(2); rate <= 2048; rate += 29 {
			next := ExportedEstimateFeeForVersion(version, 5, 7, rate)
			if next < prev {
				t.Fatalf("fee decreased as rate grew: version=%d rate=%d: %d < %d",
					version, rate, next, prev)
			}
			prev = next
		}
	}
}

func FuzzFeeQuotesMatchBigIntReference(f *testing.F) {
	seed := make([]byte, 25)
	binary.LittleEndian.PutUint64(seed[0:8], uint64(math.MaxInt))
	binary.LittleEndian.PutUint64(seed[8:16], 1)
	binary.LittleEndian.PutUint64(seed[16:24], math.MaxUint64)
	seed[24] = 5
	f.Add(seed)
	f.Add(make([]byte, 25))
	versions := []TxVersion{
		TxVersionBase, TxVersionGameAsset, TxVersionCLSAG, TxVersionAVM,
		TxVersionAmountBinding, TxVersionAVMAmountBinding,
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) != 25 {
			return
		}
		inputs := int(int64(binary.LittleEndian.Uint64(data[0:8])))
		outputs := int(int64(binary.LittleEndian.Uint64(data[8:16])))
		rate := binary.LittleEndian.Uint64(data[16:24])
		version := versions[int(data[24])%len(versions)]
		assertFeeQuoteMatchesReference(t, version, inputs, outputs, rate)
	})
}
