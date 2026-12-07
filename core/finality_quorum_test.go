package core

import (
	"encoding/binary"
	"math"
	"math/big"
	"math/rand/v2"
	"testing"
)

func TestRequiredFinalityVotes_ExactStrictThresholdAndBounds(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3, 21, 1_000_000, math.MaxInt} {
		for _, ppm := range []uint32{1, 500_000, 666_667, 1_000_000} {
			reference := new(big.Int).Mul(big.NewInt(int64(n)), new(big.Int).SetUint64(uint64(ppm)))
			reference.Div(reference, big.NewInt(1_000_000)).Add(reference, big.NewInt(1))
			got, err := RequiredFinalityVotes(n, ppm)
			if reference.Cmp(big.NewInt(math.MaxInt)) > 0 {
				if err == nil {
					t.Fatalf("unrepresentable quorum accepted for %d/%d", n, ppm)
				}
			} else if err != nil || int64(got) != reference.Int64() {
				t.Fatalf("quorum(%d,%d)=%d,%v want %s", n, ppm, got, err, reference)
			}
		}
	}
	for _, tc := range []struct {
		n   int
		ppm uint32
	}{{-1, 500_000}, {1, 0}, {1, 1_000_001}} {
		if _, err := RequiredFinalityVotes(tc.n, tc.ppm); err == nil {
			t.Fatalf("invalid quorum input accepted: %+v", tc)
		}
	}
}

func referenceRequiredFinalityVotes(members int, thresholdPPM uint32) (int, error) {
	if members < 0 || thresholdPPM == 0 || thresholdPPM > 1_000_000 {
		return 0, errInvalidQuorumReference
	}
	required := new(big.Int).Mul(big.NewInt(int64(members)), new(big.Int).SetUint64(uint64(thresholdPPM)))
	required.Div(required, big.NewInt(1_000_000))
	required.Add(required, big.NewInt(1))
	if required.Cmp(big.NewInt(int64(math.MaxInt))) > 0 {
		return 0, errOverflowQuorumReference
	}
	return int(required.Int64()), nil
}

var (
	errInvalidQuorumReference  = &quorumReferenceError{"invalid"}
	errOverflowQuorumReference = &quorumReferenceError{"overflow"}
)

type quorumReferenceError struct{ reason string }

func (e *quorumReferenceError) Error() string { return e.reason }

func assertQuorumMatchesReference(t testing.TB, members int, thresholdPPM uint32) {
	t.Helper()
	want, wantErr := referenceRequiredFinalityVotes(members, thresholdPPM)
	got, gotErr := RequiredFinalityVotes(members, thresholdPPM)
	if (gotErr != nil) != (wantErr != nil) || gotErr == nil && got != want {
		t.Fatalf("members=%d threshold=%d: quorum=(%d,%v), want (%d,%v)",
			members, thresholdPPM, got, gotErr, want, wantErr)
	}
}

func TestRequiredFinalityVotes_DeterministicPropertiesAgainstBigInt(t *testing.T) {
	members := []int{math.MinInt, -1, 0, 1, 2, 3, 21, 1_000_000, math.MaxInt / 2, math.MaxInt}
	thresholds := []uint32{0, 1, 2, 333_333, 500_000, 666_667, 999_999, 1_000_000, 1_000_001, math.MaxUint32}
	for _, n := range members {
		for _, threshold := range thresholds {
			assertQuorumMatchesReference(t, n, threshold)
		}
	}

	random := rand.New(rand.NewPCG(0x51554f52554d, 0x424f554e4453))
	for range 5000 {
		n := int(random.Uint64() & uint64(math.MaxInt))
		threshold := uint32(random.Uint32()%1_000_000) + 1
		assertQuorumMatchesReference(t, n, threshold)
	}

	for threshold := uint32(1); threshold <= 1_000_000; threshold += 7919 {
		prev, err := RequiredFinalityVotes(0, threshold)
		if err != nil {
			t.Fatal(err)
		}
		for n := 1; n <= 2048; n++ {
			next, err := RequiredFinalityVotes(n, threshold)
			if err != nil {
				t.Fatal(err)
			}
			if next < prev {
				t.Fatalf("quorum decreased as committee grew: threshold=%d members=%d: %d < %d",
					threshold, n, next, prev)
			}
			prev = next
		}
	}
	for _, n := range []int{0, 1, 2, 21, 1_000_000, math.MaxInt / 2} {
		prev, err := RequiredFinalityVotes(n, 1)
		if err != nil {
			t.Fatal(err)
		}
		for threshold := uint32(10_001); threshold <= 1_000_000; threshold += 10_000 {
			next, err := RequiredFinalityVotes(n, threshold)
			if err != nil {
				t.Fatal(err)
			}
			if next < prev {
				t.Fatalf("quorum decreased as threshold grew: members=%d threshold=%d: %d < %d",
					n, threshold, next, prev)
			}
			prev = next
		}
	}
}

func FuzzRequiredFinalityVotesMatchesBigIntReference(f *testing.F) {
	seed := make([]byte, 12)
	binary.LittleEndian.PutUint64(seed[:8], uint64(math.MaxInt))
	binary.LittleEndian.PutUint32(seed[8:], 666_667)
	f.Add(seed)
	f.Add(make([]byte, 12))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) != 12 {
			return
		}
		members := int(int64(binary.LittleEndian.Uint64(data[:8])))
		threshold := binary.LittleEndian.Uint32(data[8:])
		assertQuorumMatchesReference(t, members, threshold)
	})
}
