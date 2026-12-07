package core

import (
	"encoding/binary"
	"math"
	"math/big"
	"math/rand/v2"
	"testing"
)

func TestVesting_ClockArithmeticCannotWrapUnlockBoundary(t *testing.T) {
	for _, tc := range []struct {
		name            string
		kind            VestingType
		genesis, now    int64
		cliff, duration int64
		want            uint64
	}{
		{"linear elapsed exceeds int64", VestingLinear, math.MinInt64, math.MaxInt64, 0, math.MaxInt64, 100},
		{"linear before genesis across extremes", VestingLinear, math.MaxInt64, math.MinInt64, 0, math.MaxInt64, 0},
		{"future cliff exceeds int64", VestingCliffLinear, math.MaxInt64 - 1, math.MaxInt64, 2, 10, 0},
		{"past cliff below int64 remains exact", VestingCliffLinear, math.MinInt64 + 1, math.MinInt64, -2, 2, 50},
		{"cliff elapsed exceeds int64", VestingCliffLinear, math.MinInt64, math.MaxInt64, 0, math.MaxInt64, 100},
		{"cliff before genesis across extremes", VestingCliffLinear, math.MaxInt64, math.MinInt64, 0, math.MaxInt64, 0},
		{"ordinary linear quarter", VestingLinear, 100, 125, 0, 100, 25},
		{"ordinary cliff quarter", VestingCliffLinear, 100, 175, 50, 100, 25},
		{"cliff exact boundary", VestingCliffLinear, 100, 150, 50, 100, 0},
		{"immediate invalid linear duration retained", VestingLinear, 100, 0, 0, 0, 100},
		{"nonpositive cliff duration still waits", VestingCliffLinear, 100, 149, 50, 0, 0},
		{"nonpositive cliff duration unlocks at cliff", VestingCliffLinear, 100, 150, 50, 0, 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			schedule := VestingSchedule{Type: tc.kind, CliffSeconds: tc.cliff, VestSeconds: tc.duration}
			if got := schedule.VestedAmount(100, tc.genesis, tc.now); got != tc.want {
				t.Fatalf("vested=%d, want %d", got, tc.want)
			}
			if got := schedule.LockedAmount(100, tc.genesis, tc.now); got != 100-tc.want {
				t.Fatalf("locked=%d, want %d", got, 100-tc.want)
			}
		})
	}
}

func referenceVestedAmount(schedule VestingSchedule, total uint64, genesis, now int64) uint64 {
	linear := func(elapsed *big.Int, duration int64) uint64 {
		if elapsed.Sign() <= 0 {
			return 0
		}
		if elapsed.Cmp(big.NewInt(duration)) >= 0 {
			return total
		}
		amount := new(big.Int).Mul(new(big.Int).SetUint64(total), elapsed)
		return amount.Div(amount, big.NewInt(duration)).Uint64()
	}

	switch schedule.Type {
	case VestingImmediate, "":
		return total
	case VestingLinear:
		if schedule.VestSeconds <= 0 {
			return total
		}
		elapsed := new(big.Int).Sub(big.NewInt(now), big.NewInt(genesis))
		return linear(elapsed, schedule.VestSeconds)
	case VestingCliffLinear:
		cliff := new(big.Int).Add(big.NewInt(genesis), big.NewInt(schedule.CliffSeconds))
		elapsed := new(big.Int).Sub(big.NewInt(now), cliff)
		if elapsed.Sign() < 0 {
			return 0
		}
		if schedule.VestSeconds <= 0 {
			return total
		}
		return linear(elapsed, schedule.VestSeconds)
	default:
		return 0
	}
}

func referenceSaturatingTimestampSum(values ...int64) int64 {
	sum := new(big.Int)
	for _, value := range values {
		sum.Add(sum, big.NewInt(value))
	}
	maximum := big.NewInt(math.MaxInt64)
	minimum := big.NewInt(math.MinInt64)
	if sum.Cmp(maximum) > 0 {
		return math.MaxInt64
	}
	if sum.Cmp(minimum) < 0 {
		return math.MinInt64
	}
	return sum.Int64()
}

func assertVestingMatchesReference(t testing.TB, schedule VestingSchedule, total uint64, genesis, now int64) {
	t.Helper()
	want := referenceVestedAmount(schedule, total, genesis, now)
	got := schedule.VestedAmount(total, genesis, now)
	if got != want {
		t.Fatalf("schedule=%+v total=%d genesis=%d now=%d: vested=%d want %d",
			schedule, total, genesis, now, got, want)
	}
	locked := schedule.LockedAmount(total, genesis, now)
	if got > total || locked != total-got {
		t.Fatalf("schedule=%+v total=%d: vested=%d locked=%d violate conservation",
			schedule, total, got, locked)
	}
	if now < math.MaxInt64 && schedule.VestedAmount(total, genesis, now+1) < got {
		t.Fatalf("vesting moved backwards by one second: schedule=%+v total=%d genesis=%d now=%d",
			schedule, total, genesis, now)
	}

	wantCliff, wantFull := genesis, genesis
	switch schedule.Type {
	case VestingLinear:
		if schedule.VestSeconds > 0 {
			wantFull = referenceSaturatingTimestampSum(genesis, schedule.VestSeconds)
		}
	case VestingCliffLinear:
		wantCliff = referenceSaturatingTimestampSum(genesis, schedule.CliffSeconds)
		wantFull = wantCliff
		if schedule.VestSeconds > 0 {
			wantFull = referenceSaturatingTimestampSum(genesis, schedule.CliffSeconds, schedule.VestSeconds)
		}
	default:
		if schedule.Type != VestingImmediate && schedule.Type != "" {
			wantFull = 1<<62 - 1
		}
	}
	if gotCliff := schedule.CliffAt(genesis); gotCliff != wantCliff {
		t.Fatalf("schedule=%+v genesis=%d: cliff=%d want %d",
			schedule, genesis, gotCliff, wantCliff)
	}
	if gotFull := schedule.FullUnlockAt(genesis); gotFull != wantFull {
		t.Fatalf("schedule=%+v genesis=%d: full unlock=%d want %d",
			schedule, genesis, gotFull, wantFull)
	}
}

func TestVesting_DeterministicPropertiesAgainstBigInt(t *testing.T) {
	types := []VestingType{
		VestingImmediate, VestingLinear, VestingCliffLinear, "", VestingType("unknown"),
	}
	boundaryTimes := []int64{
		math.MinInt64, math.MinInt64 + 1, -1, 0, 1, math.MaxInt64 - 1, math.MaxInt64,
	}
	boundaryAmounts := []uint64{0, 1, 9, 10, 99, math.MaxUint64 - 1, math.MaxUint64}
	for _, kind := range types {
		for _, genesis := range boundaryTimes {
			for _, now := range boundaryTimes {
				for _, cliff := range []int64{math.MinInt64, -1, 0, 1, math.MaxInt64} {
					for _, duration := range []int64{math.MinInt64, -1, 0, 1, math.MaxInt64} {
						for _, total := range boundaryAmounts {
							assertVestingMatchesReference(t,
								VestingSchedule{Type: kind, CliffSeconds: cliff, VestSeconds: duration},
								total, genesis, now)
						}
					}
				}
			}
		}
	}

	random := rand.New(rand.NewPCG(0x56455354494e47, 0x424f554e4453))
	for range 5000 {
		schedule := VestingSchedule{
			Type:         types[random.IntN(len(types))],
			CliffSeconds: int64(random.Uint64()),
			VestSeconds:  int64(random.Uint64()),
		}
		assertVestingMatchesReference(t, schedule, random.Uint64(), int64(random.Uint64()), int64(random.Uint64()))
	}
}

func FuzzVestingMatchesBigIntReference(f *testing.F) {
	seed := make([]byte, 41)
	minInt64, maxInt64 := int64(math.MinInt64), int64(math.MaxInt64)
	binary.LittleEndian.PutUint64(seed[0:8], math.MaxUint64)
	binary.LittleEndian.PutUint64(seed[8:16], uint64(minInt64))
	binary.LittleEndian.PutUint64(seed[16:24], uint64(maxInt64))
	binary.LittleEndian.PutUint64(seed[24:32], uint64(maxInt64))
	binary.LittleEndian.PutUint64(seed[32:40], uint64(minInt64))
	seed[40] = 2
	f.Add(seed)
	f.Add(make([]byte, 41))
	types := []VestingType{
		VestingImmediate, VestingLinear, VestingCliffLinear, "", VestingType("unknown"),
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) != 41 {
			return
		}
		schedule := VestingSchedule{
			Type:         types[int(data[40])%len(types)],
			CliffSeconds: int64(binary.LittleEndian.Uint64(data[24:32])),
			VestSeconds:  int64(binary.LittleEndian.Uint64(data[32:40])),
		}
		assertVestingMatchesReference(t, schedule,
			binary.LittleEndian.Uint64(data[0:8]),
			int64(binary.LittleEndian.Uint64(data[8:16])),
			int64(binary.LittleEndian.Uint64(data[16:24])))
	})
}
