// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package lockpair

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2027, 1, 13, 12, 0, 0, 0, time.UTC)

// soq is a Soqucoin initiator's lock read now, left blocks before its lock
// height, at the 288 tier with the claim's default inclusion of 30.
func soq(left int64) Lock {
	return Lock{Chain: Soqucoin, LockHeight: 131_000 + left, Tip: 131_000, ReadAt: now, Depth: 288, Inclusion: 30}
}

// other is a participant's lock on chain, left blocks before its lock height.
func other(chain Chain, left int64) Lock {
	return Lock{Chain: chain, LockHeight: 3_000_000 + left, Tip: 3_000_000, ReadAt: now}
}

// The initiator funds 10 SOQ with a lock that leaves 400 blocks once the
// participant's 288 confirmations are in, and the participant locks Litecoin
// for 200 blocks, about 500 minutes: longer than the SOQ lock. The initiator
// can refund the SOQ at its lock height and still claim the Litecoin with 40
// blocks left. The same order with 484 SOQ blocks, and the 712 that leave less
// than the SOQ claim margin before the Litecoin lock, are refused too.
func TestCheckRefusesALaterParticipantLock(t *testing.T) {
	for _, left := range []int64{400, 484, 712} {
		err := Check(soq(left), other(Litecoin, 200), now)
		if !errors.Is(err, ErrPair) {
			t.Errorf("SOQ lock %d blocks ahead against Litecoin 200 blocks: got %v, want ErrPair", left, err)
		}
	}
}

// The participant's side is (200 + 6) * 150 * 1.5 + 3,600 = 49,950 seconds.
// The SOQ lock gives (left - 288 - 30) * 60 / 1.5 seconds, 40 a block, so the
// least lock that passes is 318 + 1,249 blocks (49,960 seconds) ahead.
func TestCheckPassesAPairWithTheMargin(t *testing.T) {
	if err := Check(soq(1_567), other(Litecoin, 200), now); err != nil {
		t.Errorf("SOQ 1,567 blocks against Litecoin 200: got %v, want a pass", err)
	}
	if err := Check(soq(1_566), other(Litecoin, 200), now); !errors.Is(err, ErrPair) {
		t.Errorf("SOQ 1,566 blocks (49,920 s) against Litecoin 200 (49,950 s): got %v, want ErrPair", err)
	}
}

// The boundary on each of the other chains as chain R, and with each of them
// as chain I against a SOQ lock, at the floors. Each want is the least
// number of blocks that passes, from the rule by hand.
func TestCheckBoundaryOnEachChain(t *testing.T) {
	cases := []struct {
		name                   string
		initiator, participant func(int64) Lock
		vary                   bool // vary the initiator's lock (true) or the participant's
		want                   int64
	}{
		// R: (30 + 3) * 600 * 1.5 + 3,600 = 33,300 s; I gives 40 s a block
		// above 318, so 318 + 833 = 1,151 (33,320 s) passes, 1,150 not.
		{"SOQ then Bitcoin", soq, func(int64) Lock { return other(Bitcoin, 30) }, true, 1_151},
		// R: (300 + 10) * 60 * 1.5 + 3,600 = 31,500 s: 318 + 788 = 1,106.
		{"SOQ then Dogecoin", soq, func(int64) Lock { return other(Dogecoin, 300) }, true, 1_106},
		// I: Litecoin 400 blocks, depth 12, inclusion 6: 382 * 150 / 1.25 =
		// 45,840 s. R: (x + 10) * 90 + 3,600 <= 45,840, so x <= 459.
		{"Litecoin then SOQ", func(int64) Lock { return other(Litecoin, 400) }, soqR, false, 459},
		// I: Bitcoin 100 blocks, depth 6, inclusion 3: 91 * 600 / 1.5 =
		// 36,400 s. R: (x + 10) * 90 + 3,600 <= 36,400, so x <= 354.
		{"Bitcoin then SOQ", func(int64) Lock { return other(Bitcoin, 100) }, soqR, false, 354},
		// I: Dogecoin 1,000 blocks, depth 60, inclusion 10: 930 * 60 / 1.25
		// = 44,640 s. R: x <= (44,640 - 3,600) / 90 - 10 = 446.
		{"Dogecoin then SOQ", func(int64) Lock { return other(Dogecoin, 1_000) }, soqR, false, 446},
	}
	for _, c := range cases {
		pass, fail := c.want, c.want-1
		if !c.vary {
			fail = c.want + 1
		}
		at := func(n int64) error {
			if c.vary {
				return Check(c.initiator(n), c.participant(0), now)
			}
			return Check(c.initiator(0), c.participant(n), now)
		}
		if err := at(pass); err != nil {
			t.Errorf("%s at %d: got %v, want a pass", c.name, pass, err)
		}
		if err := at(fail); !errors.Is(err, ErrPair) {
			t.Errorf("%s at %d: got %v, want ErrPair", c.name, fail, err)
		}
	}
}

// soqR is a Soqucoin participant's lock, left blocks before its lock height.
func soqR(left int64) Lock {
	return Lock{Chain: Soqucoin, LockHeight: 131_000 + left, Tip: 131_000}
}

// Each second since the initiator's tip was read costs the participant a
// second: under the fast rate the chain can have moved that far.
func TestCheckCountsTheTimeSinceTheInitiatorsTipWasRead(t *testing.T) {
	read := soq(1_567) // 10 seconds above the boundary
	if err := Check(read, other(Litecoin, 200), now.Add(10*time.Second)); err != nil {
		t.Errorf("10 s after the read: got %v, want a pass", err)
	}
	if err := Check(read, other(Litecoin, 200), now.Add(11*time.Second)); !errors.Is(err, ErrPair) {
		t.Errorf("11 s after the read: got %v, want ErrPair", err)
	}
	// A part of a second counts as a whole one: 10.5 s leaves -0.5 s.
	if err := Check(read, other(Litecoin, 200), now.Add(10*time.Second+time.Nanosecond)); !errors.Is(err, ErrPair) {
		t.Errorf("10 s and 1 ns after the read: got %v, want ErrPair", err)
	}
	for name, at := range map[string]time.Time{"never set": {}, "after now": now.Add(time.Second)} {
		l := soq(5_000)
		l.ReadAt = at
		if err := Check(l, other(Litecoin, 200), now); !errors.Is(err, ErrPair) {
			t.Errorf("a tip read time %s: got %v, want ErrPair", name, err)
		}
	}
}

// A participant's lock already reached counts no blocks before its height:
// the secret can still appear within its inclusion.
func TestCheckCountsAReachedParticipantLockAsZero(t *testing.T) {
	// (0 + 6) * 150 * 1.5 + 3,600 = 4,950 s: 318 + 124 = 442 passes.
	if err := Check(soq(442), other(Litecoin, -50), now); err != nil {
		t.Errorf("got %v, want a pass", err)
	}
	if err := Check(soq(441), other(Litecoin, -50), now); !errors.Is(err, ErrPair) {
		t.Errorf("got %v, want ErrPair", err)
	}
}

// Zero selects a floor, more is used, and less is refused.
func TestCheckFloors(t *testing.T) {
	floor := soq(1_567)
	floor.Depth, floor.Inclusion = 0, 0 // 30 and 10: more room
	if err := Check(floor, other(Litecoin, 200), now); err != nil {
		t.Errorf("zero depth and inclusion: got %v, want a pass", err)
	}
	deeper := soq(1_567)
	deeper.Inclusion = 31
	if err := Check(deeper, other(Litecoin, 200), now); !errors.Is(err, ErrPair) {
		t.Errorf("an inclusion of 31 at the boundary of 30: got %v, want ErrPair", err)
	}
	wider := other(Litecoin, 200)
	wider.Inclusion = 7
	if err := Check(soq(1_567), wider, now); !errors.Is(err, ErrPair) {
		t.Errorf("a participant's inclusion of 7 at the boundary of 6: got %v, want ErrPair", err)
	}
	// Each case names the refusal it expects, since the rule's own
	// comparison refuses many of these pairs whatever the range check does.
	// The cases marked "passes the rule" are pairs the comparison alone
	// would let through.
	const (
		floorOrRange = "or more and below 2^32"
		outOfRange   = "is out of range"
		unknown      = "is not known"
		rule         = "leaves the participant"
	)
	for _, c := range []struct {
		name string
		edit func(i, r *Lock)
		want string
	}{
		{"depth below the floor", func(i, _ *Lock) { i.Depth = 29 }, floorOrRange},
		{"negative depth", func(i, _ *Lock) { i.Depth = -1 }, floorOrRange},
		{"inclusion below the floor", func(i, _ *Lock) { i.Inclusion = 9 }, floorOrRange},
		{"participant's inclusion below floor", func(_, r *Lock) { r.Inclusion = 5 }, floorOrRange},
		{"depth of 2^32", func(i, _ *Lock) { i.Depth = limit }, floorOrRange},
		{"participant's inclusion of 2^62 - 200, passes the rule by wrapping", func(_, r *Lock) { r.Inclusion = 1<<62 - 200 }, floorOrRange},
		{"unknown initiator chain", func(i, _ *Lock) { i.Chain = "ethereum" }, unknown},
		{"unknown participant chain", func(_, r *Lock) { r.Chain = "" }, unknown},
		{"initiator's negative lock height", func(i, _ *Lock) { i.LockHeight = -1 }, outOfRange},
		{"initiator's lock height of 2^40, passes the rule", func(i, _ *Lock) { i.LockHeight = 1 << 40 }, outOfRange},
		{"initiator's negative tip, passes the rule", func(i, _ *Lock) { i.LockHeight, i.Tip = 100, -100_000 }, outOfRange},
		{"initiator's tip of 2^32", func(i, _ *Lock) { i.Tip = limit }, outOfRange},
		{"participant's negative lock height, passes the rule", func(_, r *Lock) { r.LockHeight = -1_000 }, outOfRange},
		{"participant's lock height of 2^32", func(_, r *Lock) { r.LockHeight = limit }, outOfRange},
		{"participant's negative tip, passes the rule", func(_, r *Lock) { r.LockHeight, r.Tip = 0, -1 }, outOfRange},
		{"participant's tip of 2^32", func(_, r *Lock) { r.Tip = limit }, outOfRange},
		{"initiator's lock height below the tip", func(i, _ *Lock) { i.LockHeight = i.Tip - 1 }, rule},
	} {
		i, r := soq(5_000), other(Litecoin, 200)
		c.edit(&i, &r)
		err := Check(i, r, now)
		if !errors.Is(err, ErrPair) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want ErrPair with %q", c.name, err, c.want)
		}
	}
}

// The largest values the bounds let through do not overflow: the check
// passes the longest initiator's lock against the shortest participant's.
func TestCheckAtTheBounds(t *testing.T) {
	i := Lock{Chain: Bitcoin, LockHeight: limit - 1, Tip: 0, ReadAt: time.Unix(0, 0), Depth: limit - 1}
	r := Lock{Chain: Bitcoin, LockHeight: 0, Tip: limit - 1, Inclusion: limit - 1}
	if err := Check(i, r, now); !errors.Is(err, ErrPair) {
		t.Errorf("got %v, want ErrPair: the depth uses every block", err)
	}
	i.Depth = 0
	r.Inclusion = 0
	if err := Check(i, r, now); err != nil {
		t.Errorf("got %v, want a pass: 2^32 Bitcoin blocks at 400 s outlast the 57 years since 1970", err)
	}
}

// The error states both sides in hours.
func TestCheckErrorStatesBothSides(t *testing.T) {
	err := Check(soq(400), other(Litecoin, 200), now)
	if err == nil || !strings.Contains(err.Error(), "0.9 h to claim") || !strings.Contains(err.Error(), "13.9 h") {
		t.Errorf("got %v, want 0.9 h against 13.9 h", err)
	}
}

// MinInclusion gives each chain's inclusion floor, the least Check takes,
// and no floor a chain can meet for a chain it does not know.
func TestMinInclusionIsTheFloorCheckTakes(t *testing.T) {
	for c, want := range map[Chain]int64{Soqucoin: 10, Bitcoin: 3, Litecoin: 6, Dogecoin: 10} {
		if got := MinInclusion(c); got != want {
			t.Errorf("%s: %d, want %d", c, got, want)
		}
		p := Lock{Chain: c, LockHeight: 1_000, Tip: 900, Inclusion: want - 1}
		i := Lock{Chain: Soqucoin, LockHeight: 1 << 31, Tip: 0, ReadAt: time.Now()}
		if err := Check(i, p, time.Now()); !errors.Is(err, ErrPair) {
			t.Errorf("%s: an inclusion of %d passed Check", c, want-1)
		}
		p.Inclusion = want
		if err := Check(i, p, time.Now()); err != nil {
			t.Errorf("%s: an inclusion of %d: %v", c, want, err)
		}
	}
	if MinInclusion("other") != math.MaxInt64 {
		t.Error("an unknown chain has a floor")
	}
}
