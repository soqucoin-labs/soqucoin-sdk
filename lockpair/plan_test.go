// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package lockpair

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// tips are the heights the plans below start from.
var tips = map[Chain]int64{Soqucoin: 131_000, Bitcoin: 930_000, Litecoin: 3_000_000, Dogecoin: 6_000_000}

// side is a lock with no height, its tip read at the test's now.
func side(c Chain, depth, incl int64) Lock {
	return Lock{Chain: c, Tip: tips[c], ReadAt: now, Depth: depth, Inclusion: incl}
}

// with returns the two locks at the heights of a plan.
func with(i, r Lock, heightI, heightR int64) (Lock, Lock) {
	i.LockHeight, r.LockHeight = heightI, heightR
	return i, r
}

// The attack: a planner that hands out a pair the other party's check
// refuses, or one a block longer than it need be. Every pair Plan returns
// passes Room and Check with the same tips at the moment it was planned for,
// and at the moment of the read; one block less on the participant's height
// fails Room and one less on the initiator's fails Check. Every ordered pair
// of chains, at the floors and above them, with tips read at the moment of
// the plan and before it.
func TestPlanReturnsTheSmallestPairThatPasses(t *testing.T) {
	chains := []Chain{Soqucoin, Bitcoin, Litecoin, Dogecoin}
	figures := []struct{ depth, incl int64 }{{0, 0}, {120, 0}, {288, 30}, {1_000, 77}}
	ahead := []time.Duration{0, time.Nanosecond, 37 * time.Second, 10 * time.Minute, 26 * time.Hour}
	planned := 0
	for _, ci := range chains {
		for _, cr := range chains {
			for _, fi := range figures {
				for _, fr := range figures {
					for _, d := range ahead {
						i, r := side(ci, fi.depth, fi.incl), side(cr, fr.depth, fr.incl)
						// The participant's tip is read a minute before the
						// initiator's in every second case.
						if planned%2 == 1 {
							r.ReadAt = now.Add(-time.Minute)
						}
						at := now.Add(d)
						hi, hr, err := Plan(i, r, at)
						if err != nil {
							t.Fatalf("%s %+v then %s %+v, %v ahead: %v", ci, fi, cr, fr, d, err)
						}
						planned++
						pi, pr := with(i, r, hi, hr)
						for _, when := range []time.Time{at, now} {
							if err := Room(pi, pr, when); err != nil {
								t.Errorf("%s then %s, %v ahead: Room refuses the plan at %v: %v", ci, cr, d, when, err)
							}
							if err := Check(pi, pr, when); err != nil {
								t.Errorf("%s then %s, %v ahead: Check refuses the plan at %v: %v", ci, cr, d, when, err)
							}
						}
						si, sr := with(i, r, hi, hr-1)
						if err := Room(si, sr, at); !errors.Is(err, ErrShort) {
							t.Errorf("%s then %s, %v ahead: one block less on the participant's height: got %v, want ErrShort", ci, cr, d, err)
						}
						si, sr = with(i, r, hi-1, hr)
						if err := Check(si, sr, at); !errors.Is(err, ErrPair) {
							t.Errorf("%s then %s, %v ahead: one block less on the initiator's height: got %v, want ErrPair", ci, cr, d, err)
						}
					}
				}
			}
		}
	}
	if planned != 16*16*5 {
		t.Errorf("%d plans, want %d", planned, 16*16*5)
	}
}

// Twelve pairs at the floors, each from the two rules by hand: every other
// chain against Soqucoin in both orders, at a Soqucoin depth of 30 and of
// 288. Soqucoin at 288 then Bitcoin: the room is
// ceil(((288 + 10) * 60 * 1.5 + 7,200) * 1.5 / 600) = 86 and 2 * (6 + 3), so
// 104 Bitcoin blocks; Check then asks (104 + 3) * 600 * 1.5 + 3,600 = 99,900
// seconds of the Soqucoin lock at 40 a block above 298, so 2,796. Each row
// from the tips to the heights, and from the heights back through the two
// checks.
func TestPlanGivesTheTwelvePairsAtTheFloors(t *testing.T) {
	for _, row := range []struct {
		initiator, participant Chain
		soqDepth               int64
		aheadR, aheadI         int64
	}{
		{Bitcoin, Soqucoin, 30, 463, 125},
		{Bitcoin, Soqucoin, 288, 979, 241},
		{Soqucoin, Bitcoin, 30, 45, 1_210},
		{Soqucoin, Bitcoin, 288, 104, 2_796},
		{Litecoin, Soqucoin, 30, 362, 327},
		{Litecoin, Soqucoin, 288, 878, 714},
		{Soqucoin, Litecoin, 30, 126, 873},
		{Soqucoin, Litecoin, 288, 320, 2_222},
		{Dogecoin, Soqucoin, 30, 418, 948},
		{Dogecoin, Soqucoin, 288, 934, 1_915},
		{Soqucoin, Dogecoin, 30, 365, 974},
		{Soqucoin, Dogecoin, 288, 849, 2_321},
	} {
		i, r := side(row.initiator, 0, 0), side(row.participant, 0, 0)
		if row.initiator == Soqucoin {
			i.Depth = row.soqDepth
		} else {
			r.Depth = row.soqDepth
		}
		hi, hr, err := Plan(i, r, now)
		if err != nil {
			t.Fatalf("%s then %s at %d: %v", row.initiator, row.participant, row.soqDepth, err)
		}
		if gotI, gotR := hi-i.Tip, hr-r.Tip; gotI != row.aheadI || gotR != row.aheadR {
			t.Errorf("%s then %s at %d: T_R %d and T_I %d blocks ahead, want %d and %d",
				row.initiator, row.participant, row.soqDepth, gotR, gotI, row.aheadR, row.aheadI)
		}
		// The other direction: the row's heights pass, and each a block
		// shorter does not.
		pi, pr := with(i, r, i.Tip+row.aheadI, r.Tip+row.aheadR)
		if err := Room(pi, pr, now); err != nil {
			t.Errorf("%s then %s at %d: Room refuses the row: %v", row.initiator, row.participant, row.soqDepth, err)
		}
		if err := Check(pi, pr, now); err != nil {
			t.Errorf("%s then %s at %d: Check refuses the row: %v", row.initiator, row.participant, row.soqDepth, err)
		}
		pr.LockHeight--
		if err := Room(pi, pr, now); !errors.Is(err, ErrShort) {
			t.Errorf("%s then %s at %d: T_R one block shorter: got %v, want ErrShort", row.initiator, row.participant, row.soqDepth, err)
		}
		pi, pr = with(i, r, i.Tip+row.aheadI-1, r.Tip+row.aheadR)
		if err := Check(pi, pr, now); !errors.Is(err, ErrPair) {
			t.Errorf("%s then %s at %d: T_I one block shorter: got %v, want ErrPair", row.initiator, row.participant, row.soqDepth, err)
		}
	}
}

// later returns the two locks of a plan as a party reads them dt after the
// plan's read, with each chain at the edge of its allowance against the
// participant: chain I has made every block its fast rate allows and one
// more, chain R one fewer than its slow rate allows.
func later(i, r Lock, dt time.Duration) (Lock, Lock) {
	ri, rr := rules[i.Chain], rules[r.Chain]
	s := int64(dt / time.Second)
	i.Tip += s*ri.fast.num/(ri.spacing*ri.fast.den) + 1
	slowR := rr.spacing * rr.slow.num
	r.Tip += max((s*rr.slow.den+slowR-1)/slowR-1, 0)
	i.ReadAt, r.ReadAt = now.Add(dt), now.Add(dt)
	return i, r
}

// A pair planned for the moment of the read passes Check then and fails it
// one block of the initiator's chain later. A pair planned Hold ahead passes
// at every later moment up to the participant's lock height, with both
// chains at the edge of their allowances, and a pair planned a second less
// ahead fails at one of them.
func TestPlanAheadByHoldPassesAtEveryLaterTip(t *testing.T) {
	for _, c := range []struct {
		initiator, participant Chain
		hold                   time.Duration
	}{
		{Soqucoin, Bitcoin, 940 * time.Second},
		{Soqucoin, Litecoin, 265 * time.Second},
		{Soqucoin, Dogecoin, 130 * time.Second},
		{Bitcoin, Soqucoin, 490 * time.Second},
		{Litecoin, Soqucoin, 210 * time.Second},
		{Dogecoin, Soqucoin, 138 * time.Second},
	} {
		hold := Hold(c.initiator, c.participant)
		if hold != c.hold {
			t.Errorf("%s then %s: a hold of %v, want %v", c.initiator, c.participant, hold, c.hold)
		}
		i, r := side(c.initiator, 0, 0), side(c.participant, 0, 0)

		hi, hr, err := Plan(i, r, now)
		if err != nil {
			t.Fatal(err)
		}
		next, same := with(i, r, hi, hr)
		next.Tip++
		if err := Check(next, same, now); !errors.Is(err, ErrPair) {
			t.Errorf("%s then %s: planned for now and read one block later: got %v, want ErrPair", c.initiator, c.participant, err)
		}

		// fails reports whether a pair planned ahead by d fails Check at
		// some later moment before the participant's lock height.
		fails := func(d time.Duration) bool {
			hi, hr, err := Plan(i, r, now.Add(d))
			if err != nil {
				t.Fatal(err)
			}
			pi, pr := with(i, r, hi, hr)
			for dt := time.Duration(0); ; dt += time.Second {
				li, lr := later(pi, pr, dt)
				if lr.Tip > lr.LockHeight {
					return false
				}
				if Check(li, lr, li.ReadAt) != nil {
					return true
				}
			}
		}
		if fails(hold) {
			t.Errorf("%s then %s: a pair planned %v ahead fails at a later tip", c.initiator, c.participant, hold)
		}
		// The initiator's height is a whole block, so a pair can carry
		// more than was asked. Among the holds one block of the
		// initiator's chain below Hold, one fails.
		short := false
		for d := hold - time.Second; d >= 0 && d > hold-time.Duration(rules[c.initiator].spacing)*time.Second; d -= time.Second {
			short = short || fails(d)
		}
		if !short {
			t.Errorf("%s then %s: every pair planned less than %v ahead passes at every later tip", c.initiator, c.participant, hold)
		}
	}
	if Hold("ethereum", Soqucoin) != 0 || Hold(Soqucoin, "") != 0 {
		t.Error("a hold for a chain the table does not hold")
	}
}

// The terms a maker plans Hold ahead pass a taker's two checks when the taker
// reads each chain one block later, and a tip read ten minutes before the
// plan puts the participant's height further ahead by the blocks its chain
// can make in ten minutes.
func TestPlanCountsTheTimeSinceEachTipWasRead(t *testing.T) {
	i, r := side(Soqucoin, 288, 30), side(Litecoin, 0, 0)
	hi, hr, err := Plan(i, r, now.Add(Hold(Soqucoin, Litecoin)))
	if err != nil {
		t.Fatal(err)
	}
	ti, tr := with(i, r, hi, hr)
	ti.Tip++
	tr.Tip++
	if err := Room(ti, tr, now); err != nil {
		t.Errorf("the taker's Room one block later: %v", err)
	}
	if err := Check(ti, tr, now); err != nil {
		t.Errorf("the taker's Check one block later: %v", err)
	}

	_, fresh, err := Plan(i, r, now)
	if err != nil {
		t.Fatal(err)
	}
	old := r
	old.ReadAt = now.Add(-10 * time.Minute)
	_, stale, err := Plan(i, old, now)
	if err != nil {
		t.Fatal(err)
	}
	// 600 s at Litecoin's fast rate of 1.25 over 150 s is 5 blocks.
	if stale-fresh != 5 {
		t.Errorf("a Litecoin tip read 10 minutes earlier: %d blocks further, want 5", stale-fresh)
	}
	// A part of a second counts as a whole one: 119 s and 1 ns is the first
	// block, which 120 s at the fast rate makes.
	old.ReadAt = now.Add(-119*time.Second - time.Nanosecond)
	if _, part, err := Plan(i, old, now); err != nil || part-fresh != 1 {
		t.Errorf("a tip read 119 s and 1 ns earlier: %d blocks further (%v), want 1", part-fresh, err)
	}
	// Room counts the same time: the fresh plan's height fails it once the
	// tip is as old.
	pi, pr := with(i, old, hi, fresh)
	if err := Room(pi, pr, now); !errors.Is(err, ErrShort) {
		t.Errorf("Room with a tip read 119 s and 1 ns earlier: got %v, want ErrShort", err)
	}
}

// What Plan and Room cannot read is refused with ErrPair, each by the
// refusal named.
func TestPlanAndRoomRefuseWhatTheyCannotRead(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(i, r *Lock)
		want string
		room bool // Room reads the field too
	}{
		{"unknown initiator chain", func(i, _ *Lock) { i.Chain = "ethereum" }, "the initiator's chain", true},
		{"unknown participant chain", func(_, r *Lock) { r.Chain = "" }, "the participant's chain", true},
		{"initiator's depth below the floor", func(i, _ *Lock) { i.Depth = 29 }, "the initiator's depth", true},
		{"initiator's inclusion below the floor", func(i, _ *Lock) { i.Inclusion = 9 }, "the initiator's inclusion", true},
		{"participant's depth below the floor", func(_, r *Lock) { r.Depth = 11 }, "the participant's depth", true},
		{"participant's depth of 2^32", func(_, r *Lock) { r.Depth = limit }, "the participant's depth", true},
		{"participant's inclusion below the floor", func(_, r *Lock) { r.Inclusion = 5 }, "the participant's inclusion", true},
		{"participant's negative tip", func(_, r *Lock) { r.Tip = -1 }, "the participant's lock height", true},
		{"participant's tip of 2^32", func(_, r *Lock) { r.Tip = limit }, "the participant's lock height", true},
		{"participant's tip never read", func(_, r *Lock) { r.ReadAt = time.Time{} }, "the participant's tip was read at", true},
		{"participant's tip read after the plan", func(_, r *Lock) { r.ReadAt = now.Add(time.Nanosecond) }, "the participant's tip was read at", true},
		{"initiator's negative tip", func(i, _ *Lock) { i.Tip = -1 }, "the initiator's lock height", false},
		{"initiator's tip of 2^63 - 1", func(i, _ *Lock) { i.Tip = 1<<63 - 1 }, "the initiator's lock height", false},
		{"initiator's tip never read", func(i, _ *Lock) { i.ReadAt = time.Time{} }, "the initiator's tip was read at", false},
		{"initiator's tip read after the plan", func(i, _ *Lock) { i.ReadAt = now.Add(time.Nanosecond) }, "the initiator's tip was read at", false},
		{"initiator's tip read a year after the plan", func(i, _ *Lock) { i.ReadAt = now.Add(365 * 24 * time.Hour) }, "the initiator's tip was read at", false},
	} {
		i, r := side(Soqucoin, 288, 30), side(Litecoin, 0, 0)
		c.edit(&i, &r)
		_, _, err := Plan(i, r, now)
		if !errors.Is(err, ErrPair) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("Plan, %s: got %v, want ErrPair with %q", c.name, err, c.want)
		}
		r.LockHeight = r.Tip + 100_000
		err = Room(i, r, now)
		if c.room && (!errors.Is(err, ErrPair) || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("Room, %s: got %v, want ErrPair with %q", c.name, err, c.want)
		}
		if !c.room && err != nil {
			t.Errorf("Room, %s: got %v, and Room does not read it", c.name, err)
		}
	}

	// A lock height given to Plan is not read.
	i, r := side(Soqucoin, 288, 30), side(Litecoin, 0, 0)
	hi, hr, err := Plan(i, r, now)
	if err != nil {
		t.Fatal(err)
	}
	i.LockHeight, r.LockHeight = -5, limit
	if gi, gr, err := Plan(i, r, now); err != nil || gi != hi || gr != hr {
		t.Errorf("with lock heights set: %d, %d, %v; want %d, %d", gi, gr, err, hi, hr)
	}
	// Room's own refusals: a lock height out of range, and one at the tip,
	// where Soqucoin at 288 with an inclusion of 30 asks Litecoin for 335
	// blocks: ceil((318 * 90 + 7,200) * 1.25 / 150) is 299, and 2 * 18.
	pi, pr := with(side(Soqucoin, 288, 30), side(Litecoin, 0, 0), hi, limit)
	if err := Room(pi, pr, now); !errors.Is(err, ErrPair) || !strings.Contains(err.Error(), "is out of range") {
		t.Errorf("Room, a lock height of 2^32: got %v, want ErrPair", err)
	}
	pr.LockHeight = pr.Tip
	if err := Room(pi, pr, now); !errors.Is(err, ErrShort) || !strings.Contains(err.Error(), "0 blocks before its lock height, want 335 or more") {
		t.Errorf("Room, a lock height at the tip: got %v, want ErrShort naming 0 and 335", err)
	}
}

// A plan with either height at 500,000,000 is refused, and the same plan one
// block lower is returned: from that height on a chain reads a lock time as
// a time, and no contract carries it. No sum wraps on the way. Soqucoin at
// 288 then Litecoin plans 320 and 2,222 blocks ahead.
func TestPlanAtTheLimitOfHeights(t *testing.T) {
	const asHeight = "which a chain still reads as a height"
	i, r := side(Soqucoin, 288, 0), side(Litecoin, 0, 0)
	i.Tip, r.Tip = maxHeight-2_222, maxHeight-320
	hi, hr, err := Plan(i, r, now)
	if err != nil || hi != 499_999_999 || hr != 499_999_999 {
		t.Fatalf("both heights at 499,999,999: got %d, %d, %v", hi, hr, err)
	}
	i.Tip++
	if _, _, err := Plan(i, r, now); !errors.Is(err, ErrPair) || !strings.Contains(err.Error(), asHeight) {
		t.Errorf("the initiator's height at 500,000,000: got %v, want ErrPair", err)
	}
	i.Tip--
	r.Tip++
	if _, _, err := Plan(i, r, now); !errors.Is(err, ErrPair) || !strings.Contains(err.Error(), asHeight) {
		t.Errorf("the participant's height at 500,000,000: got %v, want ErrPair", err)
	}
	// Tips at the top of the range Check reads, and the largest figures the
	// bounds let through: nothing wraps, and each plan is refused.
	i.Tip, r.Tip = limit-1, limit-1
	if _, _, err := Plan(i, r, now); !errors.Is(err, ErrPair) || !strings.Contains(err.Error(), "is out of range") {
		t.Errorf("tips of 2^32 - 1: got %v, want ErrPair for a height out of range", err)
	}
	big := Lock{Chain: Bitcoin, Tip: limit - 1, ReadAt: time.Unix(0, 0), Depth: limit - 1, Inclusion: limit - 1}
	if _, _, err := Plan(big, big, now); !errors.Is(err, ErrPair) || !strings.Contains(err.Error(), "is out of range") {
		t.Errorf("the largest figures: got %v, want ErrPair for a height out of range", err)
	}
}
