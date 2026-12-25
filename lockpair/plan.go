// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package lockpair

import (
	"errors"
	"fmt"
	"time"
)

// ErrShort reports a participant's lock whose height is too near its chain's
// tip for the swap to complete. Room protects no coin; Check does. A pair
// that passes Check and fails Room leaves too little time for the claims,
// and a swap under it is expected to end in both refunds.
var ErrShort = errors.New("lockpair: the participant's lock leaves too few blocks for the swap to complete")

// maxHeight is the largest lock height Plan returns. From 500,000,000 on,
// each of the four chains reads a lock time as a time, and no contract of
// the SDK carries such a height (htlc.MaxLockHeight, and the same line in
// package otherchain).
const maxHeight int64 = 499_999_999

// plan holds the figures Room and Plan resolve from a pair.
type plan struct {
	ri, rr                       rule
	depthI, inclI, depthR, inclR int64
	// need is the fewest blocks between the participant's tip and its lock
	// height.
	need int64
}

// seconds returns d in whole seconds, a part of one counting as a whole.
func seconds(d time.Duration) int64 {
	s := int64(d / time.Second)
	if d%time.Second != 0 {
		s++
	}
	return s
}

// resolve reads the figures of a pair and computes the blocks the swap needs
// on the participant's chain at the moment now.
func resolve(initiator, participant Lock, now time.Time) (plan, error) {
	var p plan
	var ok bool
	if p.ri, ok = rules[initiator.Chain]; !ok {
		return p, fmt.Errorf("%w: the initiator's chain %q is not known", ErrPair, initiator.Chain)
	}
	if p.rr, ok = rules[participant.Chain]; !ok {
		return p, fmt.Errorf("%w: the participant's chain %q is not known", ErrPair, participant.Chain)
	}
	var err error
	if p.depthI, err = figure("the initiator's depth", initiator.Depth, p.ri.depth); err != nil {
		return p, err
	}
	if p.inclI, err = figure("the initiator's inclusion", initiator.Inclusion, p.ri.incl); err != nil {
		return p, err
	}
	if p.depthR, err = figure("the participant's depth", participant.Depth, p.rr.depth); err != nil {
		return p, err
	}
	if p.inclR, err = figure("the participant's inclusion", participant.Inclusion, p.rr.incl); err != nil {
		return p, err
	}
	if err := heights("participant", participant); err != nil {
		return p, err
	}
	if participant.ReadAt.IsZero() || participant.ReadAt.After(now) {
		return p, fmt.Errorf("%w: the participant's tip was read at %v, want a time at or before %v", ErrPair, participant.ReadAt, now)
	}
	// The time until the initiator can claim: the initiator's lock gains its
	// depth on a slow chain, each party reacts once, and the participant's
	// tip is as old as its read. Chain R may make blocks at its fast rate
	// all that time. Numerator and denominator carry slow_I.den and
	// fast_R.den, so the division rounds up exactly.
	wait := (p.depthI+p.inclI)*p.ri.spacing*p.ri.slow.num +
		(2*int64(React/time.Second)+seconds(now.Sub(participant.ReadAt)))*p.ri.slow.den
	den := p.ri.slow.den * p.rr.fast.den * p.rr.spacing
	p.need = (wait*p.rr.fast.num+den-1)/den + 2*(p.depthR+p.inclR)
	return p, nil
}

// Room refuses with ErrShort a participant's lock whose height is too near
// its chain's tip for the swap to complete, at the moment now. It is the
// initiator's check before it funds, and a party's check of terms it has just
// read:
//
//	T_R - tip_R >= ceil(((depth_I + incl_I) * spacing_I * slow_I + 2 * React + elapsed)
//	                    * fast_R / spacing_R)  +  2 * (depth_R + incl_R)
//
// The first term is the blocks chain R can make while the initiator's lock
// gets into a block and gains its depth, each party reacts once, and for the
// time elapsed since tip_R was read. The second is the participant's lock
// getting into a block and gaining its depth, then the same again before its
// height, which the initiator's claim needs.
//
// Room reads the chain, depth and inclusion of both locks and the lock
// height, tip and read time of the participant's. It is right at the moment
// of the terms. Once the initiator's lock has its depth the first term is
// behind the swap, and Room refuses pairs that are still good: a participant
// about to fund runs Check. A lock Room cannot read is refused with ErrPair.
func Room(initiator, participant Lock, now time.Time) error {
	p, err := resolve(initiator, participant, now)
	if err != nil {
		return err
	}
	if left := participant.LockHeight - participant.Tip; left < p.need {
		return fmt.Errorf("%w: %d blocks before its lock height, want %d or more", ErrShort, left, p.need)
	}
	return nil
}

// Plan returns the smallest pair of lock heights that passes Room and Check
// at the moment at, from the two tips. It reads the chain, tip, read time,
// depth and inclusion of each lock and no lock height. One block less on the
// participant's height fails Room, and one less on the initiator's fails
// Check.
//
// A pair planned for the moment the tips were read fails Check as soon as the
// initiator's chain makes a block. Plan for a later moment: the time ahead
// counts as time since the read, so the pair passes Check at every moment up
// to at with the same tips, and with any later tips up to the blocks the
// initiator's chain makes in that time at its fast rate. Hold returns the
// least time ahead to plan for.
//
// The heights are only as good as the figures. A party that waits a larger
// depth or allows a larger inclusion than the planner refuses the pair, so a
// maker plans with the figures its takers check with. Soqucoin's depth
// follows the amount: pass what htlc.MinDepth resolves.
//
// Plan refuses with ErrPair what it cannot read, and a pair with a height of
// 500,000,000 or more, which a chain reads as a time and no contract carries.
func Plan(initiator, participant Lock, at time.Time) (initiatorHeight, participantHeight int64, err error) {
	initiator.LockHeight, participant.LockHeight = 0, 0
	p, err := resolve(initiator, participant, at)
	if err != nil {
		return 0, 0, err
	}
	if initiator.ReadAt.IsZero() || initiator.ReadAt.After(at) {
		return 0, 0, fmt.Errorf("%w: the initiator's tip was read at %v, want a time at or before %v", ErrPair, initiator.ReadAt, at)
	}
	participant.LockHeight = participant.Tip + p.need

	// The least blocks above its depth and inclusion that Check asks of the
	// initiator's lock, in Check's own integers.
	scale := p.ri.fast.num * p.rr.slow.den
	right := (p.need+p.inclR)*p.rr.spacing*p.rr.slow.num*p.ri.fast.num +
		(int64(React/time.Second)+seconds(at.Sub(initiator.ReadAt)))*scale
	per := p.ri.spacing * p.ri.fast.den * p.rr.slow.den
	initiator.LockHeight = initiator.Tip + p.depthI + p.inclI + (right+per-1)/per

	// No pair leaves Plan that Check refuses. Check also refuses an
	// initiator's tip out of range, whatever the sum above came to. The
	// participant's height is the least Room passes by the line that set it.
	if err := Check(initiator, participant, at); err != nil {
		return 0, 0, err
	}
	if initiator.LockHeight > maxHeight || participant.LockHeight > maxHeight {
		return 0, 0, fmt.Errorf("%w: the plan's lock heights %d and %d, want %d or less, which a chain still reads as a height",
			ErrPair, initiator.LockHeight, participant.LockHeight, maxHeight)
	}
	return initiator.LockHeight, participant.LockHeight, nil
}

// Hold returns the least time ahead of the reads to plan a pair for, so that
// it still passes Check with the tips of any later moment up to the
// participant's lock height, while both chains stay inside their allowances:
// one block of the initiator's chain at its fast rate and one of the
// participant's at its slow rate, 940 seconds for Soqucoin against Bitcoin
// and 138 for Dogecoin against Soqucoin. A block can arrive the moment after
// a tip is read, and the other chain's next block can be a whole interval
// away; over longer times the allowances themselves keep the pair passing. A
// planner adds the time it allows the other party to answer. For a chain the
// package does not know it returns zero, and Plan refuses that chain.
func Hold(initiator, participant Chain) time.Duration {
	ri, ok := rules[initiator]
	rr, ok2 := rules[participant]
	if !ok || !ok2 {
		return 0
	}
	den := ri.fast.num * rr.slow.den
	num := ri.spacing*ri.fast.den*rr.slow.den + rr.spacing*rr.slow.num*ri.fast.num
	return time.Duration((num+den-1)/den) * time.Second
}
