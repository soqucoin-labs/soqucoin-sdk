// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

// Package lockpair checks the two lock heights of a cross-chain swap against
// each other, in time.
//
// A swap has two contracts. The initiator holds the secret and funds the
// first, lock I, on chain I. The participant funds the second, lock R, on
// chain R. The initiator claims lock R and so shows the secret; the
// participant then claims lock I with it. Each contract pays its funder back
// from its lock height. If lock I's refund becomes valid too soon after lock
// R's, the initiator can claim lock R late, refund lock I, and keep both.
// Each package of the SDK checks its own contract's lock height against its
// own chain's tip; this package relates the two.
//
// The rule is stated in time, since the two chains make blocks at different
// rates. The participant needs, on chain I, the time to see the secret, to
// broadcast its claim, to get the claim into a block and to bury it at the
// claim's depth before lock I's height. The initiator can delay the secret
// until lock R's height is reached and its refund or a claim is in a block.
// Check refuses the pair unless
//
//	(T_I - tip_I - depth_I - incl_I) * spacing_I / fast_I - elapsed
//	    >= (max(T_R - tip_R, 0) + incl_R) * spacing_R * slow_R + React
//
// T is a lock height, tip the chain's tip, depth the confirmations the claim
// of lock I is to lie below T_I, incl the blocks allowed for a spend to get
// into a block, spacing the chain's target block interval, fast and slow how
// much faster or slower than its target a chain may run while the swap is
// open, and elapsed the time since tip_I was read. The left side is the least
// time the participant has; the right side is the most time before the
// secret is shown, if it is ever shown, and React is the participant's own
// time to notice it and broadcast.
//
// Check is the safety rule. Room is the rule that the swap can complete at
// all: the participant's lock height far enough from its tip for both locks
// to gain their depth. Plan returns the smallest pair of lock heights that
// passes both, and Hold the least time ahead to plan it for.
//
// Every factor has a floor in this package. A depth or an inclusion of zero
// selects the floor, and less than the floor is refused. The rates and React
// are not settable.
package lockpair

import (
	"errors"
	"fmt"
	"math"
	"time"
)

// Chain names a chain the table holds. The three other chains use the names
// of package otherchain.
type Chain string

const (
	Soqucoin Chain = "soqucoin"
	Bitcoin  Chain = "bitcoin"
	Litecoin Chain = "litecoin"
	Dogecoin Chain = "dogecoin"
)

// ErrPair reports a pair of locks that breaks the rule, and a lock this
// package cannot read: an unknown chain, a value out of range, a depth or an
// inclusion below the floor, or a tip read at an unknown time.
var ErrPair = errors.New("lockpair: the participant's lock does not end early enough before the initiator's")

// React is the time the participant allows itself to notice the secret and
// broadcast its claim.
const React = time.Hour

// ratio is a factor num/den.
type ratio struct{ num, den int64 }

// rule holds the figures of one chain.
type rule struct {
	// spacing is the target block interval in seconds.
	spacing int64
	// fast and slow are how much faster or slower than its target the
	// chain may run while a swap is open.
	fast, slow ratio
	// depth and incl are the floors of a claim's depth and of the blocks
	// allowed for a spend to get into a block.
	depth, incl int64
}

// The target spacings are read from each node's main network parameters:
// Soqucoin src/chainparams.cpp line 246 (main at 6b55bcd6e), Bitcoin Core
// v32.1 src/kernel/chainparams.cpp line 128, Litecoin Core v0.21.5.8
// src/chainparams.cpp line 87, Dogecoin Core v1.14.9 src/chainparams.cpp line
// 90. Their test networks have the same spacing; a regtest chain makes blocks
// on demand, and the main network's figures are used for it too.
//
// The rates are allowances. Soqucoin has produced 1.40 times its target
// blocks over a day, so its fast rate is 1.5. Bitcoin's later lock in a
// short swap holds about a hundred blocks, whose time varies by about ten
// per cent with no change in hashrate, so its fast rate is 1.5 as well;
// Litecoin and Dogecoin locks hold several hundred blocks, and 1.25 is beyond
// three standard deviations there. Every chain may run 1.5 times slower.
//
// The depth floors are the lowest depths the SDK audits at: 30 on Soqucoin
// for the smallest amounts (htlc.MinDepth), and otherchain.MinDepth on the
// other three. The inclusion floors are the blocks a spend is allowed under
// fee pressure.
var rules = map[Chain]rule{
	Soqucoin: {spacing: 60, fast: ratio{3, 2}, slow: ratio{3, 2}, depth: 30, incl: 10},
	Bitcoin:  {spacing: 600, fast: ratio{3, 2}, slow: ratio{3, 2}, depth: 6, incl: 3},
	Litecoin: {spacing: 150, fast: ratio{5, 4}, slow: ratio{3, 2}, depth: 12, incl: 6},
	Dogecoin: {spacing: 60, fast: ratio{5, 4}, slow: ratio{3, 2}, depth: 60, incl: 10},
}

// MinInclusion returns the chain's inclusion floor: the fewest blocks Check
// takes as a spend's allowance to get into a block, 10 on Soqucoin, 3 on
// Bitcoin, 6 on Litecoin and 10 on Dogecoin. otherchain.Redeem broadcasts a
// claim of a lock on Bitcoin, Litecoin or Dogecoin only while the tip leaves
// its depth and at least this many blocks before the lock height; htlc.Claim
// on Soqucoin takes the inclusion its caller gives, from 1. For a chain the
// package does not know no allowance is enough.
func MinInclusion(c Chain) int64 {
	if r, ok := rules[c]; ok {
		return r.incl
	}
	return math.MaxInt64
}

// limit bounds every height, tip, depth and inclusion. The time since tip_I
// was read is a time.Duration, which holds less than 2^34 seconds. No product
// below leaves int64.
const limit = int64(1) << 32

// Lock is one contract of a swap as a party read it.
type Lock struct {
	Chain Chain
	// LockHeight is the height from which the funder's refund is valid.
	LockHeight int64
	// Tip is the chain's tip when the lock was read.
	Tip int64
	// ReadAt is when Tip was read. Check reads it on the initiator's lock
	// only; a participant's tip read earlier only makes the check stricter.
	// Room reads it on the participant's lock, where an older tip leaves
	// fewer blocks than it shows, and Plan on both. Pass the value time.Now returned, unaltered: a time stored and read
	// back, or passed through UTC or Round, loses its monotonic reading, and
	// a wall clock set back then shortens the elapsed time.
	ReadAt time.Time
	// Depth is the confirmations the participant's claim of the initiator's
	// lock is to lie below its lock height: the depth of the terms on
	// Soqucoin, otherchain.MinDepth on the other chains. Check reads it on
	// the initiator's lock only. Zero selects the chain's floor, 30 on
	// Soqucoin, where terms with a zero depth wait htlc.MinDepth, 288 with no
	// lines: resolve the terms' depth before you pass it.
	//
	// Room and Plan read it on the participant's lock as well: the
	// confirmations the initiator waits for on that lock before it claims,
	// and that its claim is to lie below the lock height.
	Depth int64
	// Inclusion is the blocks allowed for a spend to get into a block on
	// the lock's chain: on the initiator's lock, the inclusion the
	// participant will claim with; on the participant's, the blocks its
	// refund or a claim takes once its lock height is reached.
	Inclusion int64
}

// figure returns v, or floor when v is zero, and refuses a value below the
// floor or out of range.
func figure(name string, v, floor int64) (int64, error) {
	if v == 0 {
		return floor, nil
	}
	if v < floor || v >= limit {
		return 0, fmt.Errorf("%w: %s %d, want %d or more and below 2^32", ErrPair, name, v, floor)
	}
	return v, nil
}

// heights refuses a lock height or a tip out of range.
func heights(who string, l Lock) error {
	if l.LockHeight < 0 || l.LockHeight >= limit || l.Tip < 0 || l.Tip >= limit {
		return fmt.Errorf("%w: the %s's lock height %d or tip %d is out of range", ErrPair, who, l.LockHeight, l.Tip)
	}
	return nil
}

// Check refuses with ErrPair a participant's lock that does not end early
// enough before the initiator's, at the moment now. See the package comment
// for the rule.
func Check(initiator, participant Lock, now time.Time) error {
	ri, ok := rules[initiator.Chain]
	if !ok {
		return fmt.Errorf("%w: the initiator's chain %q is not known", ErrPair, initiator.Chain)
	}
	rr, ok := rules[participant.Chain]
	if !ok {
		return fmt.Errorf("%w: the participant's chain %q is not known", ErrPair, participant.Chain)
	}
	if err := heights("initiator", initiator); err != nil {
		return err
	}
	if err := heights("participant", participant); err != nil {
		return err
	}
	depthI, err := figure("the initiator's depth", initiator.Depth, ri.depth)
	if err != nil {
		return err
	}
	inclI, err := figure("the initiator's inclusion", initiator.Inclusion, ri.incl)
	if err != nil {
		return err
	}
	inclR, err := figure("the participant's inclusion", participant.Inclusion, rr.incl)
	if err != nil {
		return err
	}
	if initiator.ReadAt.IsZero() || initiator.ReadAt.After(now) {
		return fmt.Errorf("%w: the initiator's tip was read at %v, want a time at or before %v", ErrPair, initiator.ReadAt, now)
	}
	// A part of a second counts as a whole one, so the rule never takes
	// more room than the participant has.
	since := now.Sub(initiator.ReadAt)
	elapsed := int64(since / time.Second)
	if since%time.Second != 0 {
		elapsed++
	}

	// Both sides are multiplied by fast_I.num * slow_R.den, which is
	// positive, so the comparison is exact in integers.
	blocksI := initiator.LockHeight - initiator.Tip - depthI - inclI
	blocksR := max(participant.LockHeight-participant.Tip, 0) + inclR
	scale := ri.fast.num * rr.slow.den
	left := blocksI*ri.spacing*ri.fast.den*rr.slow.den - elapsed*scale
	right := blocksR*rr.spacing*rr.slow.num*ri.fast.num + int64(React/time.Second)*scale
	if left < right {
		return fmt.Errorf("%w: the initiator's lock leaves the participant %s to claim, and the participant's lock can hold the secret back %s",
			ErrPair, hours(left, scale), hours(right, scale))
	}
	return nil
}

// hours writes seconds*scale as hours, for an error.
func hours(scaled, scale int64) string {
	return fmt.Sprintf("%.1f h", float64(scaled)/float64(scale)/3600)
}
