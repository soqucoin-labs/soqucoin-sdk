package otherchain

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

// farInitiator is a Soqucoin initiator's lock read now whose lock height is
// far enough ahead for any participant's lock of these tests.
func farInitiator() lockpair.Lock {
	return lockpair.Lock{Chain: lockpair.Soqucoin, LockHeight: 1 << 31, Tip: 0, ReadAt: time.Now(), Depth: 288, Inclusion: 30}
}

// soqInitiator is a Soqucoin initiator's lock at the 288 tier, left blocks
// before its lock height when it was read at readAt.
func soqInitiator(left int64, readAt time.Time) lockpair.Lock {
	return lockpair.Lock{Chain: lockpair.Soqucoin, LockHeight: 131_000 + left, Tip: 131_000, ReadAt: readAt, Depth: 288, Inclusion: 30}
}

// The initiator's SOQ lock leaves 400 blocks, about 400 minutes, after the
// participant's audit; the participant's lock is 200 blocks ahead, about 500
// minutes on Litecoin. Every check passed before: the initiator could refund
// the SOQ at its lock height and then claim this contract. Participate refuses
// the pair after the chain check, before anything is signed, on each chain.
func TestParticipateRefusesALockThatEndsAfterTheInitiators(t *testing.T) {
	ctx := context.Background()
	for _, chain := range []Chain{Bitcoin, Litecoin, Dogecoin} {
		f := newFixture(t, chain) // lock height 1,500
		c := f.lock.Contract
		n := walletAt(t, f, int64(c.LockTime)-200)
		_, err := Participate(ctx, n, f.p, c.SecretHash, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, soqInitiator(400, time.Now()), nil)
		if !errors.Is(err, lockpair.ErrPair) || strings.Join(n.calls, " ") != "getblockchaininfo getblockhash" {
			t.Errorf("%s: got %v after %v, want lockpair.ErrPair after the chain check alone", chain, err, n.calls)
		}
	}
}

// A SOQ lock far enough ahead passes and the funding is sent. The same lock
// read too long ago is refused: the SOQ chain may have moved since.
func TestParticipateFundsAPairWithTheMargin(t *testing.T) {
	ctx := context.Background()
	for _, chain := range []Chain{Bitcoin, Litecoin, Dogecoin} {
		f := newFixture(t, chain)
		c := f.lock.Contract
		// Participant: (200 + 3) * 600 * 1.5 + 3,600 = 186,300 s on Bitcoin,
		// the most of the three; SOQ: (5,000 - 318) * 40 = 187,280 s.
		n := walletAt(t, f, int64(c.LockTime)-200)
		if _, err := Participate(ctx, n, f.p, c.SecretHash, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, soqInitiator(5_000, time.Now()), nil); err != nil || !called(n, "sendrawtransaction") {
			t.Errorf("%s: got %v after %v, want the funding sent", chain, err, n.calls)
		}
		n = walletAt(t, f, int64(c.LockTime)-200)
		stale := soqInitiator(5_000, time.Now().Add(-52*time.Hour))
		if _, err := Participate(ctx, n, f.p, c.SecretHash, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, stale, nil); !errors.Is(err, lockpair.ErrPair) || called(n, "createrawtransaction") {
			t.Errorf("%s, the SOQ tip read 52 hours ago: got %v after %v, want lockpair.ErrPair before the funding is built", chain, err, n.calls)
		}
	}
}

// The chain names of lockpair are this package's, so Participate passes its
// own chain as the participant's.
func TestLockPairNamesThisPackagesChains(t *testing.T) {
	for _, c := range []struct {
		own  Chain
		pair lockpair.Chain
	}{{Bitcoin, lockpair.Bitcoin}, {Litecoin, lockpair.Litecoin}, {Dogecoin, lockpair.Dogecoin}} {
		if string(c.own) != string(c.pair) {
			t.Errorf("otherchain %q against lockpair %q", c.own, c.pair)
		}
	}
}

// lockpair's floor of the depth on each chain is the depth Audit and Redeem
// use here, MinDepth: one below it is refused, and it passes.
func TestLockPairDepthFloorIsMinDepth(t *testing.T) {
	soq := lockpair.Lock{Chain: lockpair.Soqucoin, LockHeight: 131_010, Tip: 131_000}
	for _, chain := range []Chain{Bitcoin, Litecoin, Dogecoin} {
		initiator := lockpair.Lock{Chain: lockpair.Chain(chain), LockHeight: 1_000_000, Tip: 0, ReadAt: time.Now(), Depth: MinDepth(chain)}
		if err := lockpair.Check(initiator, soq, time.Now()); err != nil {
			t.Errorf("%s at MinDepth: %v", chain, err)
		}
		initiator.Depth--
		if err := lockpair.Check(initiator, soq, time.Now()); !errors.Is(err, lockpair.ErrPair) {
			t.Errorf("%s one below MinDepth: got %v, want lockpair.ErrPair", chain, err)
		}
	}
}

// The node's wallet is not bounded in time, so the pair is checked again
// once the funding is signed. The initiator's tip was read so that one second
// of the margin is left; a wallet that takes two seconds to sign leaves the
// funding unsent.
func TestParticipateChecksThePairAgainAfterTheWalletSigned(t *testing.T) {
	f := newFixture(t, Bitcoin)
	c := f.lock.Contract
	n := walletAt(t, f, int64(c.LockTime)-200)
	sign := n.answers["signrawtransactionwithwallet"]
	n.answers["signrawtransactionwithwallet"] = func(p []interface{}) (interface{}, error) {
		time.Sleep(2 * time.Second)
		return sign(p)
	}
	// SOQ 5,000 blocks against Bitcoin 200 leaves 980 seconds (see above).
	initiator := soqInitiator(5_000, time.Now().Add(-978*time.Second))
	_, err := Participate(context.Background(), n, f.p, c.SecretHash, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, initiator, nil)
	if !errors.Is(err, lockpair.ErrPair) || !called(n, "signrawtransactionwithwallet") || called(n, "sendrawtransaction") {
		t.Errorf("got %v after %v, want lockpair.ErrPair after the wallet signed and nothing sent", err, n.calls)
	}
}
