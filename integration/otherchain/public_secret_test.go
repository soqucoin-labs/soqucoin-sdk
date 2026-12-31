//go:build integration

package otherchain_test

import (
	"crypto/sha256"
	"errors"
	"regexp"
	"strconv"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
)

// refundRaw signs by hand a refund of lock that pays fee, with sequence
// 0xfffffffe, which does not signal replacement, and with selector, as raw
// script, where the package's builder writes OP_0: the form a funder can sign
// who does not use that builder.
func refundRaw(t *testing.T, lock otherchain.Lock, k otherchain.Key, selector []byte, fee int64, to []byte) *otherchain.Tx {
	t.Helper()
	contract, err := lock.Contract.Script()
	if err != nil {
		t.Fatal(err)
	}
	tx := &otherchain.Tx{
		Version:  2,
		Inputs:   []otherchain.TxIn{{Prev: lock.OutPoint, Sequence: 0xfffffffe}},
		Outputs:  []otherchain.TxOut{{Value: lock.Value - fee, Script: to}},
		LockTime: lock.Contract.LockTime,
	}
	digest, err := otherchain.SignatureHash(tx, 0, contract)
	if err != nil {
		t.Fatal(err)
	}
	s := append(push(k.Sign(digest)), push(k.PublicKey())...)
	tx.Inputs[0].ScriptSig = append(append(s, selector...), push(contract)...)
	return tx
}

// childRaw signs by hand a spend of parent's output 0, a key-hash output of
// k, that pays fee and returns the rest to the same script.
func childRaw(t *testing.T, parent *otherchain.Tx, k otherchain.Key, fee int64) *otherchain.Tx {
	t.Helper()
	id, err := parent.ID()
	if err != nil {
		t.Fatal(err)
	}
	out := parent.Outputs[0]
	tx := &otherchain.Tx{
		Version: 2,
		Inputs:  []otherchain.TxIn{{Prev: otherchain.OutPoint{TxID: id}, Sequence: 0xfffffffe}},
		Outputs: []otherchain.TxOut{{Value: out.Value - fee, Script: out.Script}},
	}
	digest, err := otherchain.SignatureHash(tx, 0, out.Script)
	if err != nil {
		t.Fatal(err)
	}
	tx.Inputs[0].ScriptSig = append(push(k.Sign(digest)), push(k.PublicKey())...)
	return tx
}

// atLockHeight funds a contract on a new secret whose lock height is MinDepth
// + 1 blocks above the tip, the nearest Participate takes, and mines to short
// blocks below that height.
func (c *caseRun) atLockHeight(r *regtest, short int64) ([32]byte, otherchain.Lock) {
	r.t.Helper()
	s, hash := newSecret()
	l := c.fund(r, hash, caseAmount, c.depth+1)
	r.mineTo(int64(l.Contract.LockTime) - short)
	return s, l
}

// publicSecret claims with a secret that is already public, where Redeem
// keeps its margin and has no answer but a refusal.
//
// One block below the lock height, and two blocks past it, with no spend
// waiting, RedeemPublicSecret sends the claim and the next block holds it, on
// each chain.
//
// At the lock height the funder's refund waits, signed with sequence
// 0xfffffffe, which does not signal replacement. Bitcoin Core 32.1 takes a
// claim that pays more in its place: RedeemPublicSecret at a rate below the
// refund's sends one, and the next block holds it. A refund whose fee puts
// the claim above the chain's ceiling is refused with ErrNoReplacement, and
// replaced at the rate that refusal names. A refund with a child that pays
// far more than it is replaced for the fees of the two and the node's
// increment. A claim to a bare multisig script, which the node counts at 420
// bytes, replaces the refund at a fee for that size, and Raise adds the
// increment for that size to such a claim. A refund that carries the secret
// as its selector is replaced as any other. Litecoin Core 0.21.5.8 and
// Dogecoin Core 1.14.9 keep a waiting refund over a claim that pays more, so
// there RedeemPublicSecret refuses and sends nothing.
func (c *caseRun) publicSecret(t *testing.T) {
	r := c.r.on(t)
	to := payTo(t, c.claimKey)
	redeem := func(l otherchain.Lock, s [32]byte, rate int64) (string, error) {
		return otherchain.RedeemPublicSecret(c.ctx, r.rpc, r.p, l, s, c.claimKey, to, rate, nil)
	}
	mined := func(what, id string, s [32]byte, l otherchain.Lock) {
		t.Helper()
		r.mine(1)
		if r.confs(id) != 1 {
			t.Fatalf("%s: %s is not in the next block", what, id)
		}
		if got, err := otherchain.ExtractSecret(c.ctx, r.rpc, r.p, id, l); err != nil || got != s {
			t.Fatalf("%s: the secret from the claim: %x, %v", what, got, err)
		}
	}

	for _, short := range []int64{1, -2} {
		s, l := c.atLockHeight(r, short)
		if _, err := otherchain.Redeem(c.ctx, r.rpc, r.p, l, s, c.claimKey, to, c.rate, inclusion(c.chain), nil); !errors.Is(err, otherchain.ErrLockTooNear) {
			t.Fatalf("Redeem %d blocks below the lock height: %v, want ErrLockTooNear", short, err)
		}
		id, err := redeem(l, s, c.rate)
		if err != nil || !r.inMempool(id) {
			t.Fatalf("RedeemPublicSecret %d blocks below the lock height: %q, %v", short, id, err)
		}
		mined("with no spend waiting", id, s, l)
	}

	// The refund pays twice the rate the claim is given, counted for 400
	// bytes, which is more than the size of either spend.
	s, l := c.atLockHeight(r, 0)
	refund := refundRaw(t, l, c.refundKey, []byte{0x00}, 2*c.rate*400/1000, payTo(t, c.refundKey))
	waiting, err := refund.ID()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.send(refund); err != nil || !r.inMempool(waiting) {
		t.Fatalf("the refund with sequence 0xfffffffe at the lock height: %v", err)
	}
	if c.chain != otherchain.Bitcoin {
		if id, err := redeem(l, s, 20*c.rate); !errors.Is(err, otherchain.ErrNoReplacement) || id != "" {
			t.Fatalf("RedeemPublicSecret over a waiting refund: %q, %v, want ErrNoReplacement", id, err)
		}
		// The node's own answer to a claim that pays ten times the refund.
		claim := spendRaw(t, l, c.claimKey, nil, append(push(s[:]), 0x51), 20*c.rate*400/1000, to)
		refused(t, r.send(claim), "txn-mempool-conflict")
		if cid, err := claim.ID(); err != nil || r.inMempool(cid) || !r.inMempool(waiting) {
			t.Fatalf("the mempool does not hold the refund in place of the claim: %v", err)
		}
		r.mine(1)
		if _, err := redeem(l, s, 20*c.rate); !errors.Is(err, otherchain.ErrSpent) {
			t.Fatalf("RedeemPublicSecret once the refund is in a block: %v, want ErrSpent", err)
		}
		return
	}

	id, err := redeem(l, s, c.rate)
	if err != nil {
		t.Fatalf("RedeemPublicSecret over a waiting refund: %v", err)
	}
	if r.inMempool(waiting) || !r.inMempool(id) {
		t.Fatal("the claim did not take the waiting refund's place")
	}
	if paid, over := l.Value-r.paid(id, to), l.Value-refund.Outputs[0].Value; paid <= over || paid > 2*over {
		t.Fatalf("the claim pays %d over a refund that paid %d", paid, over)
	}
	if again, err := redeem(l, s, 20*c.rate); !errors.Is(err, otherchain.ErrClaimWaiting) || again != "" || !r.inMempool(id) {
		t.Fatalf("RedeemPublicSecret over the waiting claim: %q, %v, want ErrClaimWaiting", again, err)
	}
	mined("over a waiting refund", id, s, l)
	if _, err := otherchain.Refund(c.ctx, r.rpc, r.p, l, c.refundKey, payTo(t, c.refundKey), 20*c.rate, nil); !errors.Is(err, otherchain.ErrSpent) {
		t.Fatalf("Refund after the claim is mined: %v, want ErrSpent", err)
	}

	// The refund pays 1,000,000, above 3,000,000 per 1,000 bytes.
	s, l = c.atLockHeight(r, 0)
	refund = refundRaw(t, l, c.refundKey, []byte{0x00}, 1_000_000, payTo(t, c.refundKey))
	if waiting, err = refund.ID(); err != nil {
		t.Fatal(err)
	}
	if err := r.send(refund); err != nil {
		t.Fatalf("the refund that pays 1,000,000: %v", err)
	}
	id, err = redeem(l, s, c.rate)
	if !errors.Is(err, otherchain.ErrNoReplacement) || id != "" || !r.inMempool(waiting) {
		t.Fatalf("RedeemPublicSecret over a refund above the ceiling: %q, %v, want ErrNoReplacement", id, err)
	}
	named := regexp.MustCompile(`replaced at ([0-9]+) per`).FindStringSubmatch(err.Error())
	if named == nil {
		t.Fatalf("the refusal names no rate: %v", err)
	}
	rate, err := strconv.ParseInt(named[1], 10, 64)
	if err != nil || rate <= 1_000_000 {
		t.Fatalf("the refusal names the rate %q", named[1])
	}
	if id, err = redeem(l, s, rate-1); !errors.Is(err, otherchain.ErrNoReplacement) || id != "" {
		t.Fatalf("RedeemPublicSecret one unit below the rate named: %q, %v", id, err)
	}
	if id, err = redeem(l, s, rate); err != nil || r.inMempool(waiting) || !r.inMempool(id) {
		t.Fatalf("RedeemPublicSecret at the rate named, %d: %v", rate, err)
	}
	mined("at the rate the refusal named", id, s, l)

	// The refund pays 30,000 and its child 280,000, at a rate far above the
	// refund's. The claim replaces the two for their fees and the node's
	// increment. Priced as if the refund's size had paid all those fees, it
	// would be above the ceiling and refused.
	s, l = c.atLockHeight(r, 0)
	refund = refundRaw(t, l, c.refundKey, []byte{0x00}, 30_000, payTo(t, c.refundKey))
	if waiting, err = refund.ID(); err != nil {
		t.Fatal(err)
	}
	child := childRaw(t, refund, c.refundKey, 280_000)
	below, err := child.ID()
	if err != nil {
		t.Fatal(err)
	}
	for _, tx := range []*otherchain.Tx{refund, child} {
		if err := r.send(tx); err != nil {
			t.Fatalf("the refund and its child: %v", err)
		}
	}
	if id, err = redeem(l, s, c.rate); err != nil || r.inMempool(waiting) || r.inMempool(below) || !r.inMempool(id) {
		t.Fatalf("RedeemPublicSecret over a refund with a child: %q, %v", id, err)
	}
	if paid := l.Value - r.paid(id, to); paid <= 310_000 || paid > 310_100 {
		t.Fatalf("the claim pays %d over a refund and a child that paid 310,000", paid)
	}
	mined("over a refund with a child", id, s, l)

	// The claim pays a bare multisig script, one key of one. Bitcoin Core
	// counts 21 signature operations in it and 20 bytes for each, so it
	// counts the claim at 420 bytes where it has fewer. The claim replaces a
	// refund that pays 30,000 at a rate above the refund's for 420 bytes.
	multi := append(append([]byte{0x51}, push(c.claimKey.PublicKey())...), 0x51, 0xae)
	s, l = c.atLockHeight(r, 0)
	refund = refundRaw(t, l, c.refundKey, []byte{0x00}, 30_000, payTo(t, c.refundKey))
	if waiting, err = refund.ID(); err != nil {
		t.Fatal(err)
	}
	if err := r.send(refund); err != nil {
		t.Fatalf("the refund that pays 30,000: %v", err)
	}
	raw, err := refund.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	id, err = otherchain.RedeemPublicSecret(c.ctx, r.rpc, r.p, l, s, c.claimKey, multi, c.rate, nil)
	if err != nil || r.inMempool(waiting) || !r.inMempool(id) {
		t.Fatalf("RedeemPublicSecret to a multisig script over a waiting refund: %q, %v", id, err)
	}
	least := 30_000 * 420 / int64(len(raw))
	paid := l.Value - r.paid(id, multi)
	if paid <= least || paid > least+200 {
		t.Fatalf("the claim to a multisig script pays %d over a refund of %d bytes that paid 30,000, want just above %d", paid, len(raw), least)
	}
	mined("to a multisig script over a waiting refund", id, s, l)

	// A claim to that script at a low rate, with no refund waiting, raised
	// by one unit of rate: the node's increment decides, 100 per 1,000 bytes
	// for the 420 it counts.
	s, l = c.atLockHeight(r, 1)
	id, err = otherchain.RedeemPublicSecret(c.ctx, r.rpc, r.p, l, s, c.claimKey, multi, 2_000, nil)
	if err != nil || !r.inMempool(id) {
		t.Fatalf("RedeemPublicSecret to a multisig script at a low rate: %q, %v", id, err)
	}
	paid = l.Value - r.paid(id, multi)
	var claim string
	r.unmarshal(r.call("getrawtransaction", id), &claim)
	raised, err := otherchain.Raise(c.ctx, r.rpc, r.p, l, id, c.claimKey, paid*2000/int64(len(claim))+1, nil)
	if err != nil || r.inMempool(id) || !r.inMempool(raised) {
		t.Fatalf("Raise of the claim to a multisig script: %q, %v", raised, err)
	}
	if more := l.Value - r.paid(raised, multi) - paid; more < 42 || more > 43 {
		t.Fatalf("the raised claim pays %d more than %d, want the increment for 420 bytes, 42", more, paid)
	}
	mined("to a multisig script, raised", raised, s, l)

	// A secret of 31 zero bytes and 0x80 reads as false in a script, so a
	// funder that drew it can push it as its refund's selector. The node
	// takes that refund, which carries the secret and pays the funder. Raise
	// signs no claim to its destination, and RedeemPublicSecret replaces it
	// with a claim to the caller's script.
	s = [32]byte{31: 0x80}
	l = c.fund(r, sha256.Sum256(s[:]), caseAmount, c.depth+1)
	r.mineTo(int64(l.Contract.LockTime))
	refund = refundRaw(t, l, c.refundKey, push(s[:]), 2*c.rate*400/1000, payTo(t, c.refundKey))
	if waiting, err = refund.ID(); err != nil {
		t.Fatal(err)
	}
	if err := r.send(refund); err != nil || !r.inMempool(waiting) {
		t.Fatalf("the refund whose selector is the secret: %v", err)
	}
	if got, err := otherchain.ExtractSecret(c.ctx, r.rpc, r.p, waiting, l); err != nil || got != s {
		t.Fatalf("the refund does not carry the secret: %x, %v", got, err)
	}
	if id, err = otherchain.Raise(c.ctx, r.rpc, r.p, l, waiting, c.claimKey, 20*c.rate, nil); !errors.Is(err, otherchain.ErrDescendants) || id != "" || !r.inMempool(waiting) {
		t.Fatalf("Raise of a refund that carries the secret: %q, %v, want ErrDescendants", id, err)
	}
	if id, err = redeem(l, s, c.rate); err != nil || r.inMempool(waiting) || r.paid(id, to) <= 0 {
		t.Fatalf("RedeemPublicSecret over a refund that carries the secret: %q, %v", id, err)
	}
	mined("over a refund that carries the secret", id, s, l)
}
