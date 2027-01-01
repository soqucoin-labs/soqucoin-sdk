package otherchain

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

// The attack on the branch is a spend whose branch and whose secret disagree.
// No signature covers a scriptSig, and a block takes a refund with further
// pushes under its signature: the clean-stack rule is relay's. Such a refund
// shows the secret to SecretFromScriptSig and is a refund by its key.
func TestTheBranchIsReadFromTheKeyAndNotFromTheSecret(t *testing.T) {
	for _, chain := range threeChains {
		f := newFixture(t, chain)
		claim, refund := spendSigs(t, f)
		c := f.lock.Contract
		parts, err := pushedData(refund)
		if err != nil || len(parts) != 4 {
			t.Fatalf("%s: the refund as built has %d pushes, %v", chain, len(parts), err)
		}
		sig, refundKey, claimKey := parts[0], f.refund.PublicKey(), f.claim.PublicKey()
		asSelector := [32]byte{31: 0x80} // a secret that reads as false
		selector, oneKey, hashAsKey := c, c, c
		selector.SecretHash = sha256.Sum256(asSelector[:])
		oneKey.RefundKeyHash = oneKey.ClaimKeyHash
		hashAsKey.RefundKeyHash = hash160(f.secret[:]) // the funder set its key hash to that of the secret
		for name, tc := range map[string]struct {
			script []byte
			c      Contract
			refund bool
			secret *[32]byte
		}{
			"a claim as built":                           {claim, c, false, &f.secret},
			"a refund as built":                          {refund, c, true, nil},
			"a refund with the secret under its sig":     {append(pushData(f.secret[:]), refund...), c, true, &f.secret},
			"a refund with the secret twice under it":    {append(append(pushData(f.secret[:]), pushData(f.secret[:])...), refund...), c, true, &f.secret},
			"a refund whose selector is the secret":      {scriptSig(sig, refundKey, pushData(asSelector[:]), f.contract), selector, true, &asSelector},
			"a claim with a push under its signature":    {append([]byte{op1}, claim...), c, false, &f.secret},
			"a claim, the refund key hash the secret's":  {claim, hashAsKey, false, &f.secret},
			"a claim of a contract with one key":         {claim, oneKey, false, &f.secret},
			"a refund of a contract with one key":        {scriptSig(sig, claimKey, []byte{op0}, f.contract), oneKey, true, nil},
			"a refund with another selector that is not": {scriptSig(sig, refundKey, []byte{2, 0, 0x80}, f.contract), c, true, nil},
		} {
			got, err := RefundFromScriptSig(tc.script, tc.c)
			if err != nil || got != tc.refund {
				t.Errorf("%s: %s: refund %v, %v; want %v", chain, name, got, err, tc.refund)
			}
			secret, err := SecretFromScriptSig(tc.script, tc.c.SecretHash)
			if (tc.secret == nil) != errors.Is(err, ErrNoSecret) || (tc.secret != nil && secret != *tc.secret) {
				t.Errorf("%s: %s: secret %x, %v", chain, name, secret, err)
			}
		}
		for name, tc := range map[string]struct {
			script []byte
			c      Contract
			want   error
		}{
			"nothing":                              {nil, c, ErrNoBranch},
			"a selector and the contract":          {scriptSig(nil, nil, []byte{op0}, f.contract)[2:], c, ErrNoBranch},
			"a refund under the claim key":         {scriptSig(sig, claimKey, []byte{op0}, f.contract), c, ErrNoBranch},
			"a claim under the refund key":         {scriptSig(sig, refundKey, append(pushData(f.secret[:]), op1), f.contract), c, ErrNoBranch},
			"the secret where a refund's key goes": {scriptSig(sig, f.secret[:], []byte{op0}, f.contract), hashAsKey, ErrNoBranch},
			"a claim with another push for secret": {scriptSig(sig, claimKey, append(pushData(make([]byte, 32)), op1), f.contract), c, ErrNoBranch},
			"a claim with a secret of 31 bytes":    {scriptSig(sig, claimKey, append(pushData(f.secret[1:]), op1), f.contract), c, ErrNoBranch},
			"a refund cut inside its last push":    {refund[:len(refund)-1], c, ErrMalformedScript},
		} {
			if got, err := RefundFromScriptSig(tc.script, tc.c); !errors.Is(err, tc.want) || got {
				t.Errorf("%s: %s: refund %v, %v; want %v", chain, name, got, err, tc.want)
			}
		}
	}
}

// FindSpend and WaitingSpend name the branch beside the secret, and give an
// error in the place of a spend whose branch they cannot read.
func TestTheSpendReadersNameTheBranch(t *testing.T) {
	ctx := context.Background()
	for _, chain := range threeChains {
		f := newFixture(t, chain)
		claim, refund := spendSigs(t, f)
		carries := append(pushData(f.secret[:]), refund...)
		neither := append(pushData(f.secret[:]), scriptSig(make([]byte, 72), f.claim.PublicKey(), []byte{op0}, f.contract)...)
		blocks := func(script []byte) *fakeChain {
			return newChain(t, f, map[int64][]map[string]interface{}{5: {coinbase(id(0x50), nil, 50)}, 6: {coinbase(id(0x60), nil, 50), spendWith(id(0x71), f.lock.OutPoint, script)}})
		}
		waits := func(script []byte) *fakeChain {
			n := newChain(t, f, map[int64][]map[string]interface{}{5: {coinbase(id(0x50), nil, 50)}})
			n.pool = []map[string]interface{}{spendWith(id(0x71), f.lock.OutPoint, script)}
			n.answers["gettxspendingprevout"] = fixed([]map[string]interface{}{{"txid": f.lock.OutPoint.TxID, "vout": f.lock.OutPoint.Index, "spendingtxid": id(0x71)}})
			return n
		}
		if got, err := FindSpend(ctx, blocks(carries), f.p, f.lock, 5); err != nil || got != (Spent{TxID: id(0x71), Height: 6, Block: "hash-6", Secret: f.secret, Refund: true}) {
			t.Errorf("%s: a refund that carries the secret, in a block: %+v, %v", chain, got, err)
		}
		if got, err := FindSpend(ctx, blocks(claim), f.p, f.lock, 5); err != nil || got != (Spent{TxID: id(0x71), Height: 6, Block: "hash-6", Secret: f.secret}) {
			t.Errorf("%s: a claim in a block: %+v, %v", chain, got, err)
		}
		if got, err := FindSpend(ctx, blocks(neither), f.p, f.lock, 5); !errors.Is(err, ErrNoBranch) || errors.Is(err, ErrNoSecret) || got != (Spent{}) {
			t.Errorf("%s: a spend that names neither key, in a block: %+v, %v; want ErrNoBranch", chain, got, err)
		}
		if got, err := WaitingSpend(ctx, waits(carries), f.p, f.lock, nil); err != nil || got != (Spent{TxID: id(0x71), Secret: f.secret, Refund: true}) {
			t.Errorf("%s: a refund that carries the secret, waiting: %+v, %v", chain, got, err)
		}
		if got, err := WaitingSpend(ctx, waits(refund), f.p, f.lock, nil); !errors.Is(err, ErrNoSecret) || got != (Spent{TxID: id(0x71), Refund: true}) {
			t.Errorf("%s: a refund that waits: %+v, %v", chain, got, err)
		}
		if got, err := WaitingSpend(ctx, waits(neither), f.p, f.lock, nil); !errors.Is(err, ErrNoBranch) || errors.Is(err, ErrNoSecret) || got != (Spent{}) {
			t.Errorf("%s: a spend that names neither key, waiting: %+v, %v; want ErrNoBranch", chain, got, err)
		}
		// A scriptSig that shows the secret and ends inside a later push: the error, and no secret beside it.
		cut := append(pushData(f.secret[:]), 0x4c)
		if got, err := FindSpend(ctx, blocks(cut), f.p, f.lock, 5); !errors.Is(err, ErrMalformedScript) || got.Secret != ([32]byte{}) {
			t.Errorf("%s: a scriptSig that ends inside a push, in a block: %+v, %v", chain, got, err)
		}
		if got, err := WaitingSpend(ctx, waits(cut), f.p, f.lock, nil); !errors.Is(err, ErrMalformedScript) || got.Secret != ([32]byte{}) {
			t.Errorf("%s: a scriptSig that ends inside a push, waiting: %+v, %v", chain, got, err)
		}
		// A scriptSig the node prints in no hexadecimal form is that error, from both readers.
		unreadable := func(n *fakeChain, tx map[string]interface{}) *fakeChain {
			tx["vin"].([]interface{})[0].(map[string]interface{})["scriptSig"] = map[string]string{"hex": "zz"}
			return n
		}
		inBlock := spendWith(id(0x71), f.lock.OutPoint, refund)
		n := newChain(t, f, map[int64][]map[string]interface{}{5: {coinbase(id(0x50), nil, 50)}, 6: {coinbase(id(0x60), nil, 50), inBlock}})
		if got, err := FindSpend(ctx, unreadable(n, inBlock), f.p, f.lock, 5); err == nil || !strings.Contains(err.Error(), "the scriptSig of") || errors.Is(err, ErrSpent) {
			t.Errorf("%s: a scriptSig in no hexadecimal form, in a block: %+v, %v", chain, got, err)
		}
		n = waits(refund)
		if got, err := WaitingSpend(ctx, unreadable(n, n.pool[0]), f.p, f.lock, nil); err == nil || !strings.Contains(err.Error(), "the scriptSig of") || errors.Is(err, ErrSpent) || errors.Is(err, ErrNoSpend) {
			t.Errorf("%s: a scriptSig in no hexadecimal form, waiting: %+v, %v", chain, got, err)
		}
	}
}
