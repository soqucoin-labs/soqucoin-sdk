// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"slices"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

// The cells of a record with two claims of one lock. A raise names the
// transaction it spends, so the raises of one claim go behind no other, and
// the claim a node holds is the one raised, whichever claim the record holds a
// raise of. Each cell runs in both machines, on Litecoin, where a raise spends
// the one before, and on Soqucoin, where it spends the claim.

// stepper is what the cells ask of either bench.
type stepper interface {
	want(State)
	stepErr() error
	rec() *Record
}

// claimant is a machine whose claim of a lock waits at the node of its chain.
type claimant struct {
	stepper
	node *scripted
	lock Which
	at   Found
	put  func(*Record) error
}

// across returns the chain a swap pairs with one: Soqucoin, and Litecoin for
// Soqucoin.
func across(chain lockpair.Chain) lockpair.Chain {
	if chain == lockpair.Soqucoin {
		return lockpair.Litecoin
	}
	return lockpair.Soqucoin
}

// claimants bring each machine to its claim on a chain: the initiator's of
// lock R, and the responder's of lock I.
var claimants = map[string]func(*testing.T, lockpair.Chain) claimant{
	"the initiator": func(t *testing.T, chain lockpair.Chain) claimant {
		b, lockR := atClaim(t, [2]lockpair.Chain{across(chain), chain})
		return claimant{b, b.r, LockR, lockR, func(r *Record) error { return b.m.Store.Put(r) }}
	},
	"the responder": func(t *testing.T, chain lockpair.Chain) claimant {
		b, lockI, _ := atTheClaim(t, [2]lockpair.Chain{chain, across(chain)})
		return claimant{b, b.i, LockI, lockI, func(r *Record) error { return b.m.Store.Put(r) }}
	},
}

// newest returns the newest entry of a kind that names the claimed lock.
func (c claimant) newest(kind string) Entry { return *c.rec().last(c.lock, kind) }

// raised makes a pass a block later and holds it to the claim the node holds:
// that claim alone goes again, the raise names it and spends it, and the node
// takes the raise. A block later the next raise names that raise, and spends
// it on Litecoin and the claim on Soqucoin.
func (c claimant) raised(t *testing.T, claim Entry) {
	t.Helper()
	n := c.node
	n.mine(1)
	sent := len(n.sent)
	c.want(StateClaimed)
	r := c.rec()
	raise := r.Entries[len(r.Entries)-1]
	if named := n.raised[len(n.raised)-1]; raise.Kind != EntryRaise || raise.Spends != claim.TxID || named != claim.TxID || !n.held[raise.TxID] {
		t.Fatalf("the raise named %.8s and the last entry is %+v, want a raise of the claim %.8s that the node took", named, raise, claim.TxID)
	}
	if !slices.Equal(n.sent[sent:], []string{r.Claims[claim.TxID]}) {
		t.Fatalf("%d recorded transactions went again, want the claim the node holds alone", len(n.sent)-sent)
	}
	n.mine(1)
	c.want(StateClaimed)
	spends := raise.TxID
	if n.chain == lockpair.Soqucoin {
		spends = claim.TxID
	}
	if next, named := c.newest(EntryRaise), n.raised[len(n.raised)-1]; named != raise.TxID || next.Spends != spends {
		t.Fatalf("the next raise named %.8s and spends %.8s, want %.8s and %.8s", named, next.Spends, raise.TxID, spends)
	}
}

func TestTheRaisesOfAnotherClaimStayBehind(t *testing.T) {
	for _, chain := range []lockpair.Chain{lockpair.Litecoin, lockpair.Soqucoin} {
		for role, at := range claimants {
			name := role + " on " + string(chain)

			// The record holds the claims A and B and a raise of B, and the node holds
			// A. A left the node, which refused its bytes; a block later B was signed
			// and taken, and a block later raised. Then B and its raise left the node,
			// and A reached it after all.
			t.Run(name+", a raise of the later claim", func(t *testing.T) {
				c := at(t, chain)
				n := c.node
				n.stuck = true
				first := c.newest(EntryClaim)
				n.evict(c.at)
				n.mine(1)
				n.fail["send"] = errScripted
				c.want(StateClaiming)
				n.fail = map[string]error{}
				n.mine(1)
				c.want(StateClaimed)
				n.evict(c.at)
				delete(n.held, c.newest(EntryRaise).TxID)
				n.effects[c.rec().Claims[first.TxID]]()
				c.raised(t, first)
			})

			// The record holds the claims A and B and a raise of A, and the node holds
			// B. The answer to a send of A was lost while the node took it; a block
			// later B was signed and reached no node; A was raised. Then A and its
			// raise left the node, and the next pass sent B, the newest claim.
			t.Run(name+", a raise of the first claim recorded after the second", func(t *testing.T) {
				c := at(t, chain)
				n := c.node
				n.stuck = true
				first := c.newest(EntryClaim)
				n.evict(c.at)
				n.mine(1)
				n.fail["send"], n.lost["claim-public"] = errScripted, "bytes"
				if err := c.stepErr(); err == nil {
					t.Fatal("a claim whose bytes reached no node answered no error")
				}
				n.fail, n.lost = map[string]error{}, map[string]string{}
				second := c.newest(EntryClaim)
				n.effects[c.rec().Claims[first.TxID]]()
				n.mine(1)
				c.want(StateClaimed)
				n.evict(c.at)
				delete(n.held, c.newest(EntryRaise).TxID)
				c.want(StateClaiming)
				c.raised(t, second)
			})

			// The record holds the claim A, a raise of it, and the claim B, and the node
			// holds B. A was raised; then A and its raise left the node, which refused
			// A's bytes, and B was signed and taken. The raise recorded before B is A's.
			t.Run(name+", a raise recorded before the claim the node holds", func(t *testing.T) {
				c := at(t, chain)
				n := c.node
				n.stuck = true
				n.mine(1)
				c.want(StateClaimed)
				first := c.newest(EntryClaim)
				n.evict(c.at)
				delete(n.held, c.newest(EntryRaise).TxID)
				n.mine(1)
				n.fail["send"] = errScripted
				c.want(StateClaiming)
				n.fail = map[string]error{}
				second := c.newest(EntryClaim)
				if second.TxID == first.TxID || !n.held[second.TxID] {
					t.Fatalf("the newest claim is %.8s and the node holds it: %v, want a second claim that the node holds", second.TxID, n.held[second.TxID])
				}
				c.raised(t, second)
			})

			// The record holds the claim A, a raise of it, and A once more: a leg signed
			// the same bytes again. The raise before the second entry is still A's.
			t.Run(name+", a claim recorded twice", func(t *testing.T) {
				c := at(t, chain)
				n := c.node
				n.stuck = true
				n.mine(1)
				c.want(StateClaimed)
				claim, raise := c.newest(EntryClaim), c.newest(EntryRaise)
				r := c.rec()
				r.Entries = append(r.Entries, Entry{Kind: EntryClaim, Lock: c.lock, TxID: claim.TxID, Height: n.tip})
				if err := c.put(r); err != nil {
					t.Fatalf("Put: %v", err)
				}
				n.mine(1)
				c.want(StateClaimed)
				if named := n.raised[len(n.raised)-1]; named != raise.TxID {
					t.Fatalf("the raise named %.8s, want %.8s, the raise the record holds of the claim", named, raise.TxID)
				}
			})
		}
	}
}
