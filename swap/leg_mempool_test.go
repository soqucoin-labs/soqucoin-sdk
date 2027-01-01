// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
)

// Fund reads a mempool of more entries than one call reads over several
// calls. Both legs read it with one reader, so every case here runs on the
// leg of Soqucoin and on the leg over package otherchain, each against its
// scripted node.

// pond is a leg's world as these cases use it.
type pond struct {
	name string
	// fund is one call of Fund at the node's tip.
	fund func() error
	// others puts entries that pay other scripts at the end of the mempool's
	// list. pays puts one that pays the lock's script at its start or its
	// end and returns its identifier. drop takes an entry out, and leave the
	// entries listed first. ghost makes the node list an identifier that it
	// serves no more.
	others func(entries int)
	pays   func(first bool) string
	drop   func(id string)
	leave  func(entries int)
	ghost  func(id string)
	// read counts the entries the node was asked for, and signed the
	// fundings a leg noted. again is the process started anew: a leg with
	// nothing kept over the same node. kept is what the leg keeps, and
	// script the lock's script.
	read   func() int
	signed func() int
	again  func()
	kept   func() *mempool
	script func() []byte
	// once runs before the node's next answer to a call, fail sets the
	// answer of a call, and mine adds a block.
	once func(method string, do func())
	fail func(method string, err error)
	mine func()
}

func ponds(t *testing.T) []*pond {
	t.Helper()
	s := newSoqWorld(t)
	s.payer = s.legWithin(s.payerAddress, time.Minute) // the scripted node is slow with a full mempool
	made := 0
	soq := &pond{name: "Soqucoin",
		fund: func() error { return s.payer.Fund(bg, s.contract, nil, s.tip(), s.note) },
		others: func(entries int) {
			for ; entries > 0; entries-- {
				made++
				s.spends([32]byte{0x99, byte(made >> 16), byte(made >> 8), byte(made)}, []byte{0x51}, 1)
			}
		},
		pays: func(first bool) string {
			made++
			f := s.spends([32]byte{0x98, byte(made >> 16), byte(made >> 8), byte(made)}, s.script(), soqAmount)
			if first {
				s.node.pool = append([]*tx.Transaction{f}, s.node.pool[:len(s.node.pool)-1]...)
			}
			return s.node.id(f)
		},
		drop: func(id string) {
			var stay []*tx.Transaction
			for _, e := range s.node.pool {
				if s.node.id(e) != id {
					stay = append(stay, e)
				}
			}
			s.node.pool = stay
		},
		leave:  func(entries int) { s.node.pool = s.node.pool[entries:] },
		ghost:  func(id string) { s.node.ghosts = []string{id} },
		read:   func() int { return s.node.asks["getrawtransaction"] },
		signed: func() int { return len(s.notes) },
		again:  func() { s.payer = s.legWithin(s.payerAddress, time.Minute) },
		kept:   func() *mempool { return &s.payer.(timed).leg.(*soqucoin).pool },
		script: s.script,
		once:   func(method string, do func()) { s.node.hook[method] = do },
		fail:   func(method string, err error) { s.node.fail[method] = err },
		mine:   func() { s.node.mine(1) },
	}
	o := newOcWorld(t, otherchain.Litecoin, LockI)
	entry := func(script []byte, value int64) *ocTx {
		o.node.coins++
		return o.node.made(&otherchain.Tx{Version: 2, Outputs: []otherchain.TxOut{{Value: value, Script: script}},
			Inputs: []otherchain.TxIn{{Prev: otherchain.OutPoint{TxID: fmt.Sprintf("%064x", 0xf0000+o.node.coins)}, Sequence: 0xffffffff}}})
	}
	other := &pond{name: "Litecoin",
		fund: func() error { return o.leg.Fund(bg, o.funder, nil, o.tip(), o.note) },
		others: func(entries int) {
			for ; entries > 0; entries-- {
				o.node.pool = append(o.node.pool, entry([]byte{0x51}, 1))
			}
		},
		// Of another wallet: the wallet of the node, put back with the record,
		// holds no funding of its own.
		pays: func(first bool) string {
			f := entry(o.script(), ocAmount)
			if first {
				o.node.pool = append([]*ocTx{f}, o.node.pool...)
			} else {
				o.node.pool = append(o.node.pool, f)
			}
			return f.id
		},
		drop: func(id string) {
			var stay []*ocTx
			for _, e := range o.node.pool {
				if e.id != id {
					stay = append(stay, e)
				}
			}
			o.node.pool = stay
		},
		leave:  func(entries int) { o.node.pool = o.node.pool[entries:] },
		ghost:  func(id string) { o.node.ghosts = []string{id} },
		read:   func() int { return o.node.asks["getrawtransaction"] },
		signed: func() int { return len(o.notes) },
		again: func() {
			var err error
			if o.leg, err = o.set.Leg(); err != nil {
				t.Fatal(err)
			}
		},
		kept:   func() *mempool { return &o.leg.(timed).leg.(*other).pool },
		script: o.script,
		once:   func(method string, do func()) { o.node.hook[method] = do },
		fail:   func(method string, err error) { o.node.fail[method] = err },
		mine:   func() { o.node.mine(1) },
	}
	return []*pond{soq, other}
}

// unread is the refusal of a call that left entries of the mempool unread:
// nothing signed, and the caller told to call again.
func unread(err error) bool {
	return errors.Is(err, ErrFundingWaits) && errors.Is(err, otherchain.ErrMempoolUnread) && errors.Is(err, ErrUnsent)
}

// names is the refusal of a call that read the entry that pays the script.
func names(err error, id string) bool {
	return errors.Is(err, ErrFundingWaits) && !errors.Is(err, otherchain.ErrMempoolUnread) && errors.Is(err, ErrUnsent) && strings.Contains(err.Error(), id)
}

// The attack: a record put back to before its funding, and the funding
// behind as many entries of anyone's making as one call reads. The leg names
// it and signs nothing. Once it left, a mempool of more entries than one
// call reads holds no funding back for ever.
func TestFundFindsAFundingBehindMoreEntriesThanOneCallReads(t *testing.T) {
	for _, p := range ponds(t) {
		p.others(mempoolRead)
		funding := p.pays(false)
		if err := p.fund(); !unread(err) || p.read() != mempoolRead {
			t.Fatalf("%s: the first call beside %d entries and a funding behind them: %v after %d reads; want the refusal of a mempool not read whole", p.name, mempoolRead, err, p.read())
		}
		if err := p.fund(); !names(err, funding) || p.read() != mempoolRead+1 {
			t.Fatalf("%s: the second call: %v after %d reads; want the funding named after one read more", p.name, err, p.read())
		}
		if err := p.fund(); !names(err, funding) || p.read() != mempoolRead+2 {
			t.Fatalf("%s: a call while the funding still waits: %v after %d reads; want it named again after one read", p.name, err, p.read())
		}
		if p.signed() != 0 {
			t.Fatalf("%s: %d fundings were signed beside one that waits", p.name, p.signed())
		}
		// The funding leaves the mempool for no block, and another entry comes.
		p.drop(funding)
		p.others(1)
		if err := p.fund(); err != nil || p.signed() != 1 || p.read() != mempoolRead+3 {
			t.Fatalf("%s: Fund beside %d entries that pay other scripts: %v, %d signed after %d reads; want the one entry not read before read", p.name, mempoolRead+1, err, p.signed(), p.read())
		}
	}
}

// A funding that enters the mempool between two calls is read by the next,
// wherever the node lists it: a call reads the list anew and holds no place
// in it.
func TestFundFindsAFundingThatEntersBetweenTwoCalls(t *testing.T) {
	for _, first := range []bool{true, false} {
		for _, p := range ponds(t) {
			p.others(mempoolRead + 1)
			if err := p.fund(); !unread(err) {
				t.Fatalf("%s: the first call: %v", p.name, err)
			}
			funding := p.pays(first)
			p.others(mempoolRead) // and as many others as one call reads
			calls := 0
			for err := p.fund(); !names(err, funding); err = p.fund() {
				if calls++; !unread(err) || calls > 2 || p.signed() != 0 {
					t.Fatalf("%s: call %d after a funding entered, listed first %t: %v, %d signed; want it named within three calls and nothing signed", p.name, calls+1, first, err, p.signed())
				}
			}
			if p.signed() != 0 || (first && calls != 0) {
				t.Fatalf("%s: listed first %t: %d calls went before the one that named the funding, %d signed", p.name, first, calls, p.signed())
			}
		}
	}
}

// A mempool that never stands still is read whole all the same: entries
// come, entries leave and one leaves between the list and its read at every
// call. Only more new entries at every call than one call reads hold the
// funding back, and only while they keep coming.
func TestFundReadsAMempoolThatNeverStandsStill(t *testing.T) {
	for _, p := range ponds(t) {
		p.others(mempoolRead + 1_000)
		for call := 1; ; call++ {
			p.ghost(fmt.Sprintf("%064x", 0xab00+call)) // listed, and gone before it is read
			p.others(200)
			p.leave(100)
			err := p.fund()
			if call == 1 && !unread(err) {
				t.Fatalf("%s: the first call: %v", p.name, err)
			}
			if call == 2 && (err != nil || p.signed() != 1) {
				t.Fatalf("%s: the second call, with 200 entries new, 100 gone and one gone before its read: %v, %d signed", p.name, err, p.signed())
			}
			if call == 2 {
				break
			}
		}
	}
	for _, p := range ponds(t) {
		for call := 1; call <= 3; call++ {
			p.others(mempoolRead + 1)
			if err := p.fund(); !unread(err) || p.signed() != 0 {
				t.Fatalf("%s: call %d with %d entries new at each: %v, %d signed", p.name, call, mempoolRead+1, err, p.signed())
			}
		}
		if err := p.fund(); err != nil || p.signed() != 1 {
			t.Fatalf("%s: the call after the last new entries: %v, %d signed", p.name, err, p.signed())
		}
	}
}

// An entry the mempool lists and the node serves no more waits no longer and
// holds no funding back. When a block took it, the tip of the search is not
// the node's tip, and the leg signs nothing.
func TestFundPassesAnEntryThatLeftAndRefusesOnceABlockTookIt(t *testing.T) {
	for _, p := range ponds(t) {
		p.others(3)
		funding := p.pays(false)
		p.once("getrawtransaction", p.mine) // after the list and before the first read
		if err := p.fund(); err == nil || !errors.Is(err, ErrUnsent) || p.signed() != 0 {
			t.Fatalf("%s: Fund once a block took %s after the mempool listed it: %v, %d signed", p.name, funding, err, p.signed())
		}
	}
	for _, p := range ponds(t) {
		p.others(3)
		p.ghost(strings.Repeat("ab", 32))
		if err := p.fund(); err != nil || p.signed() != 1 {
			t.Fatalf("%s: Fund beside an entry that left the mempool for no block: %v, %d signed", p.name, err, p.signed())
		}
	}
	for _, id := range []string{"ab", strings.Repeat("ab", 33), strings.Repeat("zz", 32)} {
		for _, p := range ponds(t) {
			p.ghost(id)
			if err := p.fund(); err == nil || !errors.Is(err, ErrUnsent) || errors.Is(err, ErrFundingWaits) || p.signed() != 0 {
				t.Fatalf("%s: Fund beside a mempool that lists %q: %v, %d signed", p.name, id, err, p.signed())
			}
		}
	}
}

// A restart loses what was read and nothing else: the new process reads the
// mempool from its start, finds the funding that waits, and signs none on
// the ground of what the process before it read.
func TestARestartReadsTheMempoolFromItsStart(t *testing.T) {
	for _, p := range ponds(t) {
		p.others(mempoolRead)
		funding := p.pays(false)
		if err := p.fund(); !unread(err) {
			t.Fatalf("%s: the first call: %v", p.name, err)
		}
		p.again()
		if err := p.fund(); !unread(err) || p.read() != 2*mempoolRead {
			t.Fatalf("%s: the first call after a restart: %v after %d reads; want every entry read anew", p.name, err, p.read())
		}
		if err := p.fund(); !names(err, funding) || p.signed() != 0 {
			t.Fatalf("%s: the second call after a restart: %v, %d signed; want the funding named", p.name, err, p.signed())
		}
		p.drop(funding)
		p.others(1)
		p.again()
		if err := p.fund(); !unread(err) || p.signed() != 0 {
			t.Fatalf("%s: a new process beside %d entries the one before it read: %v, %d signed", p.name, mempoolRead+1, err, p.signed())
		}
		if err := p.fund(); err != nil || p.signed() != 1 {
			t.Fatalf("%s: its second call: %v, %d signed", p.name, err, p.signed())
		}
	}
}

// What a leg keeps: for a script, the identifiers of the entries it read,
// found not to pay the script, and that the mempool still lists. A script no
// call named for mempoolKept is kept no more.
func TestALegKeepsTheEntriesItReadWhileTheMempoolListsThem(t *testing.T) {
	for _, p := range ponds(t) {
		p.others(mempoolRead + 50)
		funding := p.pays(false)
		own := hex.EncodeToString(p.script())
		held := func() int {
			m := p.kept()
			m.mu.Lock()
			defer m.mu.Unlock()
			if len(m.read) != 1 || m.read[own] == nil {
				t.Fatalf("%s: the leg keeps entries for %d scripts, want the lock's alone", p.name, len(m.read))
			}
			return len(m.read[own].ids)
		}
		if err := p.fund(); !unread(err) || held() != mempoolRead {
			t.Fatalf("%s: the first call: %v, %d entries kept", p.name, err, held())
		}
		p.leave(100)
		if err := p.fund(); !names(err, funding) || held() != mempoolRead-50 {
			t.Fatalf("%s: once 100 entries left and the funding was read: %v, %d entries kept; want the %d read that the mempool still lists, without the funding", p.name, err, held(), mempoolRead-50)
		}
		// Another script's entries, one set named a moment ago and one too long ago.
		m := p.kept()
		m.read["51"] = &cleared{used: time.Now().Add(time.Minute - mempoolKept)}
		m.read["52"] = &cleared{used: time.Now().Add(-time.Minute - mempoolKept)}
		m.read[own].used = time.Now().Add(-time.Minute - mempoolKept)
		p.drop(funding)
		p.others(100)
		before := p.read()
		if err := p.fund(); !unread(err) || p.read() != before+mempoolRead {
			t.Fatalf("%s: a call %s and a minute after the one before: %v after %d reads; want %d", p.name, mempoolKept, err, p.read()-before, mempoolRead)
		}
		if m.read["51"] == nil || m.read["52"] != nil || len(m.read) != 2 {
			t.Fatalf("%s: the leg keeps %d sets; want the lock's and the one named within %s", p.name, len(m.read), mempoolKept)
		}
	}
}

// A call that ends in an error keeps what it read: the time of one call ends
// the call and not the read.
func TestACallThatEndsInAnErrorKeepsWhatItRead(t *testing.T) {
	for _, p := range ponds(t) {
		p.others(10)
		p.once("getrawtransaction", func() { // the first entry is served, the second is not
			p.once("getrawtransaction", func() { p.fail("getrawtransaction", errScripted) })
		})
		if err := p.fund(); !errors.Is(err, errScripted) || !errors.Is(err, ErrUnsent) || p.read() != 2 || p.signed() != 0 {
			t.Fatalf("%s: a call whose second read fails: %v after %d reads, %d signed", p.name, err, p.read(), p.signed())
		}
		p.fail("getrawtransaction", nil)
		if err := p.fund(); err != nil || p.signed() != 1 || p.read() != 2+9 {
			t.Fatalf("%s: the call after it: %v, %d signed after %d reads; want the nine entries not read before read", p.name, err, p.signed(), p.read()-2)
		}
	}
}

// listed is a node whose mempool lists identifiers and serves two bytes for
// each.
type listed []string

func (l listed) Call(_ context.Context, method string, _ ...interface{}) (json.RawMessage, error) {
	if method == "getrawmempool" {
		return json.Marshal([]string(l))
	}
	return json.Marshal("00")
}

// Calls on one script at one time share no entries: each takes what is kept
// out of the leg while it runs. Run with the race detector.
func TestCallsOnOneScriptAtOneTimeShareNothing(t *testing.T) {
	var node listed
	for i := range 300 {
		node = append(node, fmt.Sprintf("%064x", i))
	}
	var m mempool
	var calls sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		calls.Go(func() { errs[i] = m.pooled(bg, node, []byte{0x51, 0x52}) })
	}
	calls.Wait()
	if err := errors.Join(errs...); err != nil || len(m.read) != 1 || len(m.read["5152"].ids) != len(node) {
		t.Fatalf("eight calls at one time: %v; %d scripts kept", err, len(m.read))
	}
}
