// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// vectorFile is testdata/messages.json. Its bytes were written by a second
// implementation of the canonical form, and the JavaScript kit and the Dart
// package read the same file.
type vectorFile struct {
	Limits struct {
		MessageBytes   int    `json:"message_bytes"`
		AnswerSeconds  int64  `json:"answer_seconds"`
		Boards         int    `json:"boards"`
		LockTime       int64  `json:"lock_time"`
		Time           int64  `json:"time"`
		Amount         string `json:"amount"`
		ClockTolerance int64  `json:"clock_tolerance_seconds"`
	} `json:"limits"`
	Networks []struct {
		Chain   lockpair.Chain `json:"chain"`
		Name    string         `json:"name"`
		Genesis string         `json:"genesis"`
	} `json:"networks"`
	Accepted []struct {
		Name, Type, Message, ID string
	} `json:"accepted"`
	Refused []struct {
		Name, Type, Message string
	} `json:"refused"`
	Checks []struct {
		Name, Call, Offer, Request, Terms, Board string
		Now                                      int64
		OK                                       bool `json:"ok"`
	} `json:"checks"`
}

func loadVectors(t testing.TB) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/messages.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Accepted) == 0 || len(v.Refused) == 0 || len(v.Checks) == 0 || len(v.Networks) == 0 {
		t.Fatal("the vector file holds no vectors of one kind")
	}
	return v
}

// message is what the three messages have in common.
type message interface {
	Encode() ([]byte, error)
	ID() (ID, error)
}

// parse reads a message of the type a vector names.
func parse(kind string, b []byte) (message, error) {
	switch kind {
	case "terms":
		return ParseTerms(b)
	case "offer":
		return ParseOffer(b)
	case "request":
		return ParseRequest(b)
	}
	return nil, errors.New("the vector names no type of message")
}

func sampleOffer() Offer {
	return Offer{
		Version:       1,
		Gives:         Side{Chain: lockpair.Soqucoin, Network: types.Regtest.GenesisHash, Amount: 25_000_000_000},
		Wants:         Side{Chain: lockpair.Litecoin, Network: litecoinRegtest, Amount: 50_000_000},
		AnswerSeconds: 900,
		Expires:       1798761600,
		Boards:        []string{"board.example.org", "swap.example.com"},
		OfferKeyHash:  [32]byte(fill(0xc0, 32)),
	}
}

func sampleRequest(t testing.TB) Request {
	t.Helper()
	id, err := sampleOffer().ID()
	if err != nil {
		t.Fatal(err)
	}
	return Request{OfferID: id, ClaimKeyHash: fill(0x10, 32), RefundKeyHash: fill(0xa0, 20), AnswerBy: 1798700900}
}

// TestSamplesAreTheVectors holds the encoder to bytes it did not write: each
// message built here field by field is the vector of that name, byte for
// byte, with its identifier. A field written under another key fails here.
func TestSamplesAreTheVectors(t *testing.T) {
	v := loadVectors(t)
	for name, m := range map[string]message{
		"terms_soqucoin_litecoin_regtest":     sampleTerms(),
		"offer_soqucoin_for_litecoin_regtest": sampleOffer(),
		"request_soqucoin_for_litecoin":       sampleRequest(t),
	} {
		found := false
		for _, a := range v.Accepted {
			if a.Name != name {
				continue
			}
			found = true
			got, err := m.Encode()
			if err != nil || string(got) != a.Message {
				t.Errorf("%s: Encode gave %s, %v\nthe vector is %s", name, got, err, a.Message)
			}
			if id, err := m.ID(); err != nil || id.String() != a.ID {
				t.Errorf("%s: the identifier is %s, %v, the vector's %s", name, id, err, a.ID)
			}
		}
		if !found {
			t.Errorf("the file has no vector %s", name)
		}
	}
}

func TestVectorsAccepted(t *testing.T) {
	seen := map[string]int{}
	for _, a := range loadVectors(t).Accepted {
		m, err := parse(a.Type, []byte(a.Message))
		if err != nil {
			t.Errorf("%s: refused: %v", a.Name, err)
			continue
		}
		seen[a.Type]++
		if again, err := m.Encode(); err != nil || string(again) != a.Message {
			t.Errorf("%s: written again as %s, %v", a.Name, again, err)
		}
		if id, err := m.ID(); err != nil || id.String() != a.ID {
			t.Errorf("%s: the identifier is %s, %v, want %s", a.Name, id, err, a.ID)
		}
	}
	if seen["terms"] == 0 || seen["offer"] == 0 || seen["request"] == 0 {
		t.Errorf("accepted vectors by type: %v, want some of each", seen)
	}
}

func TestVectorsRefused(t *testing.T) {
	for _, r := range loadVectors(t).Refused {
		if m, err := parse(r.Type, []byte(r.Message)); !errors.Is(err, ErrMessage) {
			t.Errorf("%s: parsed as %+v with %v, want ErrMessage", r.Name, m, err)
		}
	}
}

// TestVectorsNetworks holds the package's table of chains and genesis hashes
// to the file's, in both directions, so a port that reads the file carries
// the same table or fails its own test.
func TestVectorsNetworks(t *testing.T) {
	v := loadVectors(t)
	pairs := 0
	for _, n := range v.Networks {
		if name, ok := NetworkName(n.Chain, n.Genesis); !ok || name != n.Name {
			t.Errorf("%s %s: the package names it %q, %v, the file %q", n.Chain, n.Genesis, name, ok, n.Name)
		}
	}
	for _, byHash := range networks {
		pairs += len(byHash)
	}
	if pairs != len(v.Networks) {
		t.Errorf("the package holds %d pairs of chain and genesis hash, the file %d", pairs, len(v.Networks))
	}
	if name, _ := NetworkName(lockpair.Soqucoin, types.Mainnet.GenesisHash); name != mainnet {
		t.Errorf("Soqucoin's main network is named %q, the pairing rule reads %q", name, mainnet)
	}
}

func TestVectorsLimits(t *testing.T) {
	l := loadVectors(t).Limits
	if l.MessageBytes != MaxMessageBytes || l.AnswerSeconds != MaxAnswerSeconds || l.Boards != MaxBoards ||
		l.LockTime != int64(htlc.MaxLockHeight) || l.Time != maxTime || l.Amount != "9223372036854775807" ||
		l.ClockTolerance != int64(ClockTolerance/time.Second) {
		t.Errorf("the file's limits %+v are not the package's", l)
	}
}

// TestVectorsChecks runs the checks of step 0 that read no chain.
func TestVectorsChecks(t *testing.T) {
	v := loadVectors(t)
	byName := map[string][]byte{}
	for _, a := range v.Accepted {
		byName[a.Name] = []byte(a.Message)
	}
	calls := map[string]int{}
	for _, c := range v.Checks {
		o, err := ParseOffer(byName[c.Offer])
		if err != nil {
			t.Fatalf("%s: its offer: %v", c.Name, err)
		}
		now := time.Unix(c.Now, 0)
		switch c.Call {
		case "offer":
			err = o.Check(c.Board, now)
		case "request", "terms":
			var r Request
			if r, err = ParseRequest(byName[c.Request]); err != nil {
				t.Fatalf("%s: its request: %v", c.Name, err)
			}
			if c.Call == "request" {
				err = CheckRequest(o, r, now)
				break
			}
			var terms Terms
			if terms, err = ParseTerms(byName[c.Terms]); err != nil {
				t.Fatalf("%s: its terms: %v", c.Name, err)
			}
			err = CheckTerms(o, r, terms)
		default:
			t.Fatalf("%s: the call %q is not known", c.Name, c.Call)
		}
		calls[c.Call]++
		if c.OK && err != nil {
			t.Errorf("%s: refused: %v", c.Name, err)
		}
		if !c.OK && !errors.Is(err, ErrMessage) {
			t.Errorf("%s: returned %v, want ErrMessage", c.Name, err)
		}
	}
	if calls["offer"] == 0 || calls["request"] == 0 || calls["terms"] == 0 {
		t.Errorf("checks by call: %v, want some of each", calls)
	}
}

// refused reports whether every way to use the terms refuses them.
func refused(t Terms) bool {
	_, encErr := t.Encode()
	_, idErr := t.ID()
	return errors.Is(encErr, ErrMessage) && errors.Is(idErr, ErrMessage)
}

// TestLockTimeIsAHeight is row 16 of the abort table at the parser: a node
// reads a lock time of 500,000,000 or more as a time, and a refund locked to
// a past time is valid at once. Both locks, on every chain.
func TestLockTimeIsAHeight(t *testing.T) {
	for _, h := range []int64{1, 499_999_999} {
		terms := sampleTerms()
		terms.Initiator.LockHeight, terms.Responder.LockHeight = h, h
		if refused(terms) {
			t.Errorf("a lock height of %d is refused", h)
		}
	}
	for _, h := range []int64{0, -1, 500_000_000, 500_000_001, 1798761600, math.MaxUint32, math.MaxInt64} {
		for _, which := range []string{"initiator", "responder"} {
			terms := sampleTerms()
			if which == "initiator" {
				terms.Initiator.LockHeight = h
			} else {
				terms.Responder.LockHeight = h
			}
			if !refused(terms) {
				t.Errorf("a lock time of %d in the %s's lock is written", h, which)
			}
			if err := CheckTerms(sampleOffer(), sampleRequest(t), terms); !errors.Is(err, ErrMessage) {
				t.Errorf("a lock time of %d in the %s's lock passes CheckTerms: %v", h, which, err)
			}
		}
	}
	if err := CheckTerms(sampleOffer(), sampleRequest(t), sampleTerms()); err != nil {
		t.Errorf("the sample terms do not pass CheckTerms, so the refusals above show nothing: %v", err)
	}
}

// TestKeyHashLength: a key hash is 32 bytes on Soqucoin and 20 on the other
// three, each of the two in each lock.
func TestKeyHashLength(t *testing.T) {
	for chain, byHash := range networks {
		want := 20
		if chain == lockpair.Soqucoin {
			want = 32
		}
		for genesis, name := range byHash {
			if name != "regtest" {
				continue
			}
			// The other lock is on Litecoin, or on Bitcoin when this one is.
			other := Lock{Side: Side{Chain: lockpair.Litecoin, Network: litecoinRegtest, Amount: 1}, ClaimKeyHash: fill(1, 20), RefundKeyHash: fill(2, 20), LockHeight: 10}
			if chain == lockpair.Litecoin {
				other.Chain, other.Network = lockpair.Bitcoin, "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
			}
			for _, n := range []int{0, 19, 20, 21, 31, 32, 33} {
				for _, field := range []string{"claim", "refund"} {
					l := Lock{Side: Side{Chain: chain, Network: genesis, Amount: 1}, ClaimKeyHash: fill(3, want), RefundKeyHash: fill(4, want), LockHeight: 10}
					if field == "claim" {
						l.ClaimKeyHash = fill(3, n)
					} else {
						l.RefundKeyHash = fill(4, n)
					}
					for _, terms := range []Terms{{Version: 1, Initiator: l, Responder: other}, {Version: 1, Initiator: other, Responder: l}} {
						if got := refused(terms); got != (n != want) {
							t.Errorf("%s: a %s key hash of %d bytes: refused %v, want %v", chain, field, n, got, n != want)
						}
					}
				}
			}
		}
	}
}

// TestNetworkPair: a chain is named with one of its own genesis hashes, the
// two sides are on two chains, and a main network is paired with a main
// network only. Every pair of the table is tried in both messages.
func TestNetworkPair(t *testing.T) {
	type net struct {
		chain         lockpair.Chain
		genesis, name string
	}
	var all []net
	for chain, byHash := range networks {
		for genesis, name := range byHash {
			all = append(all, net{chain, genesis, name})
		}
	}
	side := func(n net) Side { return Side{Chain: n.chain, Network: n.genesis, Amount: 1} }
	lock := func(n net) Lock {
		return Lock{Side: side(n), ClaimKeyHash: fill(1, keyHashLen(n.chain)), RefundKeyHash: fill(2, keyHashLen(n.chain)), LockHeight: 10}
	}
	passed := 0
	for _, a := range all {
		for _, b := range all {
			want := a.chain != b.chain && (a.name == "mainnet") == (b.name == "mainnet")
			offer := sampleOffer()
			offer.Gives, offer.Wants = side(a), side(b)
			_, offerErr := offer.Encode()
			if gotTerms, gotOffer := !refused(Terms{Version: 1, Initiator: lock(a), Responder: lock(b)}), offerErr == nil; gotTerms != want || gotOffer != want {
				t.Errorf("%s %s with %s %s: terms pass %v, an offer passes %v, want %v", a.chain, a.name, b.chain, b.name, gotTerms, gotOffer, want)
			}
			if want {
				passed++
			}
			// The first chain named with the second's genesis hash.
			if _, own := networks[a.chain][b.genesis]; !own {
				wrong := lock(a)
				wrong.Network = b.genesis
				if !refused(Terms{Version: 1, Initiator: wrong, Responder: lock(b)}) {
					t.Errorf("%s named with the genesis hash of %s %s is written", a.chain, b.chain, b.name)
				}
			}
		}
	}
	if passed == 0 {
		t.Error("no pair passes, so the refusals show nothing")
	}
	// One hash, two chains: the name decides.
	shared := types.Regtest.GenesisHash
	for _, chain := range []lockpair.Chain{lockpair.Soqucoin, lockpair.Dogecoin} {
		if name, ok := NetworkName(chain, shared); !ok || name != "regtest" {
			t.Errorf("%s with the shared regtest genesis hash: %q, %v", chain, name, ok)
		}
	}
	for _, chain := range []lockpair.Chain{"", "monero", "Soqucoin", lockpair.Bitcoin, lockpair.Litecoin} {
		if name, ok := NetworkName(chain, shared); ok {
			t.Errorf("%q with Soqucoin's regtest genesis hash is named %q", chain, name)
		}
	}
}

// TestInvalidStructsAreRefused: a message built in Go is held to the ranges
// of a parsed one, by Encode and by each check.
func TestInvalidStructsAreRefused(t *testing.T) {
	now := time.Unix(1798700000, 0)
	for name, change := range map[string]func(*Offer){
		"version 2":             func(o *Offer) { o.Version = 2 },
		"no amount":             func(o *Offer) { o.Gives.Amount = 0 },
		"a negative amount":     func(o *Offer) { o.Wants.Amount = -1 },
		"an answer time of 0":   func(o *Offer) { o.AnswerSeconds = 0 },
		"an answer time over":   func(o *Offer) { o.AnswerSeconds = MaxAnswerSeconds + 1 },
		"an end past the range": func(o *Offer) { o.Expires = maxTime + 1 },
		"no board":              func(o *Offer) { o.Boards = nil },
		"a board with a quote":  func(o *Offer) { o.Boards = []string{`a","boards":["b`} },
		"boards out of order":   func(o *Offer) { o.Boards = []string{"swap.example.com", "board.example.org"} },
	} {
		o := sampleOffer()
		change(&o)
		if _, err := o.Encode(); !errors.Is(err, ErrMessage) {
			t.Errorf("an offer with %s is written: %v", name, err)
		}
		if err := o.Check("swap.example.com", now); !errors.Is(err, ErrMessage) {
			t.Errorf("an offer with %s passes Check: %v", name, err)
		}
		if err := CheckRequest(o, sampleRequest(t), now); !errors.Is(err, ErrMessage) {
			t.Errorf("an offer with %s passes CheckRequest: %v", name, err)
		}
	}
	if err := sampleOffer().Check("swap.example.com", now); err != nil {
		t.Errorf("the sample offer does not pass Check, so the refusals above show nothing: %v", err)
	}
	if err := CheckRequest(sampleOffer(), sampleRequest(t), now); err != nil {
		t.Errorf("the sample request does not pass CheckRequest: %v", err)
	}
	for name, change := range map[string]func(*Terms){
		"version 0":         func(x *Terms) { x.Version = 0 },
		"no amount":         func(x *Terms) { x.Responder.Amount = 0 },
		"a chain not known": func(x *Terms) { x.Responder.Chain = "monero" },
		"a short key hash":  func(x *Terms) { x.Initiator.RefundKeyHash = fill(0x40, 20) },
	} {
		terms := sampleTerms()
		change(&terms)
		if !refused(terms) {
			t.Errorf("terms with %s are written", name)
		}
	}
	r := sampleRequest(t)
	r.AnswerBy = 0
	if _, err := r.Encode(); !errors.Is(err, ErrMessage) {
		t.Errorf("a request with no answer_by is written: %v", err)
	}
	// The terms check reads no time, so only the request's own range
	// refuses this one.
	if err := CheckTerms(sampleOffer(), r, sampleTerms()); !errors.Is(err, ErrMessage) {
		t.Errorf("a request with no answer_by passes CheckTerms: %v", err)
	}
	// An offer that ends in the last second of the range, read in that
	// second: a request one second past the range is inside every time
	// check, so only its own range refuses it.
	last := sampleOffer()
	last.Expires = maxTime
	id, err := last.ID()
	if err != nil {
		t.Fatal(err)
	}
	r = Request{OfferID: id, ClaimKeyHash: fill(0x10, 32), RefundKeyHash: fill(0xa0, 20), AnswerBy: maxTime}
	if err := CheckRequest(last, r, time.Unix(maxTime, 0)); err != nil {
		t.Errorf("a request at the end of the range does not pass, so the refusal below shows nothing: %v", err)
	}
	r.AnswerBy = maxTime + 1
	if err := CheckRequest(last, r, time.Unix(maxTime, 0)); !errors.Is(err, ErrMessage) {
		t.Errorf("a request with an answer_by past the range passes CheckRequest: %v", err)
	}
}

// TestMessageTooLong: a parser reads no more than MaxMessageBytes.
func TestMessageTooLong(t *testing.T) {
	canonical, err := sampleTerms().Encode()
	if err != nil {
		t.Fatal(err)
	}
	long := append(canonical, bytes.Repeat([]byte{' '}, MaxMessageBytes+1-len(canonical))...)
	for kind := range map[string]bool{"terms": true, "offer": true, "request": true} {
		if _, err := parse(kind, long); !errors.Is(err, ErrMessage) || !strings.Contains(err.Error(), "4097 bytes") {
			t.Errorf("%s: %d bytes returned %v, want the refusal of the length", kind, len(long), err)
		}
	}
}

// FuzzParse: whatever a parser accepts is the canonical form of what it
// read, and no input makes one panic.
func FuzzParse(f *testing.F) {
	v := loadVectors(f)
	for _, a := range v.Accepted {
		f.Add(a.Message)
	}
	for _, r := range v.Refused {
		f.Add(r.Message)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, kind := range []string{"terms", "offer", "request"} {
			m, err := parse(kind, []byte(s))
			if err != nil {
				if !errors.Is(err, ErrMessage) {
					t.Fatalf("%s: an error that is not ErrMessage: %v", kind, err)
				}
				continue
			}
			if again, err := m.Encode(); err != nil || string(again) != s {
				t.Fatalf("%s: accepted %q and wrote it as %q, %v", kind, s, again, err)
			}
		}
	})
}
