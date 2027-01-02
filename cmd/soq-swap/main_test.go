// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/address"
	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/internal/atomicfile"
	"github.com/soqucoin-labs/soqucoin-sdk/keys"
	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
	"github.com/soqucoin-labs/soqucoin-sdk/swap"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

const (
	passphrase = "a passphrase of the tests"
	holdEnv    = "SOQ_SWAP_TEST_HOLDS"
	board      = "board.example"
)

// TestMain runs the tests, or, started again by the attack test with holdEnv
// set, is the first of two processes on one store: it opens the store as every
// command does, says so, and holds it until its input ends.
func TestMain(m *testing.M) {
	if dir := os.Getenv(holdEnv); dir != "" {
		e := &env{getenv: func(string) string { return passphrase }}
		_, release, err := e.open(&options{store: dir})
		if err != nil {
			fmt.Println("refused:", err)
			os.Exit(2)
		}
		fmt.Println("held")
		_, _ = io.Copy(io.Discard, os.Stdin)
		release()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// fake is a node that answers JSON-RPC from a function and counts its calls.
// While hang is set a call gets no answer until the client leaves.
type fake struct {
	srv    *httptest.Server
	mu     sync.Mutex
	calls  []string
	hang   bool
	answer func(method string, params []json.RawMessage) (any, error)
}

func newFake(t *testing.T, answer func(string, []json.RawMessage) (any, error)) *fake {
	t.Helper()
	f := &fake{answer: answer}
	done := make(chan struct{})
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.calls = append(f.calls, req.Method)
		hang, answer := f.hang, f.answer
		f.mu.Unlock()
		if hang {
			select {
			case <-r.Context().Done():
			case <-done:
			}
			return
		}
		result, err := answer(req.Method, req.Params)
		reply := map[string]any{"result": result, "error": nil, "id": 1}
		if err != nil {
			reply = map[string]any{"result": nil, "error": map[string]any{"code": -5, "message": err.Error()}, "id": 1}
			w.WriteHeader(http.StatusInternalServerError)
		}
		_ = json.NewEncoder(w).Encode(reply)
	}))
	t.Cleanup(f.srv.Close)
	t.Cleanup(func() { close(done) })
	return f
}

// set replaces what the node answers, and returns what it answered before.
func (f *fake) set(answer func(string, []json.RawMessage) (any, error)) func(string, []json.RawMessage) (any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	was := f.answer
	f.answer = answer
	return was
}

func (f *fake) asked() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// tips answers the two calls a leg reads its node's chain and tip with.
func tips(chain, genesis string) func(string, []json.RawMessage) (any, error) {
	return func(method string, _ []json.RawMessage) (any, error) {
		switch method {
		case "getblockchaininfo":
			return map[string]any{"chain": chain, "blocks": 1000, "headers": 1000,
				"bestblockhash": strings.Repeat("ab", 32), "initialblockdownload": false}, nil
		case "getblockhash":
			return genesis, nil
		}
		return nil, fmt.Errorf("the fake answers no %s", method)
	}
}

func genesisOf(t *testing.T, c otherchain.Chain, n otherchain.Network) string {
	t.Helper()
	p, err := otherchain.ParamsFor(c, n)
	if err != nil {
		t.Fatal(err)
	}
	return p.GenesisHashes()[0]
}

// party is one operator: a store, a key on Soqucoin and the tool's
// environment, over the two nodes of a bench.
type party struct {
	e                        *env
	out                      *bytes.Buffer
	store, keystore, address string
	clock                    *time.Time
}

// bench is a maker and a taker over one fake node of Soqucoin's regtest and
// one of Bitcoin's, with an offer of Soqucoin for Bitcoin in a file.
type bench struct {
	soq, btc     *fake
	maker, taker *party
	dir, offer   string
	o            swap.Offer
}

func newParty(t *testing.T, dir string, soq, btc *fake) *party {
	t.Helper()
	p := &party{out: &bytes.Buffer{}, store: filepath.Join(dir, "store"), keystore: filepath.Join(dir, "keys.enc")}
	m := keys.NewManager(p.keystore, passphrase)
	kp, err := keys.GenerateKeyForNetwork(types.Regtest.HRP)
	if err == nil {
		err = errors.Join(m.LoadOrCreate(), m.ImportPrivateKey(kp.PrivateKey, kp.PublicKey, kp.Address), m.Save())
	}
	if err != nil {
		t.Fatal(err)
	}
	p.address = kp.Address
	vars := map[string]string{"SOQ_SWAP_PASSPHRASE": passphrase, "SOQ_KEYSTORE_PASSPHRASE": passphrase,
		"SOQ_RPC_URL": soq.srv.URL, "SOQ_OTHER_RPC_URL": btc.srv.URL}
	now := time.Now()
	p.clock = &now
	p.e = &env{getenv: func(k string) string { return vars[k] }, stdout: p.out, passTime: passTime,
		now:   func() time.Time { return *p.clock },
		sleep: func(context.Context, time.Duration) { time.Sleep(2 * time.Millisecond) }}
	return p
}

// args are the arguments of a command with the party's store and key.
func (p *party) args(command string, more ...string) []string {
	return append([]string{command, "-store", p.store, "-keystore", p.keystore, "-address", p.address}, more...)
}

func newBench(t *testing.T) *bench { return newBenchOf(t, false) }

// newBenchOf makes a bench whose offer gives Bitcoin for Soqucoin when
// reverse is set.
func newBenchOf(t *testing.T, reverse bool) *bench {
	t.Helper()
	b := &bench{dir: t.TempDir()}
	b.soq = newFake(t, tips(types.Regtest.ChainID, types.Regtest.GenesisHash))
	b.btc = newFake(t, tips("regtest", genesisOf(t, otherchain.Bitcoin, otherchain.Regtest)))
	for name, p := range map[string]**party{"maker": &b.maker, "taker": &b.taker} {
		dir := filepath.Join(b.dir, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		*p = newParty(t, dir, b.soq, b.btc)
	}
	b.o = swap.Offer{Version: swap.Version, AnswerSeconds: 600, Expires: time.Now().Unix() + 3600, Boards: []string{board},
		OfferKeyHash: sha256.Sum256([]byte("the offer's key")),
		Gives:        swap.Side{Chain: lockpair.Soqucoin, Network: types.Regtest.GenesisHash, Amount: 1_000 * 100_000_000},
		Wants:        swap.Side{Chain: lockpair.Bitcoin, Network: genesisOf(t, otherchain.Bitcoin, otherchain.Regtest), Amount: 1_000_000}}
	if reverse {
		b.o.Gives, b.o.Wants = b.o.Wants, b.o.Gives
	}
	b.offer = b.file(t, "offer.json", b.o.Encode)
	return b
}

// options are the flags of a party as a command parsed them.
func (p *party) options() *options {
	return &options{store: p.store, keystore: p.keystore, address: p.address}
}

// file writes a message into the bench's directory and returns its path.
func (b *bench) file(t *testing.T, name string, encode func() ([]byte, error)) string {
	t.Helper()
	data, err := encode()
	if err == nil {
		err = os.WriteFile(filepath.Join(b.dir, name), data, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(b.dir, name)
}

// open runs the opening of a swap, the taker's request beside the maker's
// take, and returns the swap's identifier as each side printed it.
func (b *bench) open(t *testing.T) string {
	t.Helper()
	// The terms begin as half a file: the taker reads them again.
	request, terms := filepath.Join(b.dir, "request.json"), b.file(t, "terms.json", func() ([]byte, error) { return []byte(`{"hash":`), nil })
	asked := make(chan error, 1)
	go func() {
		asked <- b.taker.e.run(context.Background(), b.taker.args("request", "-offer", b.offer, "-board", board, "-out", request, "-terms", terms))
	}()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(2 * time.Millisecond) {
		if _, err := os.Stat(request); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatal("the taker wrote no request")
		}
	}
	if err := b.maker.e.run(context.Background(), b.maker.args("take", "-offer", b.offer, "-request", request, "-out", terms)); err != nil {
		t.Fatalf("take: %v", err)
	}
	if err := <-asked; err != nil {
		t.Fatalf("request: %v", err)
	}
	if b.maker.out.String() != b.taker.out.String() || len(b.maker.out.String()) != 65 {
		t.Fatalf("the maker printed %q and the taker %q, want one identifier", b.maker.out, b.taker.out)
	}
	return strings.TrimSpace(b.maker.out.String())
}

// TestASecondProcessOnTheStoreSignsNothing is the attack on the tool: two
// processes on one store can each fund one lock, and one secret then opens
// both outputs. While a first process holds the store, every command of a
// second is refused with errHeld before it asks a node or writes a file. Once
// the first has ended the store opens again.
func TestASecondProcessOnTheStoreSignsNothing(t *testing.T) {
	b := newBench(t)
	first := exec.Command(os.Args[0])
	first.Env = append(os.Environ(), holdEnv+"="+b.maker.store)
	stdin, errIn := first.StdinPipe()
	stdout, errOut := first.StdoutPipe()
	if err := errors.Join(errIn, errOut, first.Start()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Process.Kill() }()
	if line, _ := bufio.NewReader(stdout).ReadString('\n'); line != "held\n" {
		t.Fatalf("the first process said %q, want it to hold the store", line)
	}
	req := swap.Request{OfferID: mustID(t, b.o), ClaimKeyHash: make([]byte, 32), RefundKeyHash: make([]byte, 20), AnswerBy: time.Now().Unix() + 600}
	request, out := b.file(t, "request.json", req.Encode), filepath.Join(b.dir, "out.json")
	commands := map[string][]string{
		"run":     b.maker.args("run"),
		"take":    b.maker.args("take", "-offer", b.offer, "-request", request, "-out", out),
		"request": b.maker.args("request", "-offer", b.offer, "-board", board, "-out", out, "-terms", filepath.Join(b.dir, "terms.json")),
	}
	for name, args := range commands {
		// A command that is not refused runs on: a request waits for its terms.
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if err := b.maker.e.run(ctx, args); !errors.Is(err, errHeld) {
			t.Errorf("%s beside a process that holds the store: %v, want errHeld", name, err)
		}
		cancel()
	}
	if n := b.soq.asked() + b.btc.asked(); n != 0 {
		t.Errorf("the second process asked its nodes %d times, want none", n)
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the second process wrote a message: %v", err)
	}
	if entries, err := os.ReadDir(b.maker.store); err != nil || len(entries) != 0 {
		t.Errorf("the store holds %d files after the refusals (%v), want none", len(entries), err)
	}
	// Two opens in one process are two holders as well.
	if _, release, err := b.maker.e.open(&options{store: b.taker.store}); err != nil {
		t.Fatal(err)
	} else if _, _, err := b.maker.e.open(&options{store: b.taker.store}); !errors.Is(err, errHeld) {
		t.Errorf("a second open in one process: %v, want errHeld", err)
	} else {
		release()
	}
	_ = stdin.Close()
	if err := first.Wait(); err != nil {
		t.Fatalf("the first process: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := b.maker.e.run(ctx, b.maker.args("run")); err != nil {
		t.Errorf("run after the first process ended: %v, want the store to open", err)
	}
}

func mustID(t *testing.T, o swap.Offer) swap.ID {
	t.Helper()
	id, err := o.ID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// records opens a party's store and returns its records.
func (p *party) records(t *testing.T) []*swap.Record {
	t.Helper()
	s, err := swap.OpenStore(p.store, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	var records []*swap.Record
	for _, id := range ids {
		r, err := s.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, r)
	}
	return records
}

// TestTheOpeningStoresOneSwapOnEachSide holds the three messages of a swap as
// the tool carries them: the taker's request, the maker's terms, and a record
// of the same terms in each store, the maker's as the initiator with the
// secret and the taker's as the responder with the key its request named.
func TestTheOpeningStoresOneSwapOnEachSide(t *testing.T) {
	for name, reverse := range map[string]bool{"Soqucoin for Bitcoin": false, "Bitcoin for Soqucoin": true} {
		t.Run(name, func(t *testing.T) {
			b := newBenchOf(t, reverse)
			id := b.open(t)
			made, taken := b.maker.records(t), b.taker.records(t)
			if len(made) != 1 || len(taken) != 1 {
				t.Fatalf("%d and %d records, want one in each store", len(made), len(taken))
			}
			m, k := made[0], taken[0]
			if m.ID.String() != id || k.ID != m.ID || m.Role != swap.Initiator || k.Role != swap.Responder || m.Secret == nil || k.Secret != nil {
				t.Errorf("the maker holds %v as %s and the taker %v as %s, want %s in both roles and the secret with the maker alone", m, m.Role, k, k.Role, id)
			}
			key, err := otherchain.NewKey(k.Key)
			if err != nil {
				t.Fatal(err)
			}
			// The taker's key of Bitcoin takes lock R back, or claims lock I.
			named, soq := k.Terms.Responder.RefundKeyHash, k.Terms.Initiator.ClaimKeyHash
			if reverse {
				named, soq = soq, named
			}
			own := keys.NewManager(b.taker.keystore, passphrase)
			if err := own.Load(); err != nil {
				t.Fatal(err)
			}
			public, err := own.PublicKeyFor(b.taker.address)
			if err != nil {
				t.Fatal(err)
			}
			if hash, want := key.KeyHash(), sha256.Sum256(public); !bytes.Equal(named, hash[:]) || !bytes.Equal(soq, want[:]) {
				t.Error("the terms name other keys of the taker than its record's on Bitcoin and its own on Soqucoin")
			}
		})
	}
}

// TestACommandThatCannotWriteItsMessageStoresNothing holds the order of take
// and of request: the file of -out is named before the store is opened, so no
// record is left whose terms nobody received.
func TestACommandThatCannotWriteItsMessageStoresNothing(t *testing.T) {
	b := newBench(t)
	req := swap.Request{OfferID: mustID(t, b.o), ClaimKeyHash: make([]byte, 32), RefundKeyHash: make([]byte, 20), AnswerBy: time.Now().Unix() + 600}
	request := b.file(t, "request.json", req.Encode)
	for name, args := range map[string][]string{
		"take":    b.maker.args("take", "-offer", b.offer, "-request", request),
		"request": b.maker.args("request", "-offer", b.offer, "-board", board, "-terms", request),
	} {
		if err := b.maker.e.run(context.Background(), args); err == nil || !strings.Contains(err.Error(), "-out") {
			t.Errorf("%s with no -out: %v, want it refused", name, err)
		}
	}
	// A request with no file for the terms would wait to the end for nothing.
	err := b.maker.e.run(context.Background(), b.maker.args("request", "-offer", b.offer, "-board", board, "-out", filepath.Join(b.dir, "out.json")))
	if err == nil || !strings.Contains(err.Error(), "-terms") {
		t.Errorf("request with no -terms: %v, want it refused", err)
	}
	if _, err := os.Stat(b.maker.store); !errors.Is(err, os.ErrNotExist) || b.soq.asked()+b.btc.asked() != 0 {
		t.Errorf("the store was made (%v) or a node asked, want neither", err)
	}
	env := b.maker.e.getenv
	b.maker.e.getenv = func(k string) string {
		return map[string]string{"SOQ_SWAP_PASSPHRASE": passphrase, "SOQ_KEYSTORE_PASSPHRASE": passphrase}[k]
	}
	err = b.maker.e.run(context.Background(), b.maker.args("take", "-offer", b.offer, "-request", request, "-out", filepath.Join(b.dir, "terms.json")))
	if err == nil || !strings.Contains(err.Error(), "SOQ_OTHER_RPC_URL") || len(b.maker.records(t)) != 0 {
		t.Errorf("take with no node of Bitcoin named: %v, want it refused with nothing stored", err)
	}
	// Terms the maker could not write reach nobody. The swap is withdrawn
	// before a pass can fund it, and the offer is taken again.
	b.maker.e.getenv, b.maker.e.legs = env, nil // the legs of the other environment go with it
	err = b.maker.e.run(context.Background(), b.maker.args("take", "-offer", b.offer, "-request", request, "-out", filepath.Join(b.dir, "none", "terms.json")))
	made := b.maker.records(t)
	if err == nil || len(made) != 1 {
		t.Fatalf("take into a directory that is not there: %v and %d records, want an error and the one record", err, len(made))
	}
	if last := made[0].Entries[len(made[0].Entries)-1]; last.Kind != swap.EntryClosed || last.Outcome != swap.OutcomeClean {
		t.Errorf("the swap whose terms were not written ends in %+v, want it closed clean", last)
	}
	if err := b.maker.e.run(context.Background(), b.maker.args("take", "-offer", b.offer, "-request", request, "-out", filepath.Join(b.dir, "terms.json"))); err != nil {
		t.Errorf("the offer taken again after the withdrawal: %v", err)
	}
}

// TestARequestHoldsItsKeyUntilItsTermsAreAccepted holds the taker's wait: terms
// an earlier request left in the file, and a node that gives Accept no answer,
// end no request. The maker stored its swap under the key this request named,
// and a request made again would name another.
func TestARequestHoldsItsKeyUntilItsTermsAreAccepted(t *testing.T) {
	earlier := newBench(t)
	earlier.open(t)
	stale, err := os.ReadFile(filepath.Join(earlier.dir, "terms.json"))
	if err != nil {
		t.Fatal(err)
	}
	b := newBench(t)
	request, made := filepath.Join(b.dir, "request.json"), filepath.Join(b.dir, "made.json")
	terms := b.file(t, "terms.json", func() ([]byte, error) { return stale, nil })
	asked := make(chan error, 1)
	go func() {
		asked <- b.taker.e.run(context.Background(), b.taker.args("request", "-offer", b.offer, "-board", board, "-out", request, "-terms", terms))
	}()
	wait := func(what string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); !done(); time.Sleep(2 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
		}
	}
	wait("the taker wrote no request", func() bool { _, err := os.Stat(request); return err == nil })
	if err := b.maker.e.run(context.Background(), b.maker.args("take", "-offer", b.offer, "-request", request, "-out", made)); err != nil {
		t.Fatalf("take: %v", err)
	}
	none := func(string, []json.RawMessage) (any, error) { return nil, errors.New("no answer") }
	soq, btc := b.soq.set(none), b.btc.set(none)
	n := b.soq.asked() + b.btc.asked()
	data, err := os.ReadFile(made)
	if err == nil {
		err = os.WriteFile(terms, data, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
	wait("the taker asked no node for the maker's terms", func() bool { return b.soq.asked()+b.btc.asked() > n })
	select {
	case err := <-asked:
		t.Fatalf("the request ended while its nodes gave no answer: %v", err)
	default:
	}
	b.soq.set(soq)
	b.btc.set(btc)
	if err := <-asked; err != nil {
		t.Fatalf("request: %v", err)
	}
	data, err = os.ReadFile(request)
	if err != nil {
		t.Fatal(err)
	}
	req, err := swap.ParseRequest(data)
	if err != nil {
		t.Fatal(err)
	}
	taken := b.taker.records(t)
	if len(taken) != 1 {
		t.Fatalf("%d records, want the one swap", len(taken))
	}
	if key, err := otherchain.NewKey(taken[0].Key); err != nil {
		t.Fatal(err)
	} else if hash := key.KeyHash(); !bytes.Equal(hash[:], req.RefundKeyHash) {
		t.Error("the record holds another key than the request named")
	}
}

// TestAMessageFileIsReadToItsLimit holds the read of a message: a file of any
// length costs the command no more than a message and one byte.
func TestAMessageFileIsReadToItsLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terms.json")
	f, err := os.Create(path) //nolint:gosec // a file of the test
	if err == nil {
		err = errors.Join(f.Truncate(1<<28), f.Close())
	}
	if err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err = message(path, "terms", swap.ParseTerms)
	runtime.ReadMemStats(&after)
	if read := after.TotalAlloc - before.TotalAlloc; err == nil || read > 1<<20 {
		t.Errorf("a file of 256 MiB: %v after %d bytes allocated, want it refused within a message's length", err, read)
	}
}

// TestAnErrorThatHoldsTheSecretIsNotPrinted holds the one place the tool
// prints what a pass answered: an error whose text holds the secret of the
// maker's record, or the key of either record, is replaced.
func TestAnErrorThatHoldsTheSecretIsNotPrinted(t *testing.T) {
	b := newBench(t)
	b.open(t)
	for _, p := range []*party{b.maker, b.taker} {
		r := p.records(t)[0]
		texts := []string{"the node says no", hex.EncodeToString(r.Key), strings.ToUpper(hex.EncodeToString(r.Key))}
		if r.Secret != nil {
			texts = append(texts, hex.EncodeToString(r.Secret[:]))
		}
		s, release, err := p.e.open(p.options())
		if err != nil {
			t.Fatal(err)
		}
		for i, text := range texts {
			echo := func(string, []json.RawMessage) (any, error) { return nil, errors.New("the node echoes " + text) }
			b.soq.answer, b.btc.answer = echo, echo
			_, err := p.e.pass(context.Background(), p.options(), s, r.ID)
			if err == nil || strings.Contains(strings.ToLower(explain("", err)), strings.ToLower(text)) != (i == 0) {
				t.Errorf("a pass whose node echoes text %d answered %v, want a sealed value withheld and the node's own words printed", i, err)
			}
		}
		release()
	}
	// A pass can learn the secret and fail with it in one go: the error is held
	// to the record as the pass left it.
	secret, p := b.maker.records(t)[0].Secret, b.taker
	r := p.records(t)[0]
	s, release, err := p.e.open(p.options())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	learned := false
	echo := func(string, []json.RawMessage) (any, error) {
		if next := *r; !learned {
			learned = true
			next.Secret = secret
			next.Entries = append(slices.Clone(r.Entries), swap.Entry{Kind: swap.EntrySecretSeen, Lock: swap.LockR, TxID: strings.Repeat("cd", 32), Time: time.Now().Unix()})
			if err := s.Put(&next); err != nil {
				t.Errorf("the record with the secret: %v", err)
			}
		}
		return nil, errors.New("the node echoes " + hex.EncodeToString(secret[:]))
	}
	b.soq.set(echo)
	b.btc.set(echo)
	if _, err := p.e.pass(context.Background(), p.options(), s, r.ID); err == nil || strings.Contains(err.Error(), hex.EncodeToString(secret[:])) {
		t.Errorf("a pass that learned the secret and failed with it answered %v, want the secret withheld", err)
	}
}

// TestARequestNobodyAnswersStoresNothing holds the end of the taker's wait:
// with no terms by answer_by the request ends in an error, the store holds no
// record and no key, and the next request names another key.
func TestARequestNobodyAnswersStoresNothing(t *testing.T) {
	b := newBench(t)
	p := b.taker
	p.e.sleep = func(context.Context, time.Duration) { *p.clock = p.clock.Add(time.Minute) }
	var named [2]string
	for i := range named {
		start := *p.clock
		request := filepath.Join(b.dir, fmt.Sprintf("request-%d.json", i))
		err := p.e.run(context.Background(), p.args("request", "-offer", b.offer, "-board", board, "-out", request, "-terms", filepath.Join(b.dir, "none.json")))
		if err == nil || !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a request nobody answers: %v, want the missing terms", err)
		}
		if waited := p.clock.Sub(start); waited <= 600*time.Second || waited > 602*time.Second+time.Minute {
			t.Errorf("the request waited %v, want just past the offer's 600 seconds", waited)
		}
		data, err := os.ReadFile(request)
		if err != nil {
			t.Fatal(err)
		}
		req, err := swap.ParseRequest(data)
		if err != nil {
			t.Fatal(err)
		}
		named[i] = hex.EncodeToString(req.RefundKeyHash)
	}
	if named[0] == named[1] {
		t.Error("two requests name one key, want a key drawn for each")
	}
	if entries, err := os.ReadDir(p.store); err != nil || len(entries) != 0 {
		t.Errorf("the store holds %d files (%v), want none", len(entries), err)
	}
	// Terms that arrive after the wait are accepted by nobody. The maker takes
	// the request at the first wait, and its terms reach the file once the
	// clock is past answer_by.
	request, made, terms := filepath.Join(b.dir, "late.json"), filepath.Join(b.dir, "made.json"), filepath.Join(b.dir, "late-terms.json")
	start := *p.clock
	*b.maker.clock = start // the two earlier requests moved the taker's clock
	p.e.sleep = func(context.Context, time.Duration) {
		if _, err := os.Stat(made); err != nil {
			if err := b.maker.e.run(context.Background(), b.maker.args("take", "-offer", b.offer, "-request", request, "-out", made)); err != nil {
				t.Errorf("take: %v", err)
			}
		}
		if *p.clock = p.clock.Add(time.Minute); p.clock.Sub(start) > 600*time.Second {
			data, err := os.ReadFile(made)
			if err == nil {
				err = os.WriteFile(terms, data, 0o600)
			}
			if err != nil {
				t.Error(err)
			}
		}
	}
	err := p.e.run(context.Background(), p.args("request", "-offer", b.offer, "-board", board, "-out", request, "-terms", terms))
	if _, errTerms := os.Stat(terms); err == nil || errTerms != nil || len(p.records(t)) != 0 {
		t.Errorf("a request whose terms came after its wait: %v (the terms' file: %v), want it refused with nothing stored", err, errTerms)
	}
	// A request leaves only once both of the taker's nodes answered.
	none := func(string, []json.RawMessage) (any, error) { return nil, errors.New("no answer") }
	for _, f := range []*fake{b.soq, b.btc} {
		was := f.set(none)
		unsent := filepath.Join(b.dir, "unsent.json")
		err := p.e.run(context.Background(), p.args("request", "-offer", b.offer, "-board", board, "-out", unsent, "-terms", terms))
		if _, errOut := os.Stat(unsent); err == nil || !errors.Is(errOut, os.ErrNotExist) {
			t.Errorf("a request with a node that gives no answer: %v (its file: %v), want it refused and nothing written", err, errOut)
		}
		f.set(was)
	}
}

// TestAMessageAtItsPathIsPublished holds what a command does when its message
// was written and the directory's entry was not forced out: the other side may
// have read it, so the taker keeps its key and waits, and the maker keeps its
// swap open.
func TestAMessageAtItsPathIsPublished(t *testing.T) {
	writeFile = func(path string, data []byte, perm os.FileMode) error {
		return errors.Join(atomicfile.WriteFile(path, data, perm), fmt.Errorf("the directory: %w", atomicfile.ErrWrittenNotDurable))
	}
	t.Cleanup(func() { writeFile = atomicfile.WriteFile })
	b := newBench(t)
	b.open(t)
	made, taken := b.maker.records(t), b.taker.records(t)
	if len(made) != 1 || len(taken) != 1 || len(made[0].Entries) != 0 {
		t.Errorf("%d and %d records, the maker's with entries %+v: want one open swap on each side", len(made), len(taken), made)
	}
}

// TestAnAddressOfAnotherNetworkIsRefused holds -address to the network of the
// swap before a leg is made: a swap stored under such an address would be
// refused at its first spend on Soqucoin, with the other lock funded.
func TestAnAddressOfAnotherNetworkIsRefused(t *testing.T) {
	b := newBench(t)
	kp, err := keys.GenerateKeyForNetwork(types.Stagenet.HRP)
	if err != nil {
		t.Fatal(err)
	}
	o := b.taker.options()
	o.address = kp.Address
	if _, err := b.taker.e.leg(o, b.o.Gives); err == nil || !strings.Contains(err.Error(), "-address") || b.soq.asked() != 0 {
		t.Errorf("a stagenet address for a swap on regtest: %v, want -address refused before the node is asked", err)
	}
}

// TestAPassHasATimeOfItsOwn holds the time of a pass: it is longer than a
// leg's limit for one call, and a node that answers nothing ends the pass in
// that time with an error that names it, and never holds the command.
func TestAPassHasATimeOfItsOwn(t *testing.T) {
	if passTime <= swap.DefaultLimit {
		t.Fatalf("a pass has %v and one call of a leg %v, want the pass longer", passTime, swap.DefaultLimit)
	}
	b := newBench(t)
	b.open(t)
	for _, f := range []*fake{b.soq, b.btc} {
		f.mu.Lock()
		f.hang = true
		f.mu.Unlock()
	}
	p := b.maker
	p.e.passTime = 300 * time.Millisecond
	s, release, err := p.e.open(p.options())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ids, err := s.List()
	if err != nil || len(ids) != 1 {
		t.Fatalf("%d records (%v), want one", len(ids), err)
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	state, err := p.e.pass(ctx, p.options(), s, ids[0])
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the pass took %v, want it to end in its own time", took)
	}
	if line := explain(state, err); err == nil || !strings.Contains(line, "did not answer") {
		t.Errorf("a pass over nodes that answer nothing: %q, want the state named", line)
	}
}

// stepper is a pass the loop is run with in place of the machines: it
// returns the answers of a script, one a call.
type stepper struct {
	answers []answer
	calls   int
}

type answer struct {
	state swap.State
	err   error
}

func (s *stepper) step(context.Context, *options, *swap.Store, swap.ID) (swap.State, error) {
	a := s.answers[min(s.calls, len(s.answers)-1)]
	s.calls++
	return a.state, a.err
}

// TestThePassesOverAStore holds the loop of run: while a leg reads a large
// mempool the next pass follows with no wait, every other pass waits, a state
// is printed once while it stands, and the command ends when the swap closed.
func TestThePassesOverAStore(t *testing.T) {
	b := newBench(t)
	b.open(t)
	p := b.maker
	unread := fmt.Errorf("%w: %w: %w: 3 of the mempool's 9 entries were not read", swap.ErrUnsent, swap.ErrFundingWaits, otherchain.ErrMempoolUnread)
	script := &stepper{answers: []answer{{swap.StateFunding, unread}, {swap.StateFunding, unread}, {swap.StateFunding, nil},
		{swap.StateFunding, nil}, {swap.StateLocked, nil}, {swap.ClosedComplete, nil}}}
	var waits []int
	p.e.step = script.step
	p.e.sleep = func(_ context.Context, d time.Duration) {
		if d != passEvery {
			t.Errorf("a wait of %v between two passes, want %v", d, passEvery)
		}
		waits = append(waits, script.calls)
	}
	p.out.Reset()
	if err := p.e.run(context.Background(), p.args("run")); err != nil {
		t.Fatal(err)
	}
	if script.calls != 6 {
		t.Errorf("%d passes, want the six up to the close", script.calls)
	}
	if fmt.Sprint(waits) != "[3 4 5]" {
		t.Errorf("the loop waited after passes %v, want none after the two that left the mempool unread and none after the close", waits)
	}
	lines := strings.Split(strings.TrimSpace(p.out.String()), "\n")
	if len(lines) != 4 || !strings.Contains(lines[0], "3 of the mempool's 9 entries") || !strings.Contains(lines[0], "nothing was sent") ||
		!strings.HasSuffix(lines[1], " funding") || !strings.HasSuffix(lines[2], " locked") || !strings.HasSuffix(lines[3], " closed-complete") {
		t.Errorf("the loop printed %q, want the unread count once, then funding, locked and closed-complete once each", lines)
	}
	// An interrupt ends a command whose swap stays open.
	ctx, cancel := context.WithCancel(context.Background())
	script.answers, script.calls = []answer{{swap.StateLocked, nil}}, 0
	p.e.sleep = func(context.Context, time.Duration) { cancel() }
	if err := p.e.run(ctx, p.args("run")); err != nil || script.calls != 1 {
		t.Errorf("run under an interrupt: %v after %d passes, want it to end after one", err, script.calls)
	}
	// A close that came with an error is no close yet: the pass is made again.
	script.answers, script.calls = []answer{{swap.ClosedComplete, errors.New("node I gave no answer")}, {swap.ClosedComplete, nil}}, 0
	p.e.sleep = func(context.Context, time.Duration) {}
	if err := p.e.run(context.Background(), p.args("run")); err != nil || script.calls != 2 {
		t.Errorf("run over a close with an error: %v after %d passes, want a second pass", err, script.calls)
	}
	// A swap closed lost is passed again: the machine sends the refund of the
	// party's own lock only after that close. Each other close ends the loop.
	for state, want := range map[swap.State]int{swap.ClosedLost: 3, swap.ClosedRefunded: 1, swap.ClosedClean: 1} {
		ctx, cancel := context.WithCancel(context.Background())
		script.answers, script.calls = []answer{{state, nil}}, 0
		p.e.sleep = func(context.Context, time.Duration) {
			if script.calls == 3 {
				cancel()
			}
		}
		p.out.Reset()
		if err := p.e.run(ctx, p.args("run")); err != nil || script.calls != want || strings.Count(p.out.String(), "\n") != 1 {
			t.Errorf("run over a swap %s: %v after %d passes and %q, want %d passes and one line", state, err, script.calls, p.out.String(), want)
		}
		cancel()
	}
}

// TestExplainNamesWhatAPassAnswered holds each state that reads oddly to the
// sentence the operator is given, with the error as a leg wraps it.
func TestExplainNamesWhatAPassAnswered(t *testing.T) {
	unsent := func(err error) error { return fmt.Errorf("%w: %w", swap.ErrUnsent, err) }
	cases := []struct {
		state swap.State
		err   error
		want  []string
	}{
		{swap.StateLocked, nil, []string{"locked"}},
		{swap.StateAttention, nil, []string{"attention: the operator chooses, and no secret is shown for the first time", "docs/SWAP_TOOL.md"}},
		{swap.ClosedLost, nil, []string{"closed-lost: the other side's spend won", "takes back an output"}},
		{swap.ClosedRefunded, nil, []string{"closed-refunded"}},
		{swap.StateFunding, unsent(fmt.Errorf("%w: %w: 7 of 9", swap.ErrFundingWaits, otherchain.ErrMempoolUnread)), []string{"funding: the node's mempool is large and is read over several passes", "nothing was sent", "7 of 9"}},
		{swap.StateClaimed, otherchain.ErrMempoolUnread, []string{"claimed: the node's mempool is large", "the next pass follows at once"}},
		{swap.StateFunding, unsent(fmt.Errorf("%w: abcd", swap.ErrFundingWaits)), []string{"pays this lock waits", "abandoned", "nothing was sent", "abcd"}},
		{"", unsent(htlc.ErrTipMoved), []string{"no state: a block arrived between two answers of the Soqucoin node", "nothing was sent"}},
		{"", unsent(otherchain.ErrTipMoved), []string{"a block arrived between two answers of the other chain's node", "nothing was sent"}},
		{swap.StateClaiming, unsent(htlc.ErrLockTooNear), []string{"claiming: the lock height on Soqucoin is too near", "none was sent", "holds the party's own refund back until the other lock is spent"}},
		{swap.StateClaiming, unsent(otherchain.ErrLockTooNear), []string{"the lock height on the other chain is too near", "none was sent", "holds the party's own refund back"}},
		{"", htlc.ErrNoWitness, []string{"prunes witnesses", "a node that keeps them"}},
		{swap.StateClaimed, unsent(otherchain.ErrEstimate), []string{"claimed: the other chain's node gives no fee estimate", "nothing was sent"}},
		{"", swap.ErrOtherChain, []string{"another chain or network"}},
		{"", otherchain.ErrWrongChain, []string{"another chain or network"}},
		{swap.StateFunding, unsent(swap.ErrSettings), []string{"funded from -inputs", "nothing was sent"}},
		{"", fmt.Errorf("the node: %w", context.DeadlineExceeded), []string{"did not answer"}},
		{"", errors.New("an error with no name"), []string{"no state (an error with no name)"}},
	}
	for _, c := range cases {
		line := explain(c.state, c.err)
		for _, want := range c.want {
			if !strings.Contains(line, want) {
				t.Errorf("explain(%q, %v) = %q, want it to hold %q", c.state, c.err, line, want)
			}
		}
		if c.err != nil && errors.Is(c.err, swap.ErrUnsent) != strings.Contains(line, "; nothing was sent") {
			t.Errorf("explain(%q, %v) = %q, want \"nothing was sent\" for ErrUnsent alone", c.state, c.err, line)
		}
	}
}

// TestTheFiguresAreTheSDKs holds that the tool sets no depth, no inclusion, no
// line and no rate of its own: the figures of a side are the SDK's floors, the
// leg of Soqucoin gets the lines the depth was read from, no flag names a
// depth, an inclusion or a line, and the one flag that names a rate is refused
// for a main network before a node is asked.
func TestTheFiguresAreTheSDKs(t *testing.T) {
	for _, amount := range []int64{1, 100 * 100_000_000, 1 << 50} {
		depth, inclusion := figures(swap.Side{Chain: lockpair.Soqucoin, Amount: amount})
		if depth != htlc.MinDepth(amount, line30, line120) || depth != types.MaxReorgDepth || inclusion != htlc.DefaultInclusion {
			t.Errorf("Soqucoin at %d: depth %d and inclusion %d, want %d and %d", amount, depth, inclusion, types.MaxReorgDepth, htlc.DefaultInclusion)
		}
	}
	for _, c := range []otherchain.Chain{otherchain.Bitcoin, otherchain.Litecoin, otherchain.Dogecoin} {
		depth, inclusion := figures(swap.Side{Chain: lockpair.Chain(c), Amount: 1})
		if depth != otherchain.MinDepth(c) || inclusion != lockpair.MinInclusion(lockpair.Chain(c)) {
			t.Errorf("%s: depth %d and inclusion %d, want the package's floors", c, depth, inclusion)
		}
	}
	b := newBench(t)
	for _, name := range []string{"-depth", "-inclusion", "-line-30-shors", "-line-120-shors", "-fee-rate", "-period"} {
		if err := b.maker.e.run(context.Background(), b.maker.args("run", name, "1")); err == nil || !strings.Contains(err.Error(), "not defined") {
			t.Errorf("run %s 1: %v, want the flag refused", name, err)
		}
	}
	main := swap.Side{Chain: lockpair.Bitcoin, Network: genesisOf(t, otherchain.Bitcoin, otherchain.Mainnet), Amount: 1}
	if _, err := b.maker.e.leg(&options{testFee: 1}, main); err == nil || !strings.Contains(err.Error(), "refused on a main network") {
		t.Errorf("a rate for Bitcoin's main network: %v, want it refused", err)
	}
	if _, err := b.maker.e.leg(&options{}, main); err != nil {
		t.Errorf("Bitcoin's main network at the node's estimate: %v", err)
	}
	test := swap.Side{Chain: lockpair.Bitcoin, Network: genesisOf(t, otherchain.Bitcoin, otherchain.Regtest), Amount: 1}
	first, err := b.maker.e.leg(&options{testFee: 2_000}, test)
	if err != nil {
		t.Fatalf("a rate for regtest: %v", err)
	}
	// One leg a chain and network for the life of the process.
	if again, err := b.maker.e.leg(&options{testFee: 2_000}, test); err != nil || again != first {
		t.Errorf("the second leg of one chain and network is another (%v), want the first", err)
	}
	// A machine gets each chain with the figures of its own side.
	p, err := b.maker.e.party(b.maker.options(), nil, b.o.Gives, b.o.Wants)
	if err != nil || p.I.Depth != types.MaxReorgDepth || p.I.Inclusion != htlc.DefaultInclusion || p.R.Depth != 6 || p.R.Inclusion != 3 || p.I.Leg == p.R.Leg {
		t.Errorf("the party of Soqucoin for Bitcoin: %+v, %+v (%v), want 288 and 30 on lock I, 6 and 3 on lock R", p.I, p.R, err)
	}
	// One leg a network: a leg holds its node to one genesis block, and one
	// name covers several test networks of Bitcoin.
	params, err := otherchain.ParamsFor(otherchain.Bitcoin, otherchain.Testnet)
	if err != nil || len(params.GenesisHashes()) < 2 {
		t.Fatalf("Bitcoin's test networks: %v", err)
	}
	var legs []swap.Leg
	for _, genesis := range append(params.GenesisHashes()[:2:2], params.GenesisHashes()[0]) {
		l, err := b.maker.e.leg(b.maker.options(), swap.Side{Chain: lockpair.Bitcoin, Network: genesis})
		if err != nil {
			t.Fatal(err)
		}
		legs = append(legs, l)
	}
	if legs[0] == legs[1] || legs[0] != legs[2] {
		t.Error("two test networks of Bitcoin share a leg, or one network has two")
	}
	if n := b.soq.asked() + b.btc.asked(); n != 0 {
		t.Errorf("the nodes were asked %d times, want none", n)
	}
	if _, err := b.maker.e.leg(&options{}, swap.Side{Chain: lockpair.Bitcoin, Network: strings.Repeat("00", 32)}); err == nil {
		t.Error("a genesis hash of no network gave a leg")
	}
}

// TestOwnInputs holds what the tool hands the leg of Soqucoin to fund from:
// outputs the operator named, each read from the node with the mempool
// counted, and none that the node would refuse after the funding was signed.
func TestOwnInputs(t *testing.T) {
	b := newBench(t)
	p := b.maker
	script, err := address.ScriptFor(p.address)
	if err != nil {
		t.Fatal(err)
	}
	own := hex.EncodeToString(script)
	txid := func(c string) string { return strings.Repeat(c, 64) }
	outs := map[string]map[string]any{
		txid("a"): {"confirmations": 3, "value": 5.0, "scriptPubKey": map[string]any{"hex": own}},
		txid("b"): {"confirmations": types.Regtest.CoinbaseMaturity, "value": 7.0, "coinbase": true, "scriptPubKey": map[string]any{"hex": own}},
		txid("c"): {"confirmations": 0, "value": 5.0, "scriptPubKey": map[string]any{"hex": own}},
		txid("d"): {"confirmations": 3, "value": 5.0, "scriptPubKey": map[string]any{"hex": "0014" + strings.Repeat("00", 20)}},
		txid("e"): {"confirmations": types.Regtest.CoinbaseMaturity - 1, "value": 5.0, "coinbase": true, "scriptPubKey": map[string]any{"hex": own}},
	}
	var counted []string
	b.soq.answer = func(method string, params []json.RawMessage) (any, error) {
		if method != "gettxout" || len(params) != 3 {
			return nil, fmt.Errorf("the fake answers no %s of %d parameters", method, len(params))
		}
		var id string
		_ = json.Unmarshal(params[0], &id)
		counted = append(counted, string(params[2]))
		if out, ok := outs[id]; ok {
			return out, nil
		}
		return nil, nil // spent, or never there
	}
	node := p.e.node("SOQ_RPC", "")
	node.Network = types.Regtest
	read := func(list string) ([]types.UTXO, error) {
		return ownInputs(context.Background(), node, types.Regtest, p.address, list)
	}
	got, err := read(txid("a") + ":0, " + strings.ToUpper(txid("b")) + ":1")
	if err != nil || len(got) != 2 || got[0].Value != 5*100_000_000 || got[1].Vout != 1 || got[1].TxID != txid("b") || got[0].Address != p.address {
		t.Fatalf("two outputs of the party's own: %+v, %v", got, err)
	}
	for _, mempool := range counted {
		if mempool != "true" {
			t.Errorf("gettxout was asked with the mempool %s, want it counted", mempool)
		}
	}
	for name, list := range map[string]string{
		"named twice":          txid("a") + ":0," + txid("a") + ":0",
		"named twice by case":  txid("a") + ":0," + strings.ToUpper(txid("a")) + ":0",
		"no index":             txid("a"),
		"an index of no size":  txid("a") + ":x",
		"spent":                txid("f") + ":0",
		"unconfirmed":          txid("c") + ":0",
		"another script":       txid("d") + ":0",
		"an immature coinbase": txid("e") + ":0",
		"one bad of two":       txid("a") + ":0," + txid("c") + ":0",
	} {
		if got, err := read(list); err == nil || got != nil || !strings.Contains(err.Error(), "-inputs") {
			t.Errorf("%s: %+v, %v, want the input refused", name, got, err)
		}
	}
	if _, err := ownInputs(context.Background(), node, types.Regtest, "not an address", txid("a")+":0"); err == nil {
		t.Error("an address that is none gave inputs")
	}
}
