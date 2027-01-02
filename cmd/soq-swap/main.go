// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

// Command soq-swap runs a swap between Soqucoin and Bitcoin, Litecoin or
// Dogecoin against the caller's own node of each chain:
//
//	soq-swap request STORE PARTY -offer F -board HOST -out F -terms F
//	soq-swap take    STORE PARTY -offer F -request F -out F
//	soq-swap run     STORE PARTY
//
// request is the taker's: it writes its request, waits for the maker's terms
// and stores the swap. take is the maker's answer. run makes one pass after
// another over every swap of the store until each is closed. STORE is -store,
// PARTY is -keystore, -address and -inputs. docs/SWAP_TOOL.md is the guide:
// the environment, the figures, and each state with what to do.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/address"
	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/internal/atomicfile"
	"github.com/soqucoin-labs/soqucoin-sdk/keys"
	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/swap"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

const (
	// line30 and line120 are the value lines of Soqucoin (htlc.MinDepth). The
	// leg's lines and the machine's depth are both read from them, so the two
	// cannot differ. No line is set: every amount waits 288 confirmations.
	line30, line120 int64 = 0, 0
	// passTime is the time of one pass over one swap, ten calls of a leg at its
	// own limit. passEvery is the wait between two passes over the store.
	passTime  = 10 * swap.DefaultLimit
	passEvery = 30 * time.Second
)

// errHeld is the refusal of a store whose directory another process holds.
var errHeld = errors.New("another soq-swap holds the store's directory, or it takes no lock: nothing is read of a node, stored or signed here")

// env is what the command reads from outside its arguments. legs holds the
// leg of each chain and network for the life of the process: a leg keeps what
// it read of its node's mempool, and a new one reads from the start.
type env struct {
	getenv   func(string) string
	stdout   io.Writer
	now      func() time.Time
	sleep    func(context.Context, time.Duration)
	passTime time.Duration
	step     func(ctx context.Context, o *options, s *swap.Store, id swap.ID) (swap.State, error)
	legs     map[string]swap.Leg
}

// options are the values of the flags.
type options struct {
	store, keystore, address, inputs  string
	offer, request, terms, out, board string
	testFee                           int64
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	e := &env{getenv: os.Getenv, stdout: os.Stdout, now: time.Now, sleep: sleep, passTime: passTime}
	if err := e.run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "soq-swap:", err)
		os.Exit(1)
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// run parses the arguments of one command and runs it. No flag sets a depth,
// an inclusion or a value line: the figures are the SDK's (figures).
func (e *env) run(ctx context.Context, args []string) error {
	steps := map[string]func(context.Context, *options) error{"request": e.request, "take": e.take, "run": e.passes}
	if len(args) == 0 || steps[args[0]] == nil {
		return errors.New("usage: soq-swap request|take|run [flags]; run a command with -h for its flags")
	}
	var o options
	fs := flag.NewFlagSet("soq-swap "+args[0], flag.ContinueOnError)
	fs.StringVar(&o.store, "store", "", "directory of the swaps' records, on a local disk; its passphrase is SOQ_SWAP_PASSPHRASE")
	fs.StringVar(&o.keystore, "keystore", "", "keystore file of the key on Soqucoin; its passphrase is SOQ_KEYSTORE_PASSPHRASE")
	fs.StringVar(&o.address, "address", "", "payment address of that key: fundings return their change to it, claims and refunds pay it")
	fs.StringVar(&o.inputs, "inputs", "", "confirmed outputs of -address to fund a lock on Soqucoin from, txid:vout separated by commas; a party that only claims there names none")
	fs.Int64Var(&o.testFee, "test-fee-per-kb", 0, "rate of a claim and a refund on a test network of the other chain, whose node gives no estimate; refused on a main network")
	if args[0] != "run" {
		fs.StringVar(&o.offer, "offer", "", "file with the maker's offer")
		fs.StringVar(&o.out, "out", "", "file to write: the request (request) or the terms (take)")
	}
	switch args[0] {
	case "request":
		fs.StringVar(&o.board, "board", "", "host name of the board the offer was read on")
		fs.StringVar(&o.terms, "terms", "", "file the maker's terms arrive in before the end of the wait")
	case "take":
		fs.StringVar(&o.request, "request", "", "file with the taker's request")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected argument after the flags")
	}
	return steps[args[0]](ctx, &o)
}

// open opens the store and takes the lock of its directory, which the process
// holds until release. Every command calls it before it reads a node.
func (e *env) open(o *options) (*swap.Store, func(), error) {
	passphrase := e.getenv("SOQ_SWAP_PASSPHRASE")
	if o.store == "" || passphrase == "" {
		return nil, nil, errors.New("the store needs -store and SOQ_SWAP_PASSPHRASE")
	}
	s, err := swap.OpenStore(o.store, passphrase)
	if err != nil {
		return nil, nil, err
	}
	release, err := lockDir(o.store)
	return s, release, err
}

// figures returns the depth and the inclusion a swap runs under on a side's
// chain: the SDK's floor for the chain, and on Soqucoin for the amount.
func figures(s swap.Side) (depth, inclusion int64) {
	if s.Chain == lockpair.Soqucoin {
		return htlc.MinDepth(s.Amount, line30, line120), htlc.DefaultInclusion
	}
	return otherchain.MinDepth(otherchain.Chain(s.Chain)), lockpair.MinInclusion(s.Chain)
}

// node returns the client of one node, named by the environment under prefix.
// A client reaches a node on the loopback address alone (rpc.Client).
func (e *env) node(prefix, fallback string) *rpc.Client {
	url := e.getenv(prefix + "_URL")
	if url == "" {
		url = fallback
	}
	return rpc.NewClient(url, e.getenv(prefix+"_USER"), e.getenv(prefix+"_PASSWORD"), nil)
}

// leg returns the leg of a side's chain and network, the same one on every
// call. Each leg asks one node.
func (e *env) leg(o *options, s swap.Side) (swap.Leg, error) {
	name, ok := swap.NetworkName(s.Chain, s.Network)
	if !ok {
		return nil, fmt.Errorf("no network of %s starts at block %s", s.Chain, s.Network)
	}
	key := string(s.Chain) + " " + s.Network // the genesis hash: one name covers three test networks of Bitcoin
	if l := e.legs[key]; l != nil {
		return l, nil
	}
	var l swap.Leg
	var err error
	if s.Chain == lockpair.Soqucoin {
		l, err = e.soqucoin(o, name)
	} else if o.testFee != 0 && name == string(otherchain.Mainnet) {
		err = errors.New("-test-fee-per-kb: refused on a main network, where the rate is the node's estimate")
	} else if e.getenv("SOQ_OTHER_RPC_URL") == "" {
		err = fmt.Errorf("SOQ_OTHER_RPC_URL names no node of %s", s.Chain)
	} else {
		l, err = swap.Otherchain{Node: e.node("SOQ_OTHER_RPC", ""), Chain: otherchain.Chain(s.Chain),
			Network: otherchain.Network(name), Genesis: s.Network, FeePerKB: o.testFee}.Leg()
	}
	if err != nil {
		return nil, err
	}
	if e.legs == nil {
		e.legs = map[string]swap.Leg{}
	}
	e.legs[key] = l
	return l, nil
}

// soqucoin returns the leg of Soqucoin over the caller's key and node. Its
// signer is the key in the process.
func (e *env) soqucoin(o *options, name string) (swap.Leg, error) {
	network := types.Mainnet
	for _, n := range []types.Network{types.Stagenet, types.Regtest} {
		if n.Name == name {
			network = n
		}
	}
	passphrase := e.getenv("SOQ_KEYSTORE_PASSPHRASE")
	if o.keystore == "" || o.address == "" || passphrase == "" {
		return nil, errors.New("the key on Soqucoin needs -keystore, -address and SOQ_KEYSTORE_PASSPHRASE")
	}
	if err := address.Validate(network.HRP, o.address); err != nil {
		return nil, fmt.Errorf("-address is no address of Soqucoin's %s: %w", name, err)
	}
	m := keys.NewManager(o.keystore, passphrase)
	if err := m.Load(); err != nil {
		return nil, fmt.Errorf("keystore: %w", err)
	}
	node := e.node("SOQ_RPC", fmt.Sprintf("http://127.0.0.1:%d", network.RPCPort))
	node.Network = network
	s := swap.Soqucoin{Node: node, Party: htlc.Party{Network: network, Signer: m, Address: o.address}, Line30: line30, Line120: line120}
	if o.inputs != "" {
		s.Inputs = func(ctx context.Context) ([]types.UTXO, error) {
			return ownInputs(ctx, node, network, o.address, o.inputs)
		}
	}
	return s.Leg()
}

// ownInputs reads each outpoint of list from the node as an input of addr. It
// refuses one that is named twice, spent in a block or by a waiting
// transaction, unconfirmed, paying another script, or a coinbase output below
// maturity. The leg calls it when it funds, so it reads the node of that pass.
func ownInputs(ctx context.Context, node *rpc.Client, network types.Network, addr, list string) ([]types.UTXO, error) {
	script, err := address.ScriptFor(addr)
	if err != nil {
		return nil, err
	}
	var inputs []types.UTXO
	named := map[string]bool{}
	for _, item := range strings.Split(strings.ToLower(list), ",") {
		txid, n, _ := strings.Cut(strings.TrimSpace(item), ":")
		vout, err := strconv.ParseUint(n, 10, 32)
		if key := fmt.Sprintf("%s:%d", txid, vout); err != nil || named[key] {
			return nil, fmt.Errorf("-inputs: %q is not txid:vout, or is named twice", item)
		} else {
			named[key] = true
		}
		out, err := node.GetTxOut(ctx, txid, uint32(vout), true)
		if err != nil {
			return nil, err
		}
		if out == nil || out.Confirmations < 1 || out.ScriptPubKey.Hex != hex.EncodeToString(script) ||
			out.Coinbase && out.Confirmations < network.CoinbaseMaturity {
			return nil, fmt.Errorf("-inputs: %s is not a confirmed and spendable output of %s, or is spent", item, addr)
		}
		inputs = append(inputs, types.UTXO{TxID: txid, Vout: uint32(vout), Value: out.Value, Address: addr})
	}
	return inputs, nil
}

// party returns what a machine holds for a swap of lock I on side i and lock
// R on side r: the two legs, each with the figures of its side.
func (e *env) party(o *options, s *swap.Store, i, r swap.Side) (swap.Party, error) {
	legI, errI := e.leg(o, i)
	legR, errR := e.leg(o, r)
	if err := errors.Join(errI, errR); err != nil {
		return swap.Party{}, err
	}
	p := swap.Party{Store: s, Now: e.now, I: swap.Chain{Leg: legI}, R: swap.Chain{Leg: legR}}
	p.I.Depth, p.I.Inclusion = figures(i)
	p.R.Depth, p.R.Inclusion = figures(r)
	return p, nil
}

// opening opens the store and returns the party of an offer's two sides, for
// a command that names the file it will write: one that names none stores
// nothing.
func (e *env) opening(o *options, offer swap.Offer) (swap.Party, func(), error) {
	if o.out == "" {
		return swap.Party{}, nil, errors.New("-out: the command needs the file it writes")
	}
	s, release, err := e.open(o)
	if err != nil {
		return swap.Party{}, nil, err
	}
	p, err := e.party(o, s, offer.Gives, offer.Wants)
	if err != nil {
		release()
	}
	return p, release, err
}

// message reads a file and parses it as one message of a swap.
func message[T any](path, what string, parse func([]byte) (T, error)) (T, error) {
	var b []byte
	f, err := os.Open(path) //nolint:gosec // the operator's own path
	if err == nil {
		// No more is read than a message may hold and one byte, which parse refuses.
		b, err = io.ReadAll(io.LimitReader(f, swap.MaxMessageBytes+1))
		_ = f.Close()
	}
	if err != nil {
		var none T
		return none, fmt.Errorf("-%s: %w", what, err)
	}
	return parse(b)
}

// writeFile writes a message's file. A test replaces it.
var writeFile = atomicfile.WriteFile

// write writes a message to the file of -out, whole or not at all. A message
// that is at its path is published, and the other side may have read it: an
// entry of the directory that was not forced out ends no command.
func write(path string, b []byte, err error) error {
	if err == nil {
		err = writeFile(path, b, 0o600)
	}
	if errors.Is(err, atomicfile.ErrWrittenNotDurable) {
		return nil
	}
	return err
}

// request is the taker's side of the opening. It draws the key of the chain
// that is not Soqucoin, writes the request, waits for the maker's terms until
// the end of the wait, and stores the swap (ResponderMachine.Accept). The key
// is in no file before the record holds it: a process that stops while it
// waits stored nothing, and the request is made again with a new key.
func (e *env) request(ctx context.Context, o *options) error {
	offer, err := message(o.offer, "offer", swap.ParseOffer)
	if err == nil {
		err = offer.Check(o.board, e.now())
	}
	id, errID := offer.ID()
	if err := errors.Join(err, errID); err != nil {
		return err
	}
	if o.terms == "" {
		return errors.New("-terms: the command needs the file the terms arrive in")
	}
	p, release, err := e.opening(o, offer)
	if err != nil {
		return err
	}
	defer release()
	raw := make([]byte, 32)
	key, err := otherchain.NewKey(raw)
	for err != nil { // all but a few of 2^128 draws are a key
		_, _ = rand.Read(raw)
		key, err = otherchain.NewKey(raw)
	}
	other := key.KeyHash()
	req := swap.Request{OfferID: id, ClaimKeyHash: other[:], RefundKeyHash: other[:], AnswerBy: e.now().Unix() + offer.AnswerSeconds}
	if offer.Gives.Chain == lockpair.Soqucoin {
		req.ClaimKeyHash, err = p.I.KeyHash(ctx)
	} else {
		req.RefundKeyHash, err = p.R.KeyHash(ctx)
	}
	if err != nil {
		return err
	}
	// Both nodes are read before the request leaves: one that gives no answer,
	// or is of another network, would fail every Accept of the wait.
	_, errI := p.I.Tip(ctx, offer.Gives)
	_, errR := p.R.Tip(ctx, offer.Wants)
	b, err := req.Encode()
	if err := write(o.out, b, errors.Join(errI, errR, err)); err != nil {
		return err
	}
	// Until the end of the wait the terms are read again and accepted again:
	// the file may not be there or whole yet, or be an earlier request's, and a
	// node may give Accept no answer. The key is held all that time, and
	// nothing is accepted after it.
	machine, last := &swap.ResponderMachine{Party: p}, errors.New("the wait ended")
	for ; e.now().Unix() <= req.AnswerBy && ctx.Err() == nil; e.sleep(ctx, time.Second) {
		terms, err := message(o.terms, "terms", swap.ParseTerms)
		var swapID swap.ID
		if err == nil {
			swapID, err = machine.Accept(ctx, offer, req, terms, raw)
		}
		if last = err; err == nil {
			_, err = fmt.Fprintln(e.stdout, swapID)
			return err
		}
	}
	return fmt.Errorf("no terms were accepted, and a new request draws a new key: %w", last)
}

// take is the maker's answer to a request: the terms of a swap, written to
// -out once the store holds the record with its secret (InitiatorMachine.Take).
// A swap whose terms could not be written is withdrawn.
func (e *env) take(ctx context.Context, o *options) error {
	offer, errO := message(o.offer, "offer", swap.ParseOffer)
	req, errR := message(o.request, "request", swap.ParseRequest)
	if err := errors.Join(errO, errR); err != nil {
		return err
	}
	p, release, err := e.opening(o, offer)
	if err != nil {
		return err
	}
	defer release()
	machine := &swap.InitiatorMachine{Party: p}
	terms, err := machine.Take(ctx, offer, req)
	if err != nil {
		return err
	}
	id, errID := terms.ID()
	b, err := terms.Encode()
	if err := write(o.out, b, errors.Join(err, errID)); err != nil {
		// Nobody received these terms: the swap is given up before a pass funds it.
		return errors.Join(err, machine.Withdraw(id))
	}
	_, err = fmt.Fprintln(e.stdout, id)
	return err
}

// pass makes one pass over one swap in the role its record holds, in a time
// of its own: a leg ends each call in its limit and in half of what the pass
// has left, so a node that answers nothing costs one pass of one swap. The
// command prints a pass's error, so one whose text holds the record's secret
// or key is replaced.
func (e *env) pass(ctx context.Context, o *options, s *swap.Store, id swap.ID) (swap.State, error) {
	r, err := s.Get(id)
	if err != nil {
		return "", err
	}
	p, err := e.party(o, s, r.Terms.Initiator.Side, r.Terms.Responder.Side)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, e.passTime)
	defer cancel()
	step := (&swap.ResponderMachine{Party: p}).Step
	if r.Role == swap.Initiator {
		step = (&swap.InitiatorMachine{Party: p}).Step
	}
	state, stepErr := step(ctx, id)
	if stepErr == nil {
		return state, nil
	}
	// The record is read again: the pass may have learned the secret it echoes.
	if r, err = s.Get(id); err != nil {
		return state, fmt.Errorf("a pass failed, and its error is not printed: the record was not read again: %w", err)
	}
	held := [][]byte{r.Key}
	if r.Secret != nil {
		held = append(held, r.Secret[:])
	}
	for _, v := range held {
		if len(v) > 0 && strings.Contains(strings.ToLower(stepErr.Error()), hex.EncodeToString(v)) {
			return state, errors.New("an error whose text held the swap's secret or key is not printed")
		}
	}
	return state, stepErr
}

// passes makes one pass after another over every swap of the store, and
// prints a swap's state when it changed. It ends once every swap is closed
// clean, complete or refunded with no error, or at an interrupt. A swap
// closed lost is passed again: its close was decided on the other lock, and
// the machine takes back an output of the party's own lock only on a later
// pass. While a leg reads a large mempool for a funding that
// waits (otherchain.ErrMempoolUnread) the next pass follows at once: a pass
// that waited would read more slowly than the mempool grows.
func (e *env) passes(ctx context.Context, o *options) error {
	s, release, err := e.open(o)
	if err != nil {
		return err
	}
	defer release()
	step := e.step
	if step == nil {
		step = e.pass
	}
	said := map[swap.ID]string{}
	for ctx.Err() == nil {
		ids, err := s.List()
		if err != nil {
			return err
		}
		open, unread := 0, false
		for _, id := range ids {
			state, err := step(ctx, o, s, id)
			if line := explain(state, err); line != said[id] && ctx.Err() == nil {
				said[id] = line
				_, _ = fmt.Fprintf(e.stdout, "%s %s %s\n", e.now().UTC().Format(time.RFC3339), id, line)
			}
			if !strings.HasPrefix(string(state), "closed-") || state == swap.ClosedLost || err != nil {
				open++
			}
			unread = unread || errors.Is(err, otherchain.ErrMempoolUnread)
		}
		if open == 0 {
			return nil
		}
		if !unread {
			e.sleep(ctx, passEvery)
		}
	}
	return nil
}

// named are the answers of a pass that read oddly, each with what it means
// for the operator. The first that matches is printed before the error.
var named = []struct {
	is   error
	text string
}{
	{otherchain.ErrMempoolUnread, "the node's mempool is large and is read over several passes; the step that needs it waits until all of it is read, and the next pass follows at once"},
	{swap.ErrFundingWaits, "a transaction that pays this lock waits at the node or in its wallet; nothing is signed while it does, and an abandoned one holds this swap's funding back for good"},
	{htlc.ErrTipMoved, "a block arrived between two answers of the Soqucoin node; the pass is lost and the next reads again"},
	{otherchain.ErrTipMoved, "a block arrived between two answers of the other chain's node; the pass is lost and the next reads again"},
	{htlc.ErrLockTooNear, "the lock height on Soqucoin is too near for a claim, and none was sent; a signed claim in the record holds the party's own refund back until the other lock is spent"},
	{otherchain.ErrLockTooNear, "the lock height on the other chain is too near for a claim, and none was sent; a signed claim in the record holds the party's own refund back until the other lock is spent"},
	{htlc.ErrNoWitness, "the Soqucoin node prunes witnesses and cannot say how the lock was spent; run against a node that keeps them"},
	{otherchain.ErrEstimate, "the other chain's node gives no fee estimate; a raise pays the estimate alone, so none is signed"},
	{swap.ErrOtherChain, "a node is of another chain or network than the swap's"},
	{otherchain.ErrWrongChain, "a node is of another chain or network than the swap's"},
	{swap.ErrSettings, "the settings run no such step; a lock on Soqucoin is funded from -inputs"},
	{context.DeadlineExceeded, "a node did not answer in the time of a call or of the pass"},
}

// stated are the states that ask something of the operator.
var stated = map[swap.State]string{
	swap.StateAttention: "the operator chooses, and no secret is shown for the first time; docs/SWAP_TOOL.md lists the cases",
	swap.ClosedLost:     "the other side's spend won; run reads the swap again and takes back an output of the party's own lock that stands",
}

// explain returns the line a pass prints: the state, what an error means where
// it has a name, and that nothing was sent where the leg could say so.
func explain(state swap.State, err error) string {
	line := string(state)
	if text := stated[state]; text != "" {
		line += ": " + text
	}
	if err == nil {
		return line
	}
	if line == "" {
		line = "no state"
	}
	for _, n := range named {
		if errors.Is(err, n.is) {
			line += ": " + n.text
			break
		}
	}
	if errors.Is(err, swap.ErrUnsent) {
		line += "; nothing was sent"
	}
	return fmt.Sprintf("%s (%v)", line, err)
}
