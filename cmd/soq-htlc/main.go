// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

// Command soq-htlc runs the Soqucoin side of a cross-chain swap from a
// terminal, one step a call, against your own node:
//
//	soq-htlc key-hash -keystore F -address A
//	soq-htlc script   CONTRACT
//	soq-htlc fund     CONTRACT PARTY -amount SOQ -inputs txid:vout,... (-first | INITIATOR) -record FILE
//	soq-htlc audit    CONTRACT PARTY -amount SOQ -outpoint txid:vout -blocks-to-lock N [PARTICIPANT]
//	soq-htlc claim    CONTRACT PARTY -amount SOQ -outpoint txid:vout -secret-file FILE -to A [-inclusion N | -secret-public] -record FILE
//	soq-htlc refund   CONTRACT PARTY (-outpoint txid:vout | -waiting FILE) -to A -record FILE
//	soq-htlc raise    CONTRACT PARTY -waiting FILE [-amount SOQ] -record FILE
//	soq-htlc secret   CONTRACT -outpoint txid:vout -from-height H
//
// CONTRACT is -network, -hash, -payee-key-hash, -payer-key-hash and
// -lock-height, the values both parties agreed. PARTY is -keystore and
// -address, the caller's own key. Run a command with -h for the rest.
//
// A swap has a lock on each chain, and the participant's has to end early
// enough before the initiator's (package lockpair). fund states the caller's
// role: -first when it holds the secret and funds before any other lock
// exists, or INITIATOR when it funds second: -initiator-chain,
// -initiator-lock-height and -initiator-tip, the initiator's lock on the
// other chain and that chain's tip, read from the caller's own node just
// before, and -initiator-inclusion, the blocks it allows its claim there
// (the chain's floor when not given). fund refuses a lock height that does
// not end early enough before the initiator's. A participant whose swap
// starts on Soqucoin names the lock it will fund on the other chain to audit,
// as PARTICIPANT: -participant-chain, -participant-lock-height and
// -participant-tip; audit then refuses a pair that breaks the rule, at the
// depth of the terms and the claim's default inclusion.
//
// Each step is one function of package htlc, which makes every check of the
// contract before anything is signed; Claim audits once more after the
// record. The command checks what it
// handles itself: the inputs of a funding (an outpoint named twice, spent,
// unconfirmed, paying another script, or a coinbase output below maturity),
// the mode of the secret file, and a record file that exists. It reads the
// flags, opens the keystore and the node, and writes the record. Two flags
// skip checks. With -first, fund checks no lock pair, since a party that
// holds the secret and funds first has no lock to pair with. With
// -secret-public, claim sends inside the margin, replaces a refund waiting in
// the mempool, and audits no second time, since the other chain already shows
// the secret (htlc.ClaimPublicSecret). No other flag skips a check.
//
// fund, claim and refund pay the node's estimate (estimatesmartfee for two
// blocks, never below 1,000 shors a virtual byte) unless -fee-rate names a
// rate. A claim and a refund keep the limits of package tx unless -bulk lets
// them pay up to the bulk rate, 1,000,000 shors a virtual byte: at most 16.76
// SOQ for a claim.
//
// claim allows the claim -inclusion blocks, 30 when it is not given, to get
// into a block before the margin of the depth below the lock height. raise
// runs once a block while the claim waits: at no -fee-rate it pays the
// node's estimate, then the bulk rate in the last 10 blocks before the
// margin and past it, which a block producer of the default settings takes
// outside the standard lane. At no -fee-rate the claim and its child pay at
// most the contract amount together. A child pays for itself and the claim,
// at times more than the claim's output holds: name more outputs of the
// payee's own with -inputs. raise takes the amount, the depth and the value
// lines of a claim from the claim's record, and refuses a terms flag that
// differs from it; a raise of a claim whose record holds no terms needs
// -depth or the lines the claim was made under.
//
// The keystore passphrase is read from SOQ_KEYSTORE_PASSPHRASE and the node
// from SOQ_RPC_URL (default: the network's port on 127.0.0.1), SOQ_RPC_USER
// and SOQ_RPC_PASSWORD. The secret is read from a file that its owner alone
// can read. None of them is a flag, so none is in the process list or the
// shell's history.
//
// refund sends once. From the next block on, refund -waiting FILE, with the
// record of the last refund, sends a new refund that pays more and so has a
// new id: a node announces a transaction to a peer once, and does not
// announce again a refund that a spend paying more took the place of. Run it
// once a block, each time with the record of the refund it sent last, until a
// refund is in a block at the depth. From the first block that spends the
// output it sends nothing and answers that no unspent output is at the
// outpoint; secret then names the spend: a claim shows the secret, and a
// refund is final at the depth. When a claim waits in the node's mempool,
// refund -waiting prints the secret, sends nothing, writes no record and
// exits with status 3: claim the other chain with it at once. After an error
// of refund -waiting that leaves the outcome unknown, run it again with the
// record it wrote: the next refund pays more. secret reads the node's mempool
// when no block spends the output.
//
// fund, claim and refund write the signed transaction to the -record file
// before the node receives it, and refuse a record that exists. After an
// error that leaves the outcome unknown, send the recorded bytes again with
// the node's sendrawtransaction; running the step again under another record
// builds a second transaction, and a second funding locks a second amount
// until the lock height. The record of a claim holds the secret. A claim that
// ends with "nothing was sent" was held back because the second audit found
// the tip too near the lock height, the output spent or below the depth, or
// could not read the node. The bytes of a claim that would show the secret
// for the first time are never sent. A payee whose secret the other chain
// already shows has nothing to keep private: it runs claim with
// -secret-public, which sends inside the margin, at the lock height and past
// it, while the output is unspent, and pays what replaces a refund that waits
// in the mempool.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/address"
	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/internal/atomicfile"
	"github.com/soqucoin-labs/soqucoin-sdk/keys"
	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

const usage = `usage: soq-htlc <command> [flags]

  key-hash  print the hash of the caller's own key, as a contract names it
  script    print the contract's witnessScript, output script and address
  fund      fund the contract (the payer)
  audit     check the funded output against the terms (either party)
  claim     take the output with the secret (the payee)
  refund    take the output back from the lock height on, and with -waiting
            again each block (the payer)
  raise     raise the fee of a claim or a refund that waits in the mempool
  secret    read the secret from the mined spend of the output, or from a
            claim that waits in the node's mempool

Run a command with -h for its flags`

// env is what the command reads from outside its arguments.
type env struct {
	getenv func(string) string
	stdout io.Writer
	stderr io.Writer
	dial   func(url, user, password string, network types.Network) htlc.Node
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	e := env{getenv: os.Getenv, stdout: os.Stdout, stderr: os.Stderr, dial: dial}
	if err := e.run(ctx, os.Args[1:]); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "soq-htlc:", err)
		}
		os.Exit(exitCode(err))
	}
}

// exitClaimWaiting is the exit status of refund -waiting when a claim waits
// in the node's mempool: the secret is printed, and nothing was sent.
const exitClaimWaiting = 3

// exitCode is the exit status of a command that returned err.
func exitCode(err error) int {
	if errors.Is(err, htlc.ErrClaimWaiting) {
		return exitClaimWaiting
	}
	return 1
}

// dial returns the client of a node on this machine, held to the network.
func dial(url, user, password string, network types.Network) htlc.Node {
	c := rpc.NewClient(url, user, password, nil)
	c.Network = network
	return c
}

// options are the values of the flags.
type options struct {
	network, hash, payee, payer, keystore, address string
	amount, outpoint, inputs, change, to, record   string
	secretFile, waiting                            string
	bulk, secretPublic                             bool
	lockHeight                                     uint64
	depth, feeRate, lockMargin, blocksToLock       int64
	inclusion, fromHeight, line30, line120         int64
	// first and the pair flags state the caller's role in the swap: the
	// other chain's lock, the initiator's to fund, the participant's to
	// audit.
	first                                  bool
	pairChain                              string
	pairLockHeight, pairTip, pairInclusion int64
	// set names the flags the command line gave.
	set map[string]bool
}

// The flags by group, as the commands share them.
var (
	contractFlags = []string{"network", "hash", "payee-key-hash", "payer-key-hash", "lock-height"}
	partyFlags    = []string{"keystore", "address"}
	termsFlags    = []string{"amount", "depth", "line-30-shors", "line-120-shors"}
	spendFlags    = []string{"outpoint", "to", "fee-rate", "bulk", "record"}
	// The other chain's lock: the initiator's, which a second funder names
	// to fund, and the participant's, which a payee names to audit.
	initiatorFlags   = []string{"first", "initiator-chain", "initiator-lock-height", "initiator-tip", "initiator-inclusion"}
	participantFlags = []string{"participant-chain", "participant-lock-height", "participant-tip"}
)

// register declares the named flags on fs.
func (o *options) register(fs *flag.FlagSet, groups ...[]string) {
	for _, group := range groups {
		for _, name := range group {
			switch name {
			case "network":
				fs.StringVar(&o.network, name, "", "mainnet, stagenet or regtest")
			case "hash":
				fs.StringVar(&o.hash, name, "", "SHA-256 of the secret, 64 hexadecimal digits")
			case "payee-key-hash":
				fs.StringVar(&o.payee, name, "", "key hash of the party that claims, 64 hexadecimal digits")
			case "payer-key-hash":
				fs.StringVar(&o.payer, name, "", "key hash of the party that funds and refunds, 64 hexadecimal digits")
			case "lock-height":
				fs.Uint64Var(&o.lockHeight, name, 0, "height from which the refund is valid")
			case "keystore":
				fs.StringVar(&o.keystore, name, "", "the caller's keystore file")
			case "address":
				fs.StringVar(&o.address, name, "", "payment address of the caller's own key in the keystore")
			case "amount":
				fs.StringVar(&o.amount, name, "", "value of the contract's output in SOQ, a decimal")
			case "depth":
				fs.Int64Var(&o.depth, name, 0, "confirmations to wait for; 0 is the floor for the amount, and less is refused")
			case "line-30-shors":
				fs.Int64Var(&o.line30, name, 0, "largest amount in shors that waits 30 confirmations; 0 sets no line")
			case "line-120-shors":
				fs.Int64Var(&o.line120, name, 0, "largest amount in shors that waits 120 confirmations; 0 sets no line; with neither line every amount waits 288")
			case "outpoint":
				fs.StringVar(&o.outpoint, name, "", "the contract's output, txid:vout")
			case "to":
				fs.StringVar(&o.to, name, "", "payment address the spend pays")
			case "fee-rate":
				fs.Int64Var(&o.feeRate, name, 0, "fee rate in shors per virtual byte; 0 takes the node's estimate, never below 1,000; a raise at 0 pays at most the contract amount with its child")
			case "bulk":
				fs.BoolVar(&o.bulk, name, false, "let the spend pay up to the bulk rate, 1,000,000 shors a virtual byte: at most 16.76 SOQ for a claim")
			case "record":
				fs.StringVar(&o.record, name, "", "new file that receives the signed transaction before the node does")
			case "inputs":
				fs.StringVar(&o.inputs, name, "", "confirmed outputs of -address to fund from, txid:vout separated by commas")
			case "change":
				fs.StringVar(&o.change, name, "", "address for the change (default: -address)")
			case "lock-margin":
				fs.Int64Var(&o.lockMargin, name, 0, "least number of blocks between the tip and the lock height")
			case "blocks-to-lock":
				fs.Int64Var(&o.blocksToLock, name, 0, "least number of blocks the tip must leave before the lock height, 1 or more; required")
			case "secret-file":
				fs.StringVar(&o.secretFile, name, "", "file, readable by its owner alone, with the secret as 64 hexadecimal digits")
			case "inclusion":
				fs.Int64Var(&o.inclusion, name, htlc.DefaultInclusion, "blocks allowed for the claim to get into a block, 1 or more")
			case "secret-public":
				fs.BoolVar(&o.secretPublic, name, false, "the secret is already public (the other chain or a mempool shows it): send inside the margin, at the lock height and past it, while the output is unspent; -inclusion is not used")
			case "waiting":
				fs.StringVar(&o.waiting, name, "", "raise: record of the waiting spend, the claim's own or the refund the node holds now; refund: record of the last refund, and when a claim waits in the node's mempool refund prints its secret, sends nothing and exits with status 3")
			case "from-height":
				fs.Int64Var(&o.fromHeight, name, 0, "first block to read, the funding's or below")
			case "first":
				fs.BoolVar(&o.first, name, false, "the caller holds the secret and funds first: no other lock of the swap exists yet")
			case "initiator-chain":
				fs.StringVar(&o.pairChain, name, "", "chain of the initiator's lock when the caller funds second: bitcoin, litecoin or dogecoin")
			case "initiator-lock-height":
				fs.Int64Var(&o.pairLockHeight, name, 0, "lock height of the initiator's lock on that chain")
			case "initiator-tip":
				fs.Int64Var(&o.pairTip, name, 0, "that chain's tip, read from your own node just before")
			case "initiator-inclusion":
				fs.Int64Var(&o.pairInclusion, name, 0, "blocks you allow your claim of the initiator's lock to get into a block; 0 is the chain's floor, and less is refused")
			case "participant-chain":
				fs.StringVar(&o.pairChain, name, "", "chain of the lock you will fund when this contract is the initiator's: bitcoin, litecoin or dogecoin")
			case "participant-lock-height":
				fs.Int64Var(&o.pairLockHeight, name, 0, "lock height of the lock you will fund on that chain")
			case "participant-tip":
				fs.Int64Var(&o.pairTip, name, 0, "that chain's tip, read from your own node just before")
			}
		}
	}
}

// run parses the arguments of one command and runs it.
func (e env) run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	var (
		o    options
		step func(context.Context, *options) error
		fs   = flag.NewFlagSet("soq-htlc "+args[0], flag.ContinueOnError)
	)
	fs.SetOutput(io.Discard) // the parser prints the value it refuses
	switch args[0] {
	case "key-hash":
		o.register(fs, partyFlags)
		step = e.keyHash
	case "script":
		o.register(fs, contractFlags)
		step = e.script
	case "fund":
		o.register(fs, contractFlags, partyFlags, termsFlags, []string{"inputs", "change", "fee-rate", "lock-margin", "record"}, initiatorFlags)
		step = e.fund
	case "audit":
		o.register(fs, contractFlags, partyFlags, termsFlags, []string{"outpoint", "blocks-to-lock"}, participantFlags)
		step = e.audit
	case "claim":
		o.register(fs, contractFlags, partyFlags, termsFlags, spendFlags, []string{"secret-file", "inclusion", "secret-public"})
		step = e.claim
	case "refund":
		o.register(fs, contractFlags, partyFlags, spendFlags, []string{"waiting"})
		step = e.refund
	case "raise":
		o.register(fs, contractFlags, partyFlags, termsFlags, []string{"waiting", "inputs", "fee-rate", "bulk", "record"})
		step = e.raise
	case "secret":
		o.register(fs, contractFlags, []string{"outpoint", "from-height"})
		step = e.secret
	default:
		return fmt.Errorf("unknown command\n%s", usage)
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(e.stderr)
			_, _ = fmt.Fprintf(e.stderr, "flags of %s:\n", fs.Name())
			fs.PrintDefaults()
			return err
		}
		return flagError(fs, err)
	}
	o.set = map[string]bool{}
	fs.Visit(func(f *flag.Flag) { o.set[f.Name] = true })
	if fs.NArg() != 0 {
		return errors.New("unexpected argument after the flags")
	}
	return step(ctx, &o)
}

// flagError names the flag the parser refused and never its value: one
// passed to the wrong flag may be the secret. The same holds for the
// refusals of contract, terms, parseOutpoint and readSecret, except a lock
// height outside the range of a block height, which is printed. The refusals
// of -keystore and of key-hash -address print their value.
func flagError(fs *flag.FlagSet, err error) error {
	named := errors.New("flag provided but not defined, or malformed; run the command with -h")
	msg := err.Error()
	fs.VisitAll(func(f *flag.Flag) {
		refused := " for flag -" + f.Name + ": "
		switch {
		case msg == "flag needs an argument: -"+f.Name:
			named = fmt.Errorf("-%s: needs a value", f.Name)
		case strings.HasSuffix(msg, refused+"parse error"), strings.HasSuffix(msg, refused+"value out of range"):
			named = fmt.Errorf("-%s: want a whole number in range", f.Name)
		}
	})
	return named
}

// contract returns the network and the contract's parameters as the flags
// name them. No error holds the value of -network, -hash or a key hash: a
// secret passed as -hash by mistake is not printed back (flagError). A lock
// height outside the range of a block height is printed by Params.Validate.
func (o *options) contract() (types.Network, htlc.Params, error) {
	var (
		network types.Network
		p       htlc.Params
	)
	for _, n := range []types.Network{types.Mainnet, types.Stagenet, types.Regtest} {
		if n.Name == o.network {
			network = n
		}
	}
	if network.Name == "" {
		return network, p, errors.New("-network: want mainnet, stagenet or regtest")
	}
	for _, f := range []struct {
		name, value string
		into        *[32]byte
	}{{"hash", o.hash, &p.Hash}, {"payee-key-hash", o.payee, &p.PayeeKeyHash}, {"payer-key-hash", o.payer, &p.PayerKeyHash}} {
		b, err := hex.DecodeString(f.value)
		if err != nil || len(b) != len(f.into) {
			return network, p, fmt.Errorf("-%s: want 64 hexadecimal digits", f.name)
		}
		copy(f.into[:], b)
	}
	if o.lockHeight > math.MaxUint32 {
		return network, p, fmt.Errorf("-lock-height: %w", htlc.ErrLockHeight)
	}
	p.LockHeight = htlc.Height(o.lockHeight)
	return network, p, p.Validate()
}

// pair returns the other chain's lock that the flags of role name, the
// initiator's or the participant's, read at now, and whether any of them was
// given. A chain, a lock height and a tip are all required once one is.
func (o *options) pair(role string, now time.Time) (lockpair.Lock, bool, error) {
	given := false
	for _, f := range []string{"chain", "lock-height", "tip", "inclusion"} {
		given = given || o.set[role+"-"+f]
	}
	if !given {
		return lockpair.Lock{}, false, nil
	}
	for _, f := range []string{"chain", "lock-height", "tip"} {
		if !o.set[role+"-"+f] {
			return lockpair.Lock{}, true, fmt.Errorf("-%s-%s: name the %s's chain, lock height and tip together", role, f, role)
		}
	}
	switch c := lockpair.Chain(o.pairChain); c {
	case lockpair.Bitcoin, lockpair.Litecoin, lockpair.Dogecoin:
		return lockpair.Lock{Chain: c, LockHeight: o.pairLockHeight, Tip: o.pairTip, ReadAt: now, Inclusion: o.pairInclusion}, true, nil
	}
	return lockpair.Lock{}, true, fmt.Errorf("-%s-chain: want bitcoin, litecoin or dogecoin", role)
}

// terms returns the contract with the amount, the depth and the value lines
// of the flags.
func (o *options) terms(p htlc.Params) (htlc.Terms, error) {
	amount, err := o.parseAmount()
	if err != nil {
		return htlc.Terms{}, err
	}
	return htlc.Terms{Params: p, Amount: amount, Depth: o.depth, Line30: o.line30, Line120: o.line120}, nil
}

// parseAmount reads -amount. Its error holds no part of the text: a secret
// passed as -amount by mistake is not printed back.
func (o *options) parseAmount() (int64, error) {
	amount, err := types.ParseSOQ(o.amount)
	if err != nil {
		return 0, fmt.Errorf("-amount: want a decimal number of SOQ: %w", types.ErrAmountFormat)
	}
	return amount, nil
}

// keptTerms are the terms a claim was built under, as its record keeps them:
// raise takes its depth, and so the blocks in which a raise at no rate pays
// the bulk rate, from them.
type keptTerms struct {
	Amount  int64 `json:"amount_shors"`
	Depth   int64 `json:"depth"`
	Line30  int64 `json:"line_30_shors"`
	Line120 int64 `json:"line_120_shors"`
}

// raiseTerms returns the terms of a raise: those of the waiting claim's
// record, where every terms flag given must name the record's value; else the
// flags, and for a claim whose record holds none, at least -depth or a value
// line, since with neither the depth is 288 and the bulk rate starts that
// many blocks early.
func (o *options) raiseTerms(p htlc.Params, kept *keptTerms, claim bool) (htlc.Terms, error) {
	if kept == nil {
		if claim && !o.set["depth"] && !o.set["line-30-shors"] && !o.set["line-120-shors"] {
			return htlc.Terms{}, errors.New("-waiting: the claim's record holds no terms; give the -depth or the value lines the claim was made under")
		}
		return o.terms(p)
	}
	t := htlc.Terms{Params: p, Amount: kept.Amount, Depth: kept.Depth, Line30: kept.Line30, Line120: kept.Line120}
	given := map[string][2]int64{"depth": {o.depth, t.Depth}, "line-30-shors": {o.line30, t.Line30}, "line-120-shors": {o.line120, t.Line120}}
	if o.set["amount"] {
		amount, err := o.parseAmount()
		if err != nil {
			return htlc.Terms{}, err
		}
		given["amount"] = [2]int64{amount, t.Amount}
	}
	for _, name := range []string{"amount", "depth", "line-30-shors", "line-120-shors"} {
		if v, ok := given[name]; ok && o.set[name] && v[0] != v[1] {
			return htlc.Terms{}, fmt.Errorf("-%s %d differs from the claim's record, %d; give the claim's terms or none", name, v[0], v[1])
		}
	}
	return t, nil
}

// party opens the keystore and returns the caller as a party on network.
func (e env) party(o *options, network types.Network) (htlc.Party, error) {
	passphrase := e.getenv("SOQ_KEYSTORE_PASSPHRASE")
	if o.keystore == "" || o.address == "" || passphrase == "" {
		return htlc.Party{}, errors.New("the caller's key needs -keystore, -address and SOQ_KEYSTORE_PASSPHRASE")
	}
	m := keys.NewManager(o.keystore, passphrase)
	if err := m.Load(); err != nil {
		return htlc.Party{}, fmt.Errorf("keystore: %w", err)
	}
	return htlc.Party{Network: network, Signer: m, Address: o.address}, nil
}

// node returns the node the environment names for network.
func (e env) node(network types.Network) htlc.Node {
	url := e.getenv("SOQ_RPC_URL")
	if url == "" {
		url = fmt.Sprintf("http://127.0.0.1:%d", network.RPCPort)
	}
	return e.dial(url, e.getenv("SOQ_RPC_USER"), e.getenv("SOQ_RPC_PASSWORD"), network)
}

// parseOutpoint reads txid:vout, the value of the flag name.
func parseOutpoint(name, s string) (string, uint32, error) {
	txid, index, ok := strings.Cut(s, ":")
	vout, err := strconv.ParseUint(index, 10, 32)
	if !ok || err != nil {
		return "", 0, fmt.Errorf("-%s: want txid:vout", name)
	}
	return txid, uint32(vout), nil
}

// recordPath returns the value of -record in the one spelling a step uses:
// for the look, the create and the write of recorder and in every text that
// names the record. The flag is cleaned here, once for all of them; recorder
// cleans what it is handed, which leaves a cleaned path as it is. Cleaned as
// text, a path through a symbolic link followed by ".." is another file than
// the path as given, so a text with the one beside a record at the other
// would name a file the transaction is not in. An empty value stays empty and
// recorder refuses it by its own text: cleaned, it would be the working
// directory.
func (o *options) recordPath() string {
	if o.record == "" {
		return ""
	}
	return filepath.Clean(o.record)
}

// recorder returns the record of one step: a new file at path, readable by
// its owner alone, that holds the step, the transaction id and the raw bytes.
// A path that exists is refused here, before the keystore signs anything, and
// again when the file is made: the file of an earlier run may be the one copy
// of a transaction the node already has. The look, the create and the write
// use one spelling, the cleaned one, which is the path as recordPath returned
// it.
func recorder(path, step string, terms *keptTerms) (htlc.Record, error) {
	if path == "" {
		return nil, errors.New("-record: name a new file for the signed transaction")
	}
	path = filepath.Clean(path) // one spelling for the look, the create and the write
	if _, err := os.Lstat(path); err == nil {
		return nil, fmt.Errorf("-record: %s exists; a transaction was already built under it", path)
	}
	return func(txid, rawHex string) error {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		data, err := json.Marshal(struct {
			Step   string     `json:"step"`
			TxID   string     `json:"txid"`
			RawHex string     `json:"raw_hex"`
			Terms  *keptTerms `json:"terms,omitempty"`
		}{step, txid, rawHex, terms})
		if err != nil {
			return err
		}
		return atomicfile.WriteFile(path, append(data, '\n'), 0o600)
	}, nil
}

// recorded adds, to an error that came after a transaction was recorded,
// where its bytes are and what to do with them. htlc.ErrLockTooNear beside a
// transaction is the second audit of htlc.Claim: the claim was not sent.
// lockpair.ErrPair beside a transaction is the second check of htlc.Fund:
// the funding was not sent, and its bytes are never sent. A claim's
// bytes show the secret at a tip from which the refund can win, so a claim
// that shows the secret for the first time stays unsent; a payee whose secret
// the other chain already shows runs claim -secret-public, which pays what
// replaces a refund waiting in the mempool. The recorded bytes pay the rate
// they were built at, and a node keeps a waiting refund over them.
func recorded(err error, t *tx.Transaction, path string) error {
	if t == nil || errors.Is(err, htlc.ErrRecord) {
		return err
	}
	if errors.Is(err, lockpair.ErrPair) {
		return fmt.Errorf("%w\nnothing was sent. transaction %s is in %s: do not send those bytes, now or later. The lock pair no longer holds; fund only under a lock height that passes the check, under a new record", err, t.TxID(), path)
	}
	if errors.Is(err, htlc.ErrLockTooNear) {
		return fmt.Errorf("%w\nnothing was sent. transaction %s is in %s, which holds the secret. If this claim would show the secret for the first time, do not send those bytes, now or later: run the step again under a new record; it refuses before it signs once the margin is gone. If the other chain already shows the secret, there is nothing to keep private: run claim again at once with -secret-public under a new record; it pays what replaces a refund that waits in the mempool, which those bytes do not", err, t.TxID(), path)
	}
	return fmt.Errorf("%w\ntransaction %s is in %s: if the node may hold it, send those bytes again and build no second one", err, t.TxID(), path)
}

// result prints the line of a step whose transaction the node took. A line
// that cannot be written is no refusal of the step, and the error says so:
// the transaction was sent, and the record holds it.
func (e env) result(t *tx.Transaction, path, format string, values ...any) error {
	if _, err := fmt.Fprintf(e.stdout, format, values...); err != nil {
		return fmt.Errorf("the node took transaction %s, recorded in %s, and the result line could not be written: %w; build no second one", t.TxID(), path, err)
	}
	return nil
}

func (e env) keyHash(_ context.Context, o *options) error {
	party, err := e.party(o, types.Network{})
	if err != nil {
		return err
	}
	publicKey, err := party.Signer.PublicKeyFor(o.address)
	if err != nil {
		return err
	}
	hash, err := htlc.KeyHash(publicKey)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(e.stdout, "%x\n", hash)
	return err
}

func (e env) script(_ context.Context, o *options) error {
	network, p, err := o.contract()
	if err != nil {
		return err
	}
	script, err := p.Script()
	if err != nil {
		return err
	}
	output, err := p.OutputScript()
	if err != nil {
		return err
	}
	addr, err := p.Address(network.HRP)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(e.stdout, "witness script  %x\noutput script   %x\naddress         %s\n", script, output, addr)
	return err
}

// ownInputs reads each outpoint of the list from the node and returns it as
// an input of the caller's address. An outpoint that is named twice, is
// spent, unconfirmed or pays another script, or is a coinbase output below
// the network's maturity is refused. The node would refuse a transaction
// that spends any of them but the unconfirmed one, after it was signed and
// recorded; a funding that spends an unconfirmed output is undone with it.
// With mempool set a spend the mempool holds refuses an outpoint too; raise
// reads the blocks alone, since the child it replaces may spend them.
func ownInputs(ctx context.Context, node htlc.Node, network types.Network, addr, list string, mempool bool) ([]types.UTXO, error) {
	script, err := address.ScriptFor(addr)
	if err != nil {
		return nil, err
	}
	maturity := network.CoinbaseMaturity
	if maturity <= 0 {
		maturity = types.Mainnet.CoinbaseMaturity
	}
	var inputs []types.UTXO
	named := map[string]bool{}
	for _, item := range strings.Split(list, ",") {
		txid, vout, err := parseOutpoint("inputs", strings.TrimSpace(item))
		if err != nil {
			return nil, err
		}
		key := fmt.Sprintf("%s:%d", strings.ToLower(txid), vout)
		if named[key] {
			return nil, fmt.Errorf("-inputs: %s is named twice", key)
		}
		named[key] = true
		out, err := node.GetTxOut(ctx, txid, vout, mempool)
		if err != nil {
			return nil, err
		}
		if out == nil || out.Confirmations < 1 || out.ScriptPubKey.Hex != hex.EncodeToString(script) {
			return nil, fmt.Errorf("-inputs: %s is not a confirmed unspent output of %s", item, addr)
		}
		if out.Coinbase && out.Confirmations < maturity {
			return nil, fmt.Errorf("-inputs: %s is a coinbase output with %d confirmations, spendable at %d", item, out.Confirmations, maturity)
		}
		inputs = append(inputs, types.UTXO{TxID: txid, Vout: vout, Value: out.Value, Address: addr})
	}
	return inputs, nil
}

func (e env) fund(ctx context.Context, o *options) error {
	initiator, second, err := o.pair("initiator", time.Now())
	if err != nil {
		return err
	}
	if o.first == second {
		return fmt.Errorf("fund: name -first when you hold the secret and fund first, or the initiator's lock with -initiator-chain, -initiator-lock-height and -initiator-tip when you fund second: %w", htlc.ErrRole)
	}
	funding := htlc.Funding{First: o.first}
	if second {
		funding.Initiator = &initiator
	}
	network, p, err := o.contract()
	if err != nil {
		return err
	}
	terms, err := o.terms(p)
	if err != nil {
		return err
	}
	party, err := e.party(o, network)
	if err != nil {
		return err
	}
	path := o.recordPath()
	record, err := recorder(path, "fund", nil)
	if err != nil {
		return err
	}
	node := e.node(network)
	inputs, err := ownInputs(ctx, node, network, o.address, o.inputs, true)
	if err != nil {
		return err
	}
	change := o.change
	if change == "" {
		change = o.address
	}
	funding.Inputs, funding.ChangeAddress, funding.FeeRate, funding.LockMargin = inputs, change, o.feeRate, o.lockMargin
	funded, t, err := htlc.Fund(ctx, node, party, terms, funding, record)
	if err != nil {
		return recorded(err, t, path)
	}
	return e.result(t, path, "funded %s:%d with %d shors\n", funded.TxID, funded.Vout, funded.Value)
}

func (e env) audit(ctx context.Context, o *options) error {
	if o.blocksToLock < 1 {
		return fmt.Errorf("-blocks-to-lock: name the blocks the tip must leave before the lock height, 1 or more: %w", htlc.ErrLockTooNear)
	}
	network, p, err := o.contract()
	if err != nil {
		return err
	}
	terms, err := o.terms(p)
	if err != nil {
		return err
	}
	txid, vout, err := parseOutpoint("outpoint", o.outpoint)
	if err != nil {
		return err
	}
	participant, paired, err := o.pair("participant", time.Now())
	if err != nil {
		return err
	}
	party, err := e.party(o, network)
	if err != nil {
		return err
	}
	readAt := time.Now()
	funded, err := htlc.Audit(ctx, e.node(network), party, terms, txid, vout, o.blocksToLock)
	if err != nil {
		return err
	}
	if paired {
		depth := terms.Depth
		if depth == 0 {
			depth = htlc.MinDepth(terms.Amount, terms.Line30, terms.Line120)
		}
		own := lockpair.Lock{Chain: lockpair.Soqucoin, LockHeight: int64(p.LockHeight), Tip: funded.Tip, ReadAt: readAt, Depth: depth, Inclusion: htlc.DefaultInclusion}
		if err := lockpair.Check(own, participant, time.Now()); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(e.stdout, "%s:%d holds %d shors with %d confirmations at tip %d, %d blocks below the lock height\n",
		txid, vout, funded.Output.Value, funded.Confirmations, funded.Tip, int64(p.LockHeight)-funded.Tip)
	if err == nil && paired {
		_, err = fmt.Fprintf(e.stdout, "a %s lock at height %d, with that chain's tip at %d, ends early enough before this one\n",
			participant.Chain, participant.LockHeight, participant.Tip)
	}
	return err
}

// readSecret reads the secret, 64 hexadecimal digits, from a file that its
// owner alone can read. No error holds a byte of the file, and none holds
// the path: the secret itself, passed in place of its file's name, is a path
// that does not exist.
func readSecret(path string) ([32]byte, error) {
	var secret [32]byte
	if path == "" {
		return secret, errors.New("-secret-file: name the file that holds the secret")
	}
	path = filepath.Clean(path) // one spelling for the look and the read
	info, err := os.Stat(path)
	if err != nil {
		return secret, fmt.Errorf("-secret-file: %w", withoutPath(err))
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 && runtime.GOOS != "windows" {
		return secret, fmt.Errorf("-secret-file: the file has mode %04o, open to others; want 0600", mode)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return secret, fmt.Errorf("-secret-file: %w", withoutPath(err))
	}
	digits := bytes.TrimSpace(data)
	if len(digits) != hex.EncodedLen(len(secret)) {
		return secret, errors.New("-secret-file: want 64 hexadecimal digits")
	}
	if _, err := hex.Decode(secret[:], digits); err != nil {
		return [32]byte{}, errors.New("-secret-file: want 64 hexadecimal digits")
	}
	return secret, nil
}

// withoutPath returns the cause of a file error without the path it names.
func withoutPath(err error) error {
	var named *fs.PathError
	if errors.As(err, &named) {
		return named.Err
	}
	return err
}

func (e env) claim(ctx context.Context, o *options) error {
	network, p, err := o.contract()
	if err != nil {
		return err
	}
	terms, err := o.terms(p)
	if err != nil {
		return err
	}
	txid, vout, err := parseOutpoint("outpoint", o.outpoint)
	if err != nil {
		return err
	}
	secret, err := readSecret(o.secretFile)
	if err != nil {
		return err
	}
	party, err := e.party(o, network)
	if err != nil {
		return err
	}
	path := o.recordPath()
	record, err := recorder(path, "claim", &keptTerms{Amount: terms.Amount, Depth: terms.Depth, Line30: terms.Line30, Line120: terms.Line120})
	if err != nil {
		return err
	}
	spend := htlc.Spend{PayToAddress: o.to, FeeRate: o.feeRate, Bulk: o.bulk}
	var t *tx.Transaction
	if o.secretPublic {
		t, err = htlc.ClaimPublicSecret(ctx, e.node(network), party, terms, txid, vout, secret, spend, record)
	} else {
		t, err = htlc.Claim(ctx, e.node(network), party, terms, txid, vout, secret, spend, o.inclusion, record)
	}
	if err != nil {
		return recorded(err, t, path)
	}
	return e.result(t, path, "claim %s sent\n", t.TxID())
}

func (e env) refund(ctx context.Context, o *options) error {
	network, p, err := o.contract()
	if err != nil {
		return err
	}
	if o.waiting != "" {
		return e.refundAgain(ctx, o, network, p)
	}
	txid, vout, err := parseOutpoint("outpoint", o.outpoint)
	if err != nil {
		return err
	}
	party, err := e.party(o, network)
	if err != nil {
		return err
	}
	path := o.recordPath()
	record, err := recorder(path, "refund", nil)
	if err != nil {
		return err
	}
	t, err := htlc.Refund(ctx, e.node(network), party, p, txid, vout,
		htlc.Spend{PayToAddress: o.to, FeeRate: o.feeRate, Bulk: o.bulk}, record)
	if err != nil {
		return recorded(err, t, path)
	}
	return e.result(t, path, "refund %s sent\n", t.TxID())
}

// refundAgain is refund -waiting: a new refund above the one the record
// holds, or the secret of a claim that waits in the node's mempool.
func (e env) refundAgain(ctx context.Context, o *options, network types.Network, p htlc.Params) error {
	if o.set["outpoint"] {
		return errors.New("-outpoint: the record of -waiting names the outpoint")
	}
	last, _, _, err := readWaiting(o.waiting)
	if err != nil {
		return err
	}
	party, err := e.party(o, network)
	if err != nil {
		return err
	}
	path := o.recordPath()
	record, err := recorder(path, "refund", nil)
	if err != nil {
		return err
	}
	t, secret, err := htlc.RefundAgain(ctx, e.node(network), party, p, last,
		htlc.Spend{PayToAddress: o.to, Bulk: o.bulk, FeeRate: o.feeRate}, record)
	if errors.Is(err, htlc.ErrClaimWaiting) {
		// The secret is the answer; the error names the claim and gives the
		// exit status, since nothing was sent.
		_, werr := fmt.Fprintf(e.stdout, "secret    %x\n", secret)
		return errors.Join(err, werr)
	}
	if err != nil && t != nil && !errors.Is(err, htlc.ErrRecord) {
		// Every refund spends the one output, and the next pays more than
		// this one: it replaces it whether or not the node took it.
		return fmt.Errorf("%w\ntransaction %s is in %s: run refund -waiting %s again under a new -record; it sends a refund that pays more", err, t.TxID(), path, path)
	}
	if err != nil {
		return err
	}
	return e.result(t, path, "new refund %s sent after %s\n", t.TxID(), last.TxID())
}

// readWaiting reads the transaction of a record that claim, refund or raise
// wrote, with the terms a claim's record keeps and whether it is a claim's,
// and refuses a file that is not such a record or whose bytes are not the
// transaction it names.
func readWaiting(path string) (*tx.Transaction, *keptTerms, bool, error) {
	if path == "" {
		return nil, nil, false, errors.New("-waiting: name the record of the waiting claim or refund")
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		// The path is not printed: a secret named by mistake stays unseen.
		return nil, nil, false, fmt.Errorf("-waiting: %w", withoutPath(err))
	}
	var rec struct {
		Step   string     `json:"step"`
		TxID   string     `json:"txid"`
		RawHex string     `json:"raw_hex"`
		Terms  *keptTerms `json:"terms"`
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, nil, false, fmt.Errorf("-waiting: not a record of soq-htlc: %w", err)
	}
	if rec.Step != "claim" && rec.Step != "refund" && rec.Step != "raise" {
		return nil, nil, false, fmt.Errorf("-waiting: a record of %q; want one of claim, refund or raise", rec.Step)
	}
	t, err := tx.DeserializeHex(rec.RawHex)
	if err != nil {
		return nil, nil, false, fmt.Errorf("-waiting: %w", err)
	}
	if t.TxID() != rec.TxID {
		return nil, nil, false, fmt.Errorf("-waiting: the bytes are transaction %s, the record names %s", t.TxID(), rec.TxID)
	}
	return t, rec.Terms, rec.Step == "claim", nil
}

func (e env) raise(ctx context.Context, o *options) error {
	network, p, err := o.contract()
	if err != nil {
		return err
	}
	waiting, kept, claim, err := readWaiting(o.waiting)
	if err != nil {
		return err
	}
	terms, err := o.raiseTerms(p, kept, claim)
	if err != nil {
		return err
	}
	party, err := e.party(o, network)
	if err != nil {
		return err
	}
	path := o.recordPath()
	record, err := recorder(path, "raise", nil)
	if err != nil {
		return err
	}
	node := e.node(network)
	var inputs []types.UTXO
	if o.inputs != "" {
		// From the blocks alone: the child this raise replaces may spend them.
		if inputs, err = ownInputs(ctx, node, network, o.address, o.inputs, false); err != nil {
			return err
		}
	}
	t, err := htlc.Raise(ctx, node, party, terms, waiting, htlc.Raising{FeeRate: o.feeRate, Bulk: o.bulk, Inputs: inputs}, record)
	if err != nil {
		return recorded(err, t, path)
	}
	return e.result(t, path, "raised %s with %s\n", waiting.TxID(), t.TxID())
}

func (e env) secret(ctx context.Context, o *options) error {
	network, p, err := o.contract()
	if err != nil {
		return err
	}
	txid, vout, err := parseOutpoint("outpoint", o.outpoint)
	if err != nil {
		return err
	}
	node := e.node(network)
	secret, spender, err := htlc.FindSecret(ctx, node, p, txid, vout, o.fromHeight)
	if errors.Is(err, htlc.ErrNoSpend) {
		waiting, claim, werr := htlc.WaitingSecret(ctx, node, p, txid, vout)
		if werr == nil {
			_, err = fmt.Fprintf(e.stdout, "secret    %x\nwaiting   %s\n", waiting, claim)
			return err
		}
		if errors.Is(werr, htlc.ErrNotFunded) {
			return fmt.Errorf("no block from height %d spends %s:%d, no spend of it waits, and the node holds it unspent nowhere: the node holds no such output, or a block below -from-height spends it: %w", o.fromHeight, txid, vout, werr)
		}
		if !errors.Is(werr, htlc.ErrNoSpend) {
			// A refund that waits names itself in the error, and a failed
			// read of the mempool is no answer that nothing spends the output.
			return fmt.Errorf("no block spends the output; the node's mempool: %w", werr)
		}
	}
	if err != nil {
		if spender != "" {
			return fmt.Errorf("%w (the output is spent by %s)", err, spender)
		}
		return err
	}
	_, err = fmt.Fprintf(e.stdout, "secret    %x\nspent by  %s\n", secret, spender)
	return err
}
