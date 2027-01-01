// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
)

// Otherchain holds the settings of a leg of Bitcoin, Litecoin or Dogecoin,
// over package otherchain. Node is the party's own node of Chain and Network,
// and Genesis the hash of that network's genesis block: one set of parameters
// accepts every test network of Bitcoin, and the leg holds its node to one on
// every call. The wallet of the node funds a lock. A claim and a refund pay
// the key-hash script of the contract's key, the swap's own key on this
// chain, which a raise on Litecoin and Dogecoin spends. FeePerKB is the rate
// of a claim and of a refund in base units per 1,000 bytes; zero takes the
// node's estimate, which a regtest node does not give. A raise pays the
// node's estimate whatever FeePerKB is. Limit is the time of one call,
// DefaultLimit at zero.
type Otherchain struct {
	Node     otherchain.Node
	Chain    otherchain.Chain
	Network  otherchain.Network
	Genesis  string
	FeePerKB int64
	Limit    time.Duration
}

// Leg returns the leg. It ends every call in its own time (Leg), and refuses
// settings with no node, a chain and network package otherchain has no
// parameters for, a genesis hash that is not of that network, a negative
// rate or a negative limit.
func (o Otherchain) Leg() (Leg, error) {
	p, err := otherchain.ParamsFor(o.Chain, o.Network)
	if err != nil || o.Node == nil || !slices.Contains(p.GenesisHashes(), o.Genesis) || o.FeePerKB < 0 || o.Limit < 0 {
		return nil, fmt.Errorf("%w: the leg of %q wants a node, a network with its genesis hash, and no negative rate or limit", ErrSettings, o.Chain)
	}
	if o.Limit == 0 {
		o.Limit = DefaultLimit
	}
	return timed{leg: &other{Otherchain: o, params: p, seen: map[otherchain.OutPoint]*otherchain.Seen{}}, limit: o.Limit}, nil
}

// other is the leg. Every check of a contract is package otherchain's. seen
// holds, for a lock whose spend no block holds, the mempool entries read and
// found not to spend it (otherchain.Seen), and pool what Fund read of the
// mempool for a script (mempool).
type other struct {
	Otherchain
	params otherchain.Params
	mu     sync.Mutex
	seen   map[otherchain.OutPoint]*otherchain.Seen
	pool   mempool
}

// asked is the node as one call of the leg asks it. Package otherchain asks a
// node for block 0 before it reads anything else of it, and that answer is
// held here to the leg's genesis hash, so every call through the package is
// of one network; Holds and Send ask for it themselves (network). sent notes that a broadcast was asked: with none asked, or
// the time of the call over before one, nothing left the process.
type asked struct {
	otherchain.Node
	genesis string
	sent    bool
}

func (n *asked) Call(ctx context.Context, method string, params ...interface{}) (json.RawMessage, error) {
	if method == "sendrawtransaction" {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n.sent = true
	}
	reply, err := n.Node.Call(ctx, method, params...)
	if err == nil && method == "getblockhash" && fmt.Sprint(params...) == "0" {
		var genesis string
		if json.Unmarshal(reply, &genesis) != nil || genesis != n.genesis {
			return nil, fmt.Errorf("%w: the node's block 0 is %q", ErrOtherChain, genesis)
		}
	}
	return reply, err
}

// unsent marks an error of a call that asked no broadcast of the node.
func (n *asked) unsent(err error) error {
	if err != nil && !n.sent {
		return nothingSent(err)
	}
	return err
}

func (l *other) node() *asked { return &asked{Node: l.Node, genesis: l.Genesis} }

// network asks the node for block 0, which Call holds to the leg's network.
func (n *asked) network(ctx context.Context) error {
	var genesis string
	return ask(ctx, n, &genesis, "getblockhash", 0)
}

// ask puts one question to a node and reads its answer.
func ask(ctx context.Context, n otherchain.Node, into any, method string, params ...interface{}) error {
	reply, err := n.Call(ctx, method, params...)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(reply, into); err != nil {
		return fmt.Errorf("the node's answer to %s: %w", method, err)
	}
	return nil
}

// terms returns the contract as package otherchain reads it, and the amount.
// A lock of another chain or network than the leg's is refused, and so is a
// lock height or a key hash the package's types would read as another value.
func (l *other) terms(c Contract) (otherchain.Contract, int64, error) {
	lock := c.Terms.Initiator
	if c.Lock == LockR {
		lock = c.Terms.Responder
	}
	if (c.Lock != LockI && c.Lock != LockR) || lock.Chain != lockpair.Chain(l.Chain) || lock.Network != l.Genesis {
		return otherchain.Contract{}, 0, fmt.Errorf("%w: %v is not a lock of %s on the leg's network", ErrOtherChain, c, l.Chain)
	}
	if lock.LockHeight < 1 || lock.LockHeight > math.MaxUint32 || len(lock.ClaimKeyHash) != 20 || len(lock.RefundKeyHash) != 20 {
		return otherchain.Contract{}, 0, fmt.Errorf("%w: %v has no lock height or key hashes of %s", ErrLeg, c, l.Chain)
	}
	return otherchain.Contract{SecretHash: c.Terms.Hash, ClaimKeyHash: [20]byte(lock.ClaimKeyHash), RefundKeyHash: [20]byte(lock.RefundKeyHash),
		LockTime: uint32(lock.LockHeight), LockUnit: otherchain.Height}, lock.Amount, nil
}

// lock names an output of the contract to the package, at the terms' amount:
// the package audits that or more and builds on the value the node holds.
func (l *other) lock(c Contract, at Found) (otherchain.Lock, error) {
	contract, amount, err := l.terms(c)
	return otherchain.Lock{Contract: contract, OutPoint: otherchain.OutPoint{TxID: at.TxID, Index: at.Index}, Value: amount}, err
}

// spend returns what a spend of an output of the contract is signed with: the
// lock, the contract's key, and the key-hash script of that key to pay.
func (l *other) spend(c Contract, at Found) (otherchain.Lock, otherchain.Key, []byte, error) {
	lock, err := l.lock(c, at)
	if err != nil {
		return lock, otherchain.Key{}, nil, err
	}
	key, err := otherchain.NewKey(c.Key)
	if err != nil {
		return lock, key, nil, fmt.Errorf("%w: %v holds no key of %s: %w", ErrLeg, c, l.Chain, err)
	}
	hash := key.KeyHash()
	return lock, key, append(append([]byte{0x76, 0xa9, 20}, hash[:]...), 0x88, 0xac), nil
}

// noted hands a transaction to a note as the package's record: a funding
// under the index of the contract's output, a spend under index 0.
func noted(note Note) otherchain.Record {
	return func(at otherchain.OutPoint, rawHex string) error { return note(at.TxID, at.Index, rawHex) }
}

func (l *other) Tip(ctx context.Context, of Side) (Tip, error) {
	if of.Chain != lockpair.Chain(l.Chain) || of.Network != l.Genesis {
		return Tip{}, fmt.Errorf("%w: the tip asked for is of %s", ErrOtherChain, of.Chain)
	}
	tip, err := otherchain.Tip(ctx, l.node(), l.params)
	return Tip{Height: tip.Height, Hash: tip.Hash}, err
}

// KeyHash gives none: the party's key of this chain is the record's (Leg).
func (l *other) KeyHash(context.Context) ([]byte, error) {
	return nil, fmt.Errorf("%w: the key of %s is the record's", ErrLeg, l.Chain)
}

// Find is otherchain.FindLock: the lock first, then every other output of the
// script with the amount or more, those in the order of the chain. An output
// of a coinbase transaction is never the lock, since no audit passes it, so
// one in an earlier block comes after the lock. ErrNoLock
// is the answer of a complete read of a synchronised node, which FindLock
// holds. An output the node printed no bytes for is refused: a note of it
// would hold none.
func (l *other) Find(ctx context.Context, c Contract, from int64) ([]Found, error) {
	contract, amount, err := l.terms(c)
	if err != nil {
		return nil, err
	}
	lock, others, err := otherchain.FindLock(ctx, l.node(), l.params, contract, amount, from)
	if errors.Is(err, otherchain.ErrNoLock) {
		return nil, fmt.Errorf("%w: %w", ErrNoLock, err)
	} else if err != nil {
		return nil, err
	}
	var found []Found
	for _, f := range append([]otherchain.Found{lock}, others...) {
		if f.Value < amount {
			continue
		}
		if f.Raw == "" {
			return nil, fmt.Errorf("%w: the node printed no bytes for %s", ErrLeg, f.OutPoint.TxID)
		}
		found = append(found, Found{TxID: f.OutPoint.TxID, Index: f.OutPoint.Index, Value: f.Value, Height: f.Height, Block: f.Block, Raw: f.Raw})
	}
	return found, nil
}

func (l *other) Holds(ctx context.Context, txid string, index uint32) (bool, error) {
	var out any
	node := l.node()
	if err := node.network(ctx); err != nil {
		return false, err
	}
	err := ask(ctx, node, &out, "gettxout", txid, index, true)
	return out != nil, err
}

func (l *other) Audit(ctx context.Context, c Contract, at Found, toLock int64) error {
	lock, err := l.lock(c, at)
	if err != nil {
		return err
	}
	_, err = otherchain.Audit(ctx, l.node(), l.params, lock.Contract, lock.Value, lock.OutPoint, toLock)
	return err
}

// waits refuses a funding while the wallet of the node or its mempool holds a
// transaction that pays the contract (ErrFundingWaits), and at another tip
// than read (otherchain.ErrTipMoved). The wallet lists what it holds with
// fewer confirmations than read's block, at the tip what no block holds: a
// funding of the party's own that the mempool dropped, and other nodes may
// hold, is there and in no other read. The tip is asked for after both: a
// funding that waited at the machine's search of the blocks, and is in a
// block by these reads, is in neither, and the tip tells of every such
// block. A tip with no hash names no block and holds nothing. A mempool of
// more entries than one call reads (mempoolRead) refuses until the calls
// have read it whole (pooled): until then the leg cannot say that none of
// them pays the contract.
func (l *other) waits(ctx context.Context, n otherchain.Node, contract otherchain.Contract, read Tip) error {
	address, err := contract.Address(l.params, otherchain.P2SH)
	if err != nil {
		return err
	} else if read.Hash == "" {
		return fmt.Errorf("%w: the search of the blocks names no tip", otherchain.ErrTipMoved)
	}
	script, err := contract.OutputScript(l.params, otherchain.P2SH)
	if err != nil {
		return err
	}
	var wallet struct {
		Transactions []struct {
			Address string `json:"address"`
			TxID    string `json:"txid"`
		} `json:"transactions"`
	}
	if err := ask(ctx, n, &wallet, "listsinceblock", read.Hash); err != nil {
		return err
	}
	for _, t := range wallet.Transactions {
		if t.Address == address {
			return fmt.Errorf("%w: the wallet holds %s", ErrFundingWaits, t.TxID)
		}
	}
	if err := l.pool.pooled(ctx, n, script); err != nil {
		return err
	}
	var best string
	if err := ask(ctx, n, &best, "getbestblockhash"); err != nil {
		return err
	}
	if best != read.Hash {
		return fmt.Errorf("%w: the blocks were searched at %q and the node's tip is %q", otherchain.ErrTipMoved, read.Hash, best)
	}
	return nil
}

// Fund is otherchain.InitiateByHash for lock I and otherchain.Participate
// with the pair for lock R, from the wallet of the node: the role is the
// contract's, and a pair that does not fit it is refused. The wallet builds
// and signs nothing while a transaction that pays the contract waits, nor
// unless the node still stands at read, the tip the machine searched the
// blocks at, once the wallet and the mempool were read (waits). A later
// block is of no account here: all three were read on one chain. The package
// holds the lock margin and the pair before the wallet signs and again after
// the note.
func (l *other) Fund(ctx context.Context, c Contract, pair *lockpair.Lock, read Tip, note Note) error {
	contract, amount, err := l.terms(c)
	if err == nil && (c.Lock == LockR) != (pair != nil) {
		err = fmt.Errorf("%w: lock R is funded against lock I as the responder read it, and lock I against none", ErrLeg)
	}
	node := l.node()
	if err == nil {
		err = l.waits(ctx, node, contract, read)
	}
	if err != nil {
		return nothingSent(err)
	}
	if c.Lock == LockI {
		_, err = otherchain.InitiateByHash(ctx, node, l.params, contract.SecretHash, contract.ClaimKeyHash, contract.RefundKeyHash, amount, contract.LockTime, noted(note))
	} else {
		_, err = otherchain.Participate(ctx, node, l.params, contract.SecretHash, contract.ClaimKeyHash, contract.RefundKeyHash, amount, contract.LockTime, *pair, noted(note))
	}
	return node.unsent(err)
}

// Send hands bytes to a node of the leg's network. Bytes it holds are no error: in its mempool,
// in a block with an output unspent (the node's code -27), and, after any
// other refusal, in a block the node serves the transaction from. A node
// with no transaction index serves none whose outputs are all spent, so
// there the refusal stands: the leg cannot tell such bytes from bytes whose
// inputs another transaction spent.
func (l *other) Send(ctx context.Context, rawHex string) error {
	var id string
	b, err := hex.DecodeString(rawHex)
	if err == nil {
		var t *otherchain.Tx
		if t, err = otherchain.ParseTx(b); err == nil {
			id, err = t.ID()
		}
	}
	node := l.node()
	if err == nil {
		err = node.network(ctx)
	}
	if err != nil {
		return nothingSent(err)
	}
	var got string
	err = ask(ctx, node, &got, "sendrawtransaction", rawHex)
	if err == nil && !strings.EqualFold(got, id) {
		return fmt.Errorf("%w: the node gave %q for %s", ErrLeg, got, id)
	}
	var refusal *rpc.Error
	if !errors.As(err, &refusal) {
		return node.unsent(err)
	}
	var held struct {
		Confirmations int64 `json:"confirmations"`
	}
	if refusal.Code == rpc.CodeTransactionAlreadyInChain || (ask(ctx, node, &held, "getrawtransaction", id, true) == nil && held.Confirmations > 0) {
		return nil
	}
	return err
}

func (l *other) Claim(ctx context.Context, c Contract, at Found, secret [32]byte, inclusion int64, note Note) error {
	lock, key, payTo, err := l.spend(c, at)
	if err != nil {
		return nothingSent(err)
	}
	node := l.node()
	_, err = otherchain.Redeem(ctx, node, l.params, lock, secret, key, payTo, l.FeePerKB, inclusion, noted(note))
	return node.unsent(err)
}

func (l *other) ClaimPublic(ctx context.Context, c Contract, at Found, secret [32]byte, note Note) error {
	lock, key, payTo, err := l.spend(c, at)
	if err != nil {
		return nothingSent(err)
	}
	node := l.node()
	_, err = otherchain.RedeemPublicSecret(ctx, node, l.params, lock, secret, key, payTo, l.FeePerKB, noted(note))
	return node.unsent(err)
}

// Raise is otherchain.Raise of waiting, the newest transaction of the claim:
// on Bitcoin the claim signed again, on Litecoin and Dogecoin a child that
// spends waiting. It pays the node's estimate and not FeePerKB: a claim sent
// at a set rate already pays that rate, and would never be raised by it.
func (l *other) Raise(ctx context.Context, c Contract, at Found, waiting string, note Note) error {
	lock, key, _, err := l.spend(c, at)
	if err != nil {
		return nothingSent(err)
	}
	node := l.node()
	_, err = otherchain.Raise(ctx, node, l.params, lock, waiting, key, 0, noted(note))
	return node.unsent(err)
}

// Refund is otherchain.Refund, the first time and every time after: a refund
// is signed again at the rate of the moment, and the node takes it in the
// place of the one before or refuses it. The bytes of the refund before are
// not read and are sent nowhere: on Bitcoin they would take the place of a
// claim that waits, which Refund asks for before it signs and again after
// the note (otherchain.ErrClaimWaiting, with nothing sent).
func (l *other) Refund(ctx context.Context, c Contract, at Found, _ string, note Note) error {
	lock, key, payTo, err := l.spend(c, at)
	if err != nil {
		return nothingSent(err)
	}
	node := l.node()
	_, err = otherchain.Refund(ctx, node, l.params, lock, key, payTo, l.FeePerKB, noted(note))
	return node.unsent(err)
}

// Spend reads the spend of an output: in the node's blocks
// (otherchain.FindSpend), and in its mempool while no block spends it
// (otherchain.WaitingSpend), which a node that is behind is asked for too. A
// secret is taken by its hash alone and returned from any node of the
// network. Every other answer is given only by a synchronised node: the
// block of a spend while the node still gives that block at that height, a
// spend that shows no secret, which only otherchain.ErrNoSecret is, and
// ErrNoSpend, which is one read of the output with the mempool counted and
// so of one tip. The branch is the one the signature script names by its key
// (otherchain.RefundFromScriptSig), whether or not the spend shows the secret;
// a script that names neither key is an error. The entries of the mempool read for the
// lock are kept for the next call while a spend of it waits or the mempool
// was not read whole, so a mempool too large for one call is read over
// several; a call takes them out of the leg while it runs, so two calls on
// one lock share none.
func (l *other) Spend(ctx context.Context, c Contract, at Found) (Spent, error) {
	lock, err := l.lock(c, at)
	if err != nil {
		return Spent{}, err
	}
	l.mu.Lock()
	node, seen := l.node(), l.seen[lock.OutPoint]
	delete(l.seen, lock.OutPoint)
	l.mu.Unlock()
	if seen == nil {
		seen = new(otherchain.Seen)
	}
	s, err := otherchain.FindSpend(ctx, node, l.params, lock, at.Height)
	mined := err == nil
	if errors.Is(err, otherchain.ErrNoSpend) || errors.Is(err, otherchain.ErrNodeSyncing) {
		s, err = otherchain.WaitingSpend(ctx, node, l.params, lock, seen)
	}
	if s.Block == "" && !errors.Is(err, otherchain.ErrNoSpend) {
		l.mu.Lock()
		l.seen[lock.OutPoint] = seen
		l.mu.Unlock()
	}
	switch {
	case errors.Is(err, otherchain.ErrNoSecret):
		return Spent{TxID: s.TxID, Height: s.Height, Block: s.Block, Branch: branchOf(s.Refund)}, nil
	case errors.Is(err, otherchain.ErrNoSpend):
		return Spent{}, fmt.Errorf("%w: %w", ErrNoSpend, err)
	case err != nil:
		return Spent{}, err
	}
	spent := Spent{TxID: s.TxID, Branch: branchOf(s.Refund), Secret: &s.Secret}
	if mined {
		var hash string
		if _, err := otherchain.Tip(ctx, node, l.params); err == nil && ask(ctx, node, &hash, "getblockhash", s.Height) == nil && hash == s.Block {
			spent.Height, spent.Block = s.Height, s.Block
		}
	}
	return spent, nil
}
