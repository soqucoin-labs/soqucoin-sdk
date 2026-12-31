package otherchain

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
)

var (
	// ErrNoSpend reports an output the node holds unspent: to FindSpend in
	// its blocks, to WaitingSpend with its mempool counted.
	ErrNoSpend = errors.New("otherchain: the node holds the output unspent")
	// ErrMempoolUnread reports a mempool with more entries than
	// WaitingSpend reads in one call. The spend may be among those left.
	// Call again with the same Seen.
	ErrMempoolUnread = errors.New("otherchain: entries of the node's mempool were left unread")
)

// maxMempoolReads is the number of mempool entries WaitingSpend reads in one
// call on Litecoin and Dogecoin, one getrawtransaction each.
const maxMempoolReads = 5_000

// Spent is the spend of a lock's output as a node holds it.
type Spent struct {
	// TxID is the spending transaction's identifier.
	TxID string
	// Height and Block are the height and hash of the block that holds the
	// spend. Block is empty for a spend that waits in the mempool.
	Height int64
	Block  string
	// Secret is the secret the spend shows. It is set only when the
	// function returned no error.
	Secret [32]byte
	// Refund is the branch the spend took (RefundFromScriptSig), set with
	// no error and beside ErrNoSecret. A refund can show the secret.
	Refund bool
}

// Seen holds the mempool entries WaitingSpend has read for one lock and
// found not to spend it, so the next call does not read them again. The zero
// value is ready. Keep one for each lock; a Seen passed with another lock
// starts empty.
type Seen struct {
	at  OutPoint
	ids map[string]struct{}
}

// start empties s when it was kept for another outpoint than at, and drops
// the entries that are not among ids, the mempool as it is now.
func (s *Seen) start(at OutPoint, ids []string) {
	if s == nil {
		return
	}
	at.TxID = strings.ToLower(at.TxID)
	kept := make(map[string]struct{}, len(s.ids))
	if s.at == at {
		for _, id := range ids {
			if _, ok := s.ids[id]; ok {
				kept[id] = struct{}{}
			}
		}
	}
	s.at, s.ids = at, kept
}

func (s *Seen) has(id string) bool {
	if s == nil {
		return false
	}
	_, ok := s.ids[id]
	return ok
}

func (s *Seen) add(id string) {
	if s != nil {
		s.ids[id] = struct{}{}
	}
}

// reading is checkNode for a function that sends nothing: a node that is not
// synchronised is returned with its tip, and its refusal as behind, which
// the function gives in place of every answer but a spend with the secret.
// A node of another chain or network is refused as checkNode refuses it.
func reading(ctx context.Context, n Node, p Params) (tip nodeTip, behind, err error) {
	tip, err = checkNode(ctx, n, p)
	if errors.Is(err, ErrNodeSyncing) {
		return tip, err, nil
	}
	return tip, nil, err
}

// spendOf reports whether t spends l's output and, when it does, returns
// the spend: the secret that input's scriptSig shows (SecretFromScriptSig)
// and the branch it took (RefundFromScriptSig). A scriptSig whose branch
// cannot be read is an error in the place of a secret and of ErrNoSecret.
// No other input of t is read.
func spendOf(t *printed, l Lock) (spends bool, s Spent, err error) {
	for _, in := range t.Vin {
		if in.Vout != l.OutPoint.Index || !strings.EqualFold(in.TxID, l.OutPoint.TxID) {
			continue
		}
		script, err := hex.DecodeString(in.ScriptSig.Hex)
		if err != nil {
			return true, Spent{TxID: t.TxID}, fmt.Errorf("otherchain: the scriptSig of %s: %w", t.TxID, err)
		}
		s := Spent{TxID: t.TxID}
		s.Secret, err = SecretFromScriptSig(script, l.Contract.SecretHash)
		if err == nil || errors.Is(err, ErrNoSecret) {
			var branch error
			if s.Refund, branch = RefundFromScriptSig(script, l.Contract); branch != nil {
				s.Secret, err = [32]byte{}, branch // no secret beside an error
			}
		}
		return true, s, err
	}
	return false, Spent{}, nil
}

// named returns the spend the readers give beside the error shows: none
// beside ErrNoBranch, which names no spend.
func named(s Spent, shows error) Spent {
	if errors.Is(shows, ErrNoBranch) {
		return Spent{}
	}
	return s
}

// FindSpend returns the transaction that spends l's output in the node's
// blocks, with the secret it shows. It asks the node for the output first
// (gettxout, the blocks alone): an output the node holds unspent has no
// spend in a block, and the answer is ErrNoSpend with no block read. Else it
// reads the blocks from fromHeight to the tip, as FindLock reads them. Pass
// the height of the block that holds the lock: its spend is in that block or
// a later one. The node's mempool is not read: WaitingSpend reads it.
//
// The secret is the item of 32 bytes in the scriptSig of the input that
// spends the output whose SHA-256 is the contract's hash
// (SecretFromScriptSig). Nothing else is accepted, so a node cannot supply a
// wrong one, and a spend with the secret is returned from a node that is not
// synchronised and from a block that has left the chain; Height and Block
// are then no statement about the chain. A spend that shows no secret, as a
// refund does not, is returned with ErrNoSecret, and only from a
// synchronised node whose block is still at its height (ErrNodeSyncing,
// ErrTipMoved): the chain that takes that block's place may hold a claim.
// A read of blocks can take long, so before an answer that is no secret the
// node is asked once more whether it is synchronised. Refund names the
// branch the spend took, by its key (RefundFromScriptSig), with no error and
// beside ErrNoSecret; a refund can show the secret. A spend whose scriptSig
// names neither key is answered with ErrNoBranch and no spend, under the
// conditions of a spend that shows no secret.
//
// An output that is not unspent and that no block of the range spends gives
// ErrSpent: it was spent below fromHeight, or no block holds it. The output
// was asked for before the blocks were read, so that answer is given only
// while the node's tip is the one the read began at; a block that arrived
// since may hold the spend, and the answer is then ErrTipMoved. On a node
// that is not synchronised ErrNodeSyncing takes the place of ErrNoSpend and
// ErrSpent. A node of another chain or network than p is refused before the
// output is asked for (ErrWrongChain).
func FindSpend(ctx context.Context, n Node, p Params, l Lock, fromHeight int64) (Spent, error) {
	if _, err := txidBytes(l.OutPoint.TxID); err != nil {
		return Spent{}, err
	}
	tip, behind, err := reading(ctx, n, p)
	if err != nil {
		return Spent{}, err
	}
	var out *txOut
	if err := call(ctx, n, &out, "gettxout", l.OutPoint.TxID, l.OutPoint.Index, false); err != nil {
		return Spent{}, err
	}
	var spend Spent
	var shows error
	if out == nil {
		err = readBlocks(ctx, n, p.chain, fromHeight, tip, true, func(height int64, hash string, _ int, t *printed) (bool, error) {
			spends, s, err := spendOf(t, l)
			if spends {
				s.Height, s.Block = height, hash
				spend, shows = s, err
			}
			return spends, nil
		})
		if err != nil {
			return Spent{}, err
		}
		if behind == nil && (spend.TxID == "" || shows != nil) {
			if _, behind, err = reading(ctx, n, p); err != nil {
				return Spent{}, err
			}
		}
	}
	switch {
	case spend.TxID != "" && shows == nil:
		return spend, nil
	case behind != nil:
		return Spent{}, behind
	case spend.TxID != "":
		if err := atHeight(ctx, n, spend.Height, spend.Block); err != nil {
			return Spent{}, err
		}
		return named(spend, shows), fmt.Errorf("%w: %s in block %d", shows, spend.TxID, spend.Height)
	case out != nil:
		return Spent{}, fmt.Errorf("%w: %s:%d, in its blocks", ErrNoSpend, l.OutPoint.TxID, l.OutPoint.Index)
	}
	var best string
	if err := call(ctx, n, &best, "getbestblockhash"); err != nil {
		return Spent{}, err
	}
	if best != tip.hash {
		return Spent{}, fmt.Errorf("%w: %s, then %s", ErrTipMoved, tip.hash, best)
	}
	return Spent{}, fmt.Errorf("%w: %s:%d, and no block from height %d to %d spends it", ErrSpent, l.OutPoint.TxID, l.OutPoint.Index, max(fromHeight, 1), tip.height)
}

// WaitingSpend returns the transaction of the node's mempool that spends
// l's output, with the secret it shows. The answer is the node's mempool at
// one moment: a spend another node holds is not seen.
//
// It asks for the output with the mempool counted (gettxout): when the node
// holds it unspent nothing waits, and the answer is ErrNoSpend. Else a
// Bitcoin node names the spend (gettxspendingprevout, Bitcoin Core 24.0 and
// later). Litecoin Core 0.21.5.8 and Dogecoin Core 1.14.9 have no such call:
// there WaitingSpend reads the entries of getrawmempool, one
// getrawtransaction each, at most 5,000 in one call. Entries read and found
// not to spend the output are kept in seen and not read again, so pass the
// same Seen for a lock on every call; nil reads every entry each time. With
// entries left unread the answer is ErrMempoolUnread.
//
// The secret is accepted as FindSpend accepts it, and a waiting spend with
// the secret is returned from a node that is not synchronised. A waiting
// spend that shows no secret is returned with ErrNoSecret, and one whose
// scriptSig names neither key of the contract with ErrNoBranch and no spend. An output the
// node does not hold unspent and that no entry spends gives ErrSpent: a
// block spends it, which FindSpend reads, or no block holds it. The output
// is asked for once more before that answer: a spend that waited may have
// left the mempool, and the output is then unspent again (ErrNoSpend). An
// entry the node no longer finds, as one that left the mempool between the
// two calls, gives the node's error when no entry read spends the output;
// ask again. Every other error of the node ends the read at once. On a node
// that is not synchronised ErrNodeSyncing takes the place of ErrNoSpend,
// ErrSpent and a spend with no secret, and the node is asked once more
// whether it is synchronised before an answer that follows a read of the
// mempool. A node of another chain or network than p is refused first
// (ErrWrongChain).
func WaitingSpend(ctx context.Context, n Node, p Params, l Lock, seen *Seen) (Spent, error) {
	if _, err := txidBytes(l.OutPoint.TxID); err != nil {
		return Spent{}, err
	}
	_, behind, err := reading(ctx, n, p)
	if err != nil {
		return Spent{}, err
	}
	var out *txOut
	if err := call(ctx, n, &out, "gettxout", l.OutPoint.TxID, l.OutPoint.Index, true); err != nil {
		return Spent{}, err
	}
	var ids []string
	switch {
	case out != nil:
	case p.chain == Bitcoin:
		id, err := spendingPrevout(ctx, n, l.OutPoint)
		if err != nil {
			return Spent{}, err
		}
		if id != "" {
			ids = []string{id}
		}
		seen = nil
	default:
		if err := call(ctx, n, &ids, "getrawmempool"); err != nil {
			return Spent{}, err
		}
		seen.start(l.OutPoint, ids)
	}
	var refund Spent
	var shows, unread error
	reads, left := 0, 0
entries:
	for _, id := range ids {
		if seen.has(id) {
			continue
		}
		if reads == maxMempoolReads {
			left++
			continue
		}
		reads++
		t, err := transaction(ctx, n, id)
		var gone *rpc.Error
		if errors.As(err, &gone) && gone.Code == rpc.CodeInvalidAddressOrKey {
			unread = err
			continue
		}
		if err != nil {
			return Spent{}, err
		}
		spends, s, err := spendOf(t, l)
		switch {
		case spends && err == nil:
			return s, nil
		case spends:
			refund, shows = s, err
			break entries
		case p.chain == Bitcoin:
			return Spent{}, fmt.Errorf("otherchain: the node named %s as the spend of %s:%d, which does not spend it", id, l.OutPoint.TxID, l.OutPoint.Index)
		}
		seen.add(id)
	}
	if out == nil && behind == nil {
		if _, behind, err = reading(ctx, n, p); err != nil {
			return Spent{}, err
		}
	}
	switch {
	case refund.TxID != "" && behind != nil:
		return Spent{}, behind
	case refund.TxID != "":
		return named(refund, shows), fmt.Errorf("%w: %s waits in the mempool", shows, refund.TxID)
	case left > 0:
		return Spent{}, fmt.Errorf("%w: %d of %d after %d were read", ErrMempoolUnread, left, len(ids), reads)
	case unread != nil:
		return Spent{}, fmt.Errorf("otherchain: an entry of the mempool could not be read: %w", unread)
	case behind != nil:
		return Spent{}, behind
	case out != nil:
		return Spent{}, fmt.Errorf("%w: %s:%d, with its mempool counted", ErrNoSpend, l.OutPoint.TxID, l.OutPoint.Index)
	}
	var again *txOut
	if err := call(ctx, n, &again, "gettxout", l.OutPoint.TxID, l.OutPoint.Index, true); err != nil {
		return Spent{}, err
	}
	if again != nil {
		return Spent{}, fmt.Errorf("%w: %s:%d, with its mempool counted, once a spend that waited had left", ErrNoSpend, l.OutPoint.TxID, l.OutPoint.Index)
	}
	return Spent{}, fmt.Errorf("%w: %s:%d, and no entry of the mempool spends it", ErrSpent, l.OutPoint.TxID, l.OutPoint.Index)
}
