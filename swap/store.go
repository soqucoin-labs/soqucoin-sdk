// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"

	"github.com/soqucoin-labs/soqucoin-sdk/internal/atomicfile"
)

var (
	// ErrStore reports an empty passphrase, a directory open to others, and a
	// directory that is not known to be on disk.
	ErrStore = errors.New("swap: the store is refused")
	// ErrRecord reports a record refused on a write or a read: its parts do not fit,
	// it does not extend the one on disk, its file was changed, or another passphrase.
	ErrRecord = errors.New("swap: the record is refused")
	// ErrNoRecord reports an identifier the store holds no record of.
	ErrNoRecord = errors.New("swap: the store holds no such record")
	// ErrMoved reports a write from a copy the disk has passed: another writer
	// added an entry, or a write that returned an error is on disk. Get again.
	ErrMoved = errors.New("swap: the disk holds a later record than this copy")
	// ErrHeld reports a new record the store does not take.
	ErrHeld = errors.New("swap: the store holds the identifier, the hash or an open swap of the offer")
)

const (
	recordVersion  = 1
	maxRecordBytes = 16 << 20 // the longest file a read takes into memory
)

// kdf holds a seal's Argon2id parameters: passes, memory in KiB and lanes.
type kdf struct {
	Time    uint32 `json:"t"`
	Memory  uint32 `json:"m"`
	Threads uint8  `json:"p"`
}

// writeKDF is what a write uses, as the keystore of package keys does.
var writeKDF = kdf{Time: 3, Memory: 64 * 1024, Threads: 4}

// ok holds parameters inside the keystore's range before a key is derived.
func (k kdf) ok() bool {
	return k.Time >= 3 && k.Time <= 16 && k.Memory >= 64<<10 && k.Memory <= 1<<20 && k.Threads >= 1 && k.Threads <= 16
}

// file is a record on disk. All but Sealed is readable and bound by the seal.
type file struct {
	Version int    `json:"version"`
	KDF     kdf    `json:"kdf"`
	Salt    []byte `json:"salt"`
	Nonce   []byte `json:"nonce"`
	Swap    struct {
		ID      string          `json:"id"`
		Role    Role            `json:"role"`
		OfferID string          `json:"offer_id"`
		Terms   json.RawMessage `json:"terms"`
		TipI    Tip             `json:"tip_i"`
		TipR    Tip             `json:"tip_r"`
		Entries []Entry         `json:"entries"`
	} `json:"swap"`
	Sealed []byte `json:"sealed"` // AES-256-GCM over the JSON of sealed
}

// bound returns the additional data of the seal: the file without Sealed.
func (f file) bound() ([]byte, error) {
	f.Sealed = nil
	return json.Marshal(f)
}

// sealed is the part of a record only the passphrase opens.
type sealed struct {
	Secret string            `json:"secret,omitempty"`
	Key    string            `json:"key"`
	Claims map[string]string `json:"claims,omitempty"`
}

// Store keeps a party's swaps, one file a swap, in one directory. The secret, the
// key and every claim a machine signed are sealed under a key Argon2id stretches
// from the passphrase; the rest, a copy signed ahead included, is readable and
// bound to the seal. A file is replaced whole and synced. One program uses a directory,
// through one Store: Put refuses the later of two writers of one Store, and
// holds no two programs apart.
type Store struct {
	dir string
	mu  sync.Mutex
	// salt is what a write seals under: drawn at the start, then a read file's.
	pass, salt []byte
	keys       map[string]cipher.AEAD
}

// openToOthers reports a mode that lets another user read or write.
func openToOthers(info fs.FileInfo) bool {
	return runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0
}

// syncDir forces a directory's entries to disk. A test replaces it.
var syncDir = func(dir string) error {
	if runtime.GOOS == "windows" {
		return nil // a directory handle is not synced there
	}
	d, err := os.Open(dir) //nolint:gosec // the operator's own path
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// OpenStore opens the store in dir. A dir that does not exist is made with mode
// 0700, one level. Its parent is synced on every open: a directory a power loss
// takes away takes its records with it, and an open that failed at the sync
// leaves the directory behind. The parent is that of the directory itself, by
// its absolute path with every link followed, which the store then uses. The
// directories above the parent are the operator's to have on disk. It refuses
// an empty passphrase and a directory other users can read or write (ErrStore).
// It reads no owner and, on Windows, no mode: who may open the directory is the
// operator's to set. Another passphrase shows at the first Get or Create.
func OpenStore(dir, passphrase string) (*Store, error) {
	if passphrase == "" {
		return nil, fmt.Errorf("%w: the passphrase is empty", ErrStore)
	}
	made := os.Mkdir(dir, 0o700)
	if made != nil && !errors.Is(made, fs.ErrExist) {
		return nil, fmt.Errorf("%w: the directory is not made: %v", ErrStore, made)
	}
	// A relative name is joined to the working directory with that directory's
	// own links followed: the name a process was started under can pass through one.
	wd, errWD := os.Getwd()
	if errWD == nil {
		wd, errWD = filepath.EvalSymlinks(wd)
	}
	dir, err := filepath.EvalSymlinks(dir)
	switch {
	case err != nil || filepath.IsAbs(dir):
	case runtime.GOOS == "windows":
		// There the system reads a relative name, one from a drive's root
		// too, by the text of the working directory, as Abs does.
		dir, err = filepath.Abs(dir)
	default:
		dir, err = filepath.Join(wd, dir), errWD
	}
	if err == nil {
		err = syncDir(filepath.Dir(dir))
	}
	if err != nil {
		return nil, fmt.Errorf("%w: the directory is not made, or is not known to be on disk: %v", ErrStore, err)
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || openToOthers(info) {
		return nil, fmt.Errorf("%w: the directory is open to other users, or is not read: want a directory of mode 0700", ErrStore)
	}
	s := &Store{dir: dir, pass: []byte(passphrase), salt: make([]byte, 32), keys: map[string]cipher.AEAD{}}
	if _, err := rand.Read(s.salt); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStore, err)
	}
	return s, nil
}

// stretch derives the key of a seal from the passphrase. A test replaces it.
var stretch = func(pass, salt []byte, k kdf) []byte {
	return argon2.IDKey(pass, salt, k.Time, k.Memory, k.Threads, 32)
}

// aead returns the cipher for a salt and parameters, stretched once for each.
func (s *Store) aead(salt []byte, k kdf) (cipher.AEAD, error) {
	if !k.ok() || len(salt) != 32 {
		return nil, errors.New("swap: the key derivation parameters or the salt are out of range")
	}
	name := fmt.Sprintf("%x/%d/%d/%d", salt, k.Time, k.Memory, k.Threads)
	if a, ok := s.keys[name]; ok {
		return a, nil
	}
	block, err := aes.NewCipher(stretch(s.pass, salt, k))
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCM(block)
	if err == nil {
		s.keys[name] = a
	}
	return a, err
}

// seal returns the file of a record that passes check, or refuses it.
func (s *Store) seal(r *Record) ([]byte, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	terms, err := r.Terms.Encode()
	if err != nil {
		return nil, err
	}
	f := file{Version: recordVersion, KDF: writeKDF, Salt: s.salt, Nonce: make([]byte, 12)}
	f.Swap.ID, f.Swap.Role, f.Swap.OfferID, f.Swap.Terms = r.ID.String(), r.Role, r.OfferID.String(), terms
	f.Swap.TipI, f.Swap.TipR, f.Swap.Entries = r.TipI, r.TipR, r.Entries
	sec := sealed{Key: hex.EncodeToString(r.Key), Claims: r.Claims}
	if r.Secret != nil {
		sec.Secret = hex.EncodeToString(r.Secret[:])
	}
	_, errNonce := rand.Read(f.Nonce)
	aad, errPublic := f.bound()
	plain, errSealed := json.Marshal(sec) //nolint:gosec // the plaintext of the seal, never written as it is
	a, errKey := s.aead(f.Salt, f.KDF)
	if err := errors.Join(errNonce, errPublic, errSealed, errKey); err != nil {
		return nil, err
	}
	// What the party alone knows stays out of the readable fields it fills. The
	// other party's funding may hold anything, and it chose a responder's secret.
	hidden, open := append(slices.Collect(maps.Values(r.Claims)), sec.Key), []string{f.Swap.OfferID, r.TipI.Hash, r.TipR.Hash}
	if r.Role == Initiator {
		hidden = append(hidden, sec.Secret)
	}
	// A claim signed ahead is a responder's, and is searched for the key alone.
	// Finished by mistake and kept as a copy, it can be the very bytes the
	// machine signs later, and the record must still take that claim.
	var copies []string
	for _, e := range r.Entries {
		open = append(open, e.TxID, e.Spends, e.Block)
		switch e.Kind {
		case EntryLockSeen:
		case EntryClaimAhead:
			copies = append(copies, e.Raw)
		default:
			open = append(open, e.Raw)
		}
	}
	if text := strings.Join(open, " "); strings.Contains(strings.Join(copies, " "), sec.Key) ||
		slices.ContainsFunc(hidden, func(h string) bool { return h != "" && strings.Contains(text, h) }) {
		return nil, fmt.Errorf("%w %s: a readable field holds a sealed value", ErrRecord, r.ID)
	}
	f.Sealed = a.Seal(nil, f.Nonce, plain, aad)
	data, err := json.Marshal(f)
	if err == nil && len(data) > maxRecordBytes {
		return nil, fmt.Errorf("%w %s: the file would be longer than a read takes", ErrRecord, r.ID)
	}
	return data, err
}

// open reads the record of id from a file's bytes. It refuses bytes that are no
// record of this version, a seal that does not open, and another swap's record.
func (s *Store) open(id ID, data []byte) (*Record, error) {
	bad := func(why string) (*Record, error) { return nil, fmt.Errorf("%w %s: %s", ErrRecord, id, why) }
	var f file
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || f.Version != recordVersion {
		return bad("the file is not a record of this version")
	}
	if _, err := dec.Token(); err != io.EOF {
		return bad("bytes follow the record")
	}
	aad, errPublic := f.bound()
	a, errKey := s.aead(f.Salt, f.KDF)
	if err := errors.Join(errPublic, errKey); err != nil || len(f.Nonce) != a.NonceSize() {
		return bad("the salt, the nonce or the key derivation parameters are out of range")
	}
	plain, err := a.Open(nil, f.Nonce, f.Sealed, aad)
	if err != nil {
		return bad("the seal does not open: the file was changed, or the passphrase is another")
	}
	var sec sealed
	if err := json.Unmarshal(plain, &sec); err != nil {
		return bad("the sealed part is not read")
	}
	// A file the passphrase opened gives the store its salt: later runs stretch once.
	s.salt = f.Salt
	r := &Record{ID: unhex32(f.Swap.ID), Role: f.Swap.Role, OfferID: unhex32(f.Swap.OfferID), TipI: f.Swap.TipI,
		TipR: f.Swap.TipR, Entries: f.Swap.Entries, Key: unhex(sec.Key), Claims: sec.Claims, read: len(f.Swap.Entries)}
	if r.ID != id {
		return bad("the file holds another swap's record")
	}
	if r.Terms, err = ParseTerms(f.Swap.Terms); err != nil {
		return bad("the terms are not read")
	}
	if sec.Secret != "" {
		secret := unhex32(sec.Secret)
		r.Secret = &secret
	}
	if err := r.check(); err != nil {
		return nil, err
	}
	return r, nil
}

func (s *Store) path(id ID) string { return filepath.Join(s.dir, id.String()+".json") }

// get reads one record. The caller holds the lock.
func (s *Store) get(id ID) (*Record, error) {
	info, err := statFile(s.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", ErrNoRecord, id)
	}
	if err != nil || !info.Mode().IsRegular() || openToOthers(info) || info.Size() > maxRecordBytes {
		return nil, fmt.Errorf("%w %s: want a regular file of mode 0600 and 16 MiB at most", ErrRecord, id)
	}
	data, _ := readFile(s.path(id)) // a file that is not read is no record
	return s.open(id, data)
}

// Get returns the record of id: ErrNoRecord when there is none, ErrRecord for a
// file other users can read, one changed or cut, and another passphrase's. It
// syncs the directory first: a write that failed after its rename left a file
// a read finds, and a record Get returns is on disk where the system syncs a
// directory (ErrStore when it is not).
func (s *Store) Get(id ID) (*Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := syncDir(s.dir); err != nil {
		return nil, fmt.Errorf("%w: the directory is not known to be on disk: %v", ErrStore, err)
	}
	return s.get(id)
}

// List returns the identifiers of the records in the directory, ascending.
func (s *Store) List() ([]ID, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, fmt.Errorf("%w: the directory is not read", ErrStore)
	}
	var ids []ID
	for _, e := range entries {
		if name, ok := strings.CutSuffix(e.Name(), ".json"); ok && isHex(name, len(ID{})) {
			ids = append(ids, unhex32(name))
		}
	}
	return ids, nil
}

// The file system as a store reads and writes a record. A test replaces it.
var writeFile, statFile, readFile = atomicfile.WriteFile, os.Stat, os.ReadFile

// write replaces the record's file. An error means: not known to be on disk.
func (s *Store) write(r *Record, data []byte) error {
	if err := writeFile(s.path(r.ID), data, 0o600); err != nil {
		return fmt.Errorf("swap: record %s is not known to be on disk: %w", r.ID, err)
	}
	r.read = len(r.Entries)
	return nil
}

// Create writes a new record. It opens every record first and refuses with
// ErrHeld an identifier or a hash the store holds and an offer with a swap not
// yet closed. A record it cannot open is a refusal too: its hash is not read.
func (s *Store) Create(r *Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Asked for by name too: a file system that ignores case holds spellings List passes over.
	if _, err := s.get(r.ID); !errors.Is(err, ErrNoRecord) {
		return fmt.Errorf("%w: %s", ErrHeld, r.ID)
	}
	ids, err := s.List()
	if err != nil {
		return err
	}
	for _, id := range ids {
		old, err := s.get(id)
		if err != nil {
			return err
		}
		if old.Terms.Hash == r.Terms.Hash || (r.OfferID != ID{} && old.OfferID == r.OfferID && !old.Closed()) {
			return fmt.Errorf("%w: %s", ErrHeld, r.ID)
		}
	}
	data, err := s.seal(r) // after the reads, under the salt of the records the store holds
	if err != nil {
		return err
	}
	return s.write(r, data)
}

// Put writes a record the store holds, with the entries added since it was read.
// A record only grows: Put reads the file first and refuses with ErrRecord one
// that drops or changes an entry or a claim of the one on disk, and with ErrMoved
// a copy read before the disk's last write. An error means: not known to be on disk.
func (s *Store) Put(r *Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, err := s.get(r.ID)
	if err != nil {
		return err
	}
	if len(old.Entries) != r.read {
		return fmt.Errorf("%w: %s", ErrMoved, r.ID)
	}
	data, err := s.seal(r) // after the read, under the salt of the record on disk
	if err != nil {
		return err
	}
	if !r.extends(old) {
		return fmt.Errorf("%w %s: it does not extend the record on disk", ErrRecord, r.ID)
	}
	return s.write(r, data)
}
