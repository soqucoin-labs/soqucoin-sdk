//go:build integration

// This file is the part that needs no node: the shares. A key share of the
// other coin is split into N shares with Feldman commitments, the
// counterparty opens N-m of them at random, and the lock script's m
// hashlocks force out the rest. The first cases are the attacks: a prover
// that publishes hashes of values that are no shares, and a verifier that
// asks twice.
//
// The curve is the other coin's, secp256k1, in affine coordinates over
// math/big. It is written to be read. It is not constant-time and not for a
// product, and nothing on the SOQ chain uses it: the chain sees hashlocks and
// ML-DSA-44 signatures.
package adaptorside

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math"
	"math/big"
	"sort"
	"testing"
)

var (
	curveP = hexInt("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F")
	curveN = hexInt("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141")
	curveG = pt{
		hexInt("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"),
		hexInt("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"),
	}
)

func hexInt(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic(s)
	}
	return v
}

// pt is a point of the curve; a nil x is the point at infinity.
type pt struct{ x, y *big.Int }

func (p pt) inf() bool { return p.x == nil }

func ptEq(a, b pt) bool {
	if a.inf() || b.inf() {
		return a.inf() && b.inf()
	}
	return a.x.Cmp(b.x) == 0 && a.y.Cmp(b.y) == 0
}

func onCurve(p pt) bool {
	if p.inf() {
		return true
	}
	l := new(big.Int).Mul(p.y, p.y)
	r := new(big.Int).Mul(p.x, p.x)
	r.Mul(r, p.x)
	r.Add(r, big.NewInt(7))
	return l.Mod(l, curveP).Cmp(r.Mod(r, curveP)) == 0
}

func ptAdd(a, b pt) pt {
	if a.inf() {
		return b
	}
	if b.inf() {
		return a
	}
	l := new(big.Int)
	if a.x.Cmp(b.x) == 0 {
		if a.y.Cmp(b.y) != 0 || a.y.Sign() == 0 {
			return pt{}
		}
		l.Mul(a.x, a.x)
		l.Mul(l, big.NewInt(3))
		d := new(big.Int).Lsh(a.y, 1)
		l.Mul(l, d.ModInverse(d, curveP))
	} else {
		l.Sub(b.y, a.y)
		d := new(big.Int).Sub(b.x, a.x)
		d.Mod(d, curveP)
		l.Mul(l, d.ModInverse(d, curveP))
	}
	l.Mod(l, curveP)
	x := new(big.Int).Mul(l, l)
	x.Sub(x, a.x)
	x.Sub(x, b.x)
	x.Mod(x, curveP)
	y := new(big.Int).Sub(a.x, x)
	y.Mul(y, l)
	y.Sub(y, a.y)
	y.Mod(y, curveP)
	return pt{x, y}
}

func ptMul(k *big.Int, p pt) pt {
	k = new(big.Int).Mod(k, curveN)
	r := pt{}
	for i := k.BitLen() - 1; i >= 0; i-- {
		r = ptAdd(r, r)
		if k.Bit(i) == 1 {
			r = ptAdd(r, p)
		}
	}
	return r
}

func randScalar() *big.Int {
	for {
		k, err := rand.Int(rand.Reader, curveN)
		if err != nil {
			panic(err)
		}
		if k.Sign() != 0 {
			return k
		}
	}
}

func be32(k *big.Int) []byte {
	out := make([]byte, 32)
	k.FillBytes(out)
	return out
}

// dealing is what the prover holds: the polynomial, its commitments, the N
// shares and their hashes. Share number i is shares[i-1].
type dealing struct {
	n, m, t int
	coeffs  []*big.Int
	commits []pt
	shares  []*big.Int
	hashes  [][32]byte
}

// deal splits x into n shares of which any n-m+1 give x.
func deal(x *big.Int, n, m int) *dealing {
	d := &dealing{n: n, m: m, t: n - m + 1}
	d.coeffs = append(d.coeffs, new(big.Int).Set(x))
	for j := 1; j < d.t; j++ {
		d.coeffs = append(d.coeffs, randScalar())
	}
	for _, a := range d.coeffs {
		d.commits = append(d.commits, ptMul(a, curveG))
	}
	for i := 1; i <= n; i++ {
		xi, acc := big.NewInt(int64(i)), new(big.Int)
		for j := d.t - 1; j >= 0; j-- {
			acc.Mul(acc, xi)
			acc.Add(acc, d.coeffs[j])
			acc.Mod(acc, curveN)
		}
		d.shares = append(d.shares, acc)
		d.hashes = append(d.hashes, sha256.Sum256(be32(acc)))
	}
	return d
}

// shareImage is the public image of share i, computed from the commitments
// alone: the sum of i^j C_j.
func shareImage(commits []pt, i int) pt {
	xi, acc := big.NewInt(int64(i)), pt{}
	for j := len(commits) - 1; j >= 0; j-- {
		acc = ptAdd(ptMul(xi, acc), commits[j])
	}
	return acc
}

// shareOK is the verifier's check of one preimage, opened off chain or read
// from a spend: 32 bytes, the published hash, and the image the commitments
// give. A value at or above the group order is reduced before the image is
// compared, since it gives the same share.
func shareOK(commits []pt, hash [32]byte, i int, preimage []byte) bool {
	if len(preimage) != 32 || sha256.Sum256(preimage) != hash {
		return false
	}
	return ptEq(ptMul(new(big.Int).SetBytes(preimage), curveG), shareImage(commits, i))
}

// recoverSecret interpolates f(0) from exactly t points.
func recoverSecret(points map[int]*big.Int, t int) (*big.Int, error) {
	if len(points) != t {
		return nil, errors.New("recover: the number of shares is not the threshold")
	}
	sum := new(big.Int)
	for i, yi := range points {
		num, den := big.NewInt(1), big.NewInt(1)
		for j := range points {
			if j == i {
				continue
			}
			num.Mul(num, big.NewInt(int64(j)))
			num.Mod(num, curveN)
			den.Mul(den, big.NewInt(int64(j-i)))
			den.Mod(den, curveN)
		}
		term := new(big.Int).Mul(yi, num)
		term.Mul(term, den.ModInverse(den, curveN))
		sum.Add(sum, term)
		sum.Mod(sum, curveN)
	}
	return sum, nil
}

// randomSubset returns k distinct numbers of 1..n in rising order.
func randomSubset(n, k int) []int {
	all := make([]int, n)
	for i := range all {
		all[i] = i + 1
	}
	for i := n - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			panic(err)
		}
		all[i], all[j.Int64()] = all[j.Int64()], all[i]
	}
	out := append([]int{}, all[:k]...)
	sort.Ints(out)
	return out
}

// complement returns the numbers of 1..n that are not in set, rising.
func complement(n int, set []int) []int {
	in := map[int]bool{}
	for _, i := range set {
		in[i] = true
	}
	var out []int
	for i := 1; i <= n; i++ {
		if !in[i] {
			out = append(out, i)
		}
	}
	return out
}

// prover answers one challenge for a dealing, and the same one again if
// asked; TestS3OneChallengeForOneDealing shows why.
type prover struct {
	d        *dealing
	answered []int
}

var errChallenge = errors.New("prover: the challenge is refused")

func (p *prover) open(challenge []int) (map[int][]byte, error) {
	if len(challenge) != p.d.n-p.d.m {
		return nil, errChallenge
	}
	seen := map[int]bool{}
	for _, i := range challenge {
		if i < 1 || i > p.d.n || seen[i] {
			return nil, errChallenge
		}
		seen[i] = true
	}
	sorted := append([]int{}, challenge...)
	sort.Ints(sorted)
	if p.answered != nil {
		if len(p.answered) != len(sorted) {
			return nil, errChallenge
		}
		for k := range sorted {
			if sorted[k] != p.answered[k] {
				return nil, errChallenge
			}
		}
	}
	p.answered = sorted
	out := map[int][]byte{}
	for _, i := range sorted {
		out[i] = be32(p.d.shares[i-1])
	}
	return out, nil
}

// verifyOpening is the verifier's side of the cut and choose: every opened
// share against its hash and its image.
func verifyOpening(commits []pt, hashes [][32]byte, opened map[int][]byte, challenge []int) bool {
	if len(opened) != len(challenge) {
		return false
	}
	for _, i := range challenge {
		pre, ok := opened[i]
		if !ok || !shareOK(commits, hashes[i-1], i, pre) {
			return false
		}
	}
	return true
}

// keyShareFrom is what the counterparty does with a spend: the opened shares
// and the first valid preimage from the chain give the key share.
func keyShareFrom(commits []pt, hashes [][32]byte, opened map[int][]byte, hidden []int, revealed [][]byte, t int) (*big.Int, error) {
	points := map[int]*big.Int{}
	for i, pre := range opened {
		points[i] = new(big.Int).SetBytes(pre)
	}
	for k, i := range hidden {
		if k < len(revealed) && shareOK(commits, hashes[i-1], i, revealed[k]) {
			points[i] = new(big.Int).Mod(new(big.Int).SetBytes(revealed[k]), curveN)
			return recoverSecret(points, t)
		}
	}
	return nil, errors.New("no preimage from the chain is a share")
}

func subsets(n, k int) [][]int {
	var out [][]int
	var rec func(start int, cur []int)
	rec = func(start int, cur []int) {
		if len(cur) == k {
			out = append(out, append([]int{}, cur...))
			return
		}
		for i := start; i <= n; i++ {
			rec(i+1, append(cur, i))
		}
	}
	rec(1, nil)
	return out
}

func TestS0TheCurveArithmeticIsSecp256k1(t *testing.T) {
	if !onCurve(curveG) {
		t.Fatal("the generator is not on the curve")
	}
	if !ptMul(curveN, curveG).inf() || !ptAdd(ptMul(new(big.Int).Sub(curveN, big.NewInt(1)), curveG), curveG).inf() {
		t.Fatal("the generator's order is not the group order")
	}
	two := ptAdd(curveG, curveG)
	if two.x.Cmp(hexInt("C6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5")) != 0 || !onCurve(two) {
		t.Fatalf("2G is %x", two.x)
	}
	a, b := randScalar(), randScalar()
	if !ptEq(ptAdd(ptMul(a, curveG), ptMul(b, curveG)), ptMul(new(big.Int).Add(a, b), curveG)) {
		t.Fatal("aG + bG is not (a+b)G")
	}
}

// The attack first. A prover publishes hashes of values that are no shares at
// every position it hopes stays hidden. Every challenge is tried: exactly one
// lets it through, the one that opens none of the false positions, and then
// no preimage from the chain gives the key share.
func TestS1AFalseSetPassesOneChallengeInAll(t *testing.T) {
	const n, m = 8, 3
	x := randScalar()
	bad := []int{2, 5, 7}
	passed := 0
	for _, hidden := range subsets(n, m) {
		d := deal(x, n, m)
		var falsePre [][]byte
		for _, i := range bad {
			pre := be32(randScalar())
			d.hashes[i-1] = sha256.Sum256(pre)
			falsePre = append(falsePre, pre)
		}
		challenge := complement(n, hidden)
		opened := map[int][]byte{}
		for _, i := range challenge {
			opened[i] = be32(d.shares[i-1])
		}
		for k, i := range bad {
			if _, ok := opened[i]; ok {
				opened[i] = falsePre[k] // the only value that matches the hash it published
			}
		}
		if !verifyOpening(d.commits, d.hashes, opened, challenge) {
			continue
		}
		passed++
		if _, err := keyShareFrom(d.commits, d.hashes, opened, hidden, falsePre, d.t); err == nil {
			t.Fatal("a false set passed and the chain still gave a share")
		}
	}
	if total := len(subsets(n, m)); passed != 1 {
		t.Fatalf("%d of %d challenges let the false set through, want 1", passed, total)
	}
	t.Logf("S1: N=%d m=%d, a prover with %d false hashes: 1 of %d challenges lets it through, and that one leaves the verifier without the key share", n, m, m, len(subsets(n, m)))
}

// A prover that falsifies fewer than m positions gains nothing: whenever it
// passes, one hidden share is true and the chain gives the key share.
func TestS1bOneTrueHiddenShareIsEnough(t *testing.T) {
	const n, m = 8, 3
	x := randScalar()
	bad := []int{2, 5}
	passed := 0
	for _, hidden := range subsets(n, m) {
		d := deal(x, n, m)
		falsePre := map[int][]byte{}
		for _, i := range bad {
			falsePre[i] = be32(randScalar())
			d.hashes[i-1] = sha256.Sum256(falsePre[i])
		}
		challenge := complement(n, hidden)
		opened := map[int][]byte{}
		for _, i := range challenge {
			opened[i] = be32(d.shares[i-1])
			if pre, ok := falsePre[i]; ok {
				opened[i] = pre
			}
		}
		if !verifyOpening(d.commits, d.hashes, opened, challenge) {
			continue
		}
		passed++
		var revealed [][]byte
		for _, i := range hidden {
			if pre, ok := falsePre[i]; ok {
				revealed = append(revealed, pre)
			} else {
				revealed = append(revealed, be32(d.shares[i-1]))
			}
		}
		got, err := keyShareFrom(d.commits, d.hashes, opened, hidden, revealed, d.t)
		if err != nil || got.Cmp(x) != 0 {
			t.Fatalf("hidden %v: the key share was not recovered: %v", hidden, err)
		}
	}
	if passed != 6 { // the challenges that hide both false positions: C(6,1)
		t.Fatalf("%d challenges passed, want 6", passed)
	}
	t.Logf("S1b: with 2 false hashes of m=3, the 6 challenges that pass all leave one true hidden share, and the key share is recovered in each")
}

// The parameters the chain test uses: 64 shares, 16 hashlocks.
func TestS2SixtyFourSharesSixteenHashlocks(t *testing.T) {
	const n, m = 64, 16
	x := randScalar()
	d := deal(x, n, m)
	if !ptEq(d.commits[0], ptMul(x, curveG)) {
		t.Fatal("the first commitment is not the public share")
	}
	p := &prover{d: d}
	challenge := randomSubset(n, n-m)
	hidden := complement(n, challenge)
	opened, err := p.open(challenge)
	if err != nil || !verifyOpening(d.commits, d.hashes, opened, challenge) {
		t.Fatalf("an honest opening is refused: %v", err)
	}
	for k, i := range hidden {
		revealed := make([][]byte, m)
		revealed[k] = be32(d.shares[i-1])
		got, err := keyShareFrom(d.commits, d.hashes, opened, hidden, revealed, d.t)
		if err != nil || got.Cmp(x) != 0 {
			t.Fatalf("share %d alone does not complete the set: %v", i, err)
		}
	}
	// The false set at these parameters: caught by every random challenge tried.
	guess := randomSubset(n, m)
	caught := 0
	const tries = 200
	for c := 0; c < tries; c++ {
		ch := randomSubset(n, n-m)
		f := deal(x, n, m)
		falsePre := map[int][]byte{}
		for _, i := range guess {
			falsePre[i] = be32(randScalar())
			f.hashes[i-1] = sha256.Sum256(falsePre[i])
		}
		op := map[int][]byte{}
		for _, i := range ch {
			op[i] = be32(f.shares[i-1])
			if pre, ok := falsePre[i]; ok {
				op[i] = pre
			}
		}
		if !verifyOpening(f.commits, f.hashes, op, ch) {
			caught++
		}
	}
	if caught != tries {
		t.Fatalf("%d of %d random challenges caught the false set", caught, tries)
	}
	binom := new(big.Int).Binomial(n, m)
	asFloat, _ := new(big.Float).SetInt(binom).Float64()
	t.Logf("S2: N=%d m=%d threshold %d: an honest opening verifies, and each of the %d hidden shares alone completes the set; a false set was caught by %d of %d random challenges; C(%d,%d) = %s (2^%.1f)",
		n, m, d.t, m, caught, tries, n, m, binom.String(), math.Log2(asFloat))
	t.Logf("S2: one direction is %d commitments, %d hashes and %d opened shares: %d bytes at 33 and 32 bytes each",
		d.t, n, n-m, d.t*33+n*32+(n-m)*32)
}

// Why a prover answers one challenge only. Two challenges on one dealing hand
// the verifier the threshold, and it computes the key share with nothing on
// the chain. The prover here refuses the second, and any challenge
// that is not exactly N-m distinct numbers in range.
func TestS3OneChallengeForOneDealing(t *testing.T) {
	const n, m = 64, 16
	x := randScalar()
	d := deal(x, n, m)
	first := randomSubset(n, n-m)
	var second []int
	for {
		second = randomSubset(n, n-m)
		if len(complement(n, append(append([]int{}, first...), second...))) < m {
			break
		}
	}
	// What two answers would give away.
	points := map[int]*big.Int{}
	for _, i := range append(append([]int{}, first...), second...) {
		if len(points) < d.t {
			points[i] = d.shares[i-1]
		}
	}
	leaked, err := recoverSecret(points, d.t)
	if err != nil || leaked.Cmp(x) != 0 {
		t.Fatalf("two openings did not give the key share: %v", err)
	}
	p := &prover{d: d}
	if _, err := p.open(first); err != nil {
		t.Fatal(err)
	}
	if _, err := p.open(first); err != nil {
		t.Fatal("the same challenge again is refused")
	}
	if _, err := p.open(second); err == nil {
		t.Fatal("a second challenge was answered")
	}
	for name, ch := range map[string][]int{
		"one share more":   append(append([]int{}, first...), complement(n, first)[0]),
		"one share fewer":  first[1:],
		"a repeated index": append(append([]int{}, first[1:]...), first[1]),
		"an index of 0":    append([]int{0}, first[1:]...),
		"an index above N": append(append([]int{}, first[1:]...), n+1),
	} {
		q := &prover{d: d}
		if _, err := q.open(ch); err == nil {
			t.Fatalf("%s: answered", name)
		}
	}
	t.Logf("S3: two different challenges on one dealing give the verifier %d shares and the key share; the prover answers the first, repeats it on request and refuses a second, and refuses five malformed challenges", d.t)
}
