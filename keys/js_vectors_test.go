package keys

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// js/vectors.json is what the Node.js kit tests itself against. This test holds
// that file to DeriveSeed and FromSeed, so the kit and the SDK cannot drift apart
// while both suites stay green.
type jsVectors struct {
	SDK struct {
		Master  string `json:"master"`
		Vectors []struct {
			HRP        string `json:"hrp"`
			Index      uint32 `json:"index"`
			Seed       string `json:"seed"`
			Address    string `json:"address"`
			InvalidKey bool   `json:"invalid_key"`
		} `json:"vectors"`
	} `json:"sdk_derivation"`
	Node struct {
		Vectors []struct {
			Seed    string `json:"seed"`
			Address string `json:"address"`
		} `json:"vectors"`
	} `json:"node_signing"`
}

func TestJSVectorsMatchSDK(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "js", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v jsVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.SDK.Vectors) == 0 || len(v.Node.Vectors) == 0 {
		t.Fatal("js/vectors.json carries no vectors")
	}
	master, err := hex.DecodeString(v.SDK.Master)
	if err != nil {
		t.Fatal(err)
	}

	invalid := 0
	for _, w := range v.SDK.Vectors {
		seed, err := DeriveSeed(master, w.HRP, w.Index)
		if err != nil {
			t.Fatalf("%s/%d: %v", w.HRP, w.Index, err)
		}
		if got := hex.EncodeToString(seed[:]); got != w.Seed {
			t.Errorf("%s/%d: DeriveSeed %s, js/vectors.json %s", w.HRP, w.Index, got, w.Seed)
		}
		kp, err := FromSeed(w.HRP, seed)
		if w.InvalidKey {
			invalid++
			if !errors.Is(err, ErrInvalidPublicKey) {
				t.Errorf("%s/%d: marked invalid, FromSeed returned %v", w.HRP, w.Index, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s/%d: %v", w.HRP, w.Index, err)
		}
		if kp.Address != w.Address {
			t.Errorf("%s/%d: FromSeed address %s, js/vectors.json %s", w.HRP, w.Index, kp.Address, w.Address)
		}
	}
	if invalid == 0 {
		t.Error("js/vectors.json covers no index FromSeed refuses")
	}

	for _, w := range v.Node.Vectors {
		b, err := hex.DecodeString(w.Seed)
		if err != nil || len(b) != SeedSize {
			t.Fatalf("node seed %q: %v", w.Seed, err)
		}
		var seed [SeedSize]byte
		copy(seed[:], b)
		kp, err := FromSeed("sq", seed)
		if err != nil {
			t.Fatal(err)
		}
		if kp.Address != w.Address {
			t.Errorf("node seed %s: FromSeed address %s, js/vectors.json %s", w.Seed, kp.Address, w.Address)
		}
	}
}
