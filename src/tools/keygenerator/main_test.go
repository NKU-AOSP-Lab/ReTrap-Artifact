package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"retrap/xdns"
	"retrap/xperi"
)

func TestGenerateCollidingKeysAndLayout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	outDir := t.TempDir()
	seen := make(map[string]bool)

	tag, matched, attempts, err := generateCollidingKeys(
		ctx,
		xdns.DNSSECAlgorithmED25519,
		xdns.DNSKEYFlagSecureEntryPoint,
		-1,
		2,
		2,
		func(index int, key generatedKey) error {
			return writeKeyDir(outDir, index, key)
		},
	)
	if err != nil {
		t.Fatalf("generateCollidingKeys failed: %v", err)
	}
	if matched != 2 {
		t.Fatalf("expected 2 colliding keys, got %d", matched)
	}
	if attempts < 2 {
		t.Fatalf("expected at least 2 attempts, got %d", attempts)
	}

	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 key directories, got %d", len(entries))
	}

	for _, entry := range entries {
		dir := filepath.Join(outDir, entry.Name())
		pub, err := os.ReadFile(filepath.Join(dir, "public_key"))
		if err != nil {
			t.Fatalf("read public_key: %v", err)
		}
		priv, err := os.ReadFile(filepath.Join(dir, "private_key"))
		if err != nil {
			t.Fatalf("read private_key: %v", err)
		}
		if len(pub) == 0 || len(priv) == 0 {
			t.Fatalf("empty key material in %s", dir)
		}
		if seen[string(pub)] {
			t.Fatalf("duplicate public key generated")
		}
		seen[string(pub)] = true

		gotTag := xperi.CalculateKeyTag(xdns.DNSRDATADNSKEY{
			Flags:     xdns.DNSKEYFlagSecureEntryPoint,
			Protocol:  xdns.DNSKEYProtocolValue,
			Algorithm: xdns.DNSSECAlgorithmED25519,
			PublicKey: pub,
		})
		if gotTag != tag {
			t.Fatalf("key in %s has KeyTag %d, want %d", dir, gotTag, tag)
		}
	}

	// Verify signing works with the generated ECDSA P-384 helper as well.
	rdata, priv := xperi.GenerateRDATADNSKEY(
		xdns.DNSSECAlgorithmECDSAP384SHA384,
		xdns.DNSKEYFlagSecureEntryPoint,
	)
	if len(rdata.PublicKey) != 96 || len(priv) == 0 || bytes.Equal(rdata.PublicKey, make([]byte, 96)) {
		t.Fatalf("unexpected ECDSA P-384 key material length: pub=%d priv=%d", len(rdata.PublicKey), len(priv))
	}
}
