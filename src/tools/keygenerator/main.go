// Command keygenerator generates ECDSA/Ed25519 DNSKEY pairs that collide on a
// target RFC 4034 KeyTag.
//
// It implements the offline colliding-key pre-generation utility described in
// Section V-A of the paper. By default the testbed loads pre-generated keys
// from src/autotraps/keys (KeyTag 29571); this tool can generate additional
// colliding keys into a separate directory or benchmark key-generation
// throughput across multiple CPU cores.
//
// Usage:
//
//	cd src
//	go run ./tools/keygenerator -tag 29571 -count 10 -out /tmp/colliding-keys
//	go run ./tools/keygenerator -duration 5s -workers 8
package main

import (
	"context"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"retrap/xdns"
	"retrap/xperi"
)

type generatedKey struct {
	rdata   xdns.DNSRDATADNSKEY
	privKey []byte
	tag     uint16
}

func parseAlgorithm(name string) (xdns.DNSSECAlgorithm, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "ecdsap384", "ecdsap384sha384", "14":
		return xdns.DNSSECAlgorithmECDSAP384SHA384, nil
	case "ecdsap256", "ecdsap256sha256", "13":
		return xdns.DNSSECAlgorithmECDSAP256SHA256, nil
	case "ed25519", "15":
		return xdns.DNSSECAlgorithmED25519, nil
	default:
		return 0, fmt.Errorf("unsupported algorithm %q (supported: ecdsap384, ecdsap256, ed25519)", name)
	}
}

func parseFlags(v uint) (xdns.DNSKEYFlag, error) {
	switch v {
	case uint(xdns.DNSKEYFlagSecureEntryPoint):
		return xdns.DNSKEYFlagSecureEntryPoint, nil
	case uint(xdns.DNSKEYFlagZoneKey):
		return xdns.DNSKEYFlagZoneKey, nil
	default:
		return 0, fmt.Errorf("unsupported DNSKEY flags %d (expected 257 for KSK or 256 for ZSK)", v)
	}
}

func writeKeyDir(outDir string, index int, key generatedKey) error {
	dir := filepath.Join(outDir, fmt.Sprintf("key_%06d", index))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "private_key"), key.privKey, 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "public_key"), key.rdata.PublicKey, 0o644)
}

func generateCollidingKeys(
	ctx context.Context,
	algo xdns.DNSSECAlgorithm,
	keyFlags xdns.DNSKEYFlag,
	targetTag int,
	count int,
	workers int,
	onMatch func(index int, key generatedKey) error,
) (uint16, int, uint64, error) {
	if workers < 1 {
		workers = 1
	}

	var resolvedTag uint16
	var initial *generatedKey
	if targetTag >= 0 {
		resolvedTag = uint16(targetTag)
	} else {
		rdata, priv := xperi.GenerateRDATADNSKEY(algo, keyFlags)
		resolvedTag = xperi.CalculateKeyTag(rdata)
		initial = &generatedKey{rdata: rdata, privKey: priv, tag: resolvedTag}
	}

	var matched int
	var attempts uint64
	if initial != nil {
		attempts = 1
		matched = 1
		if onMatch != nil {
			if err := onMatch(matched, *initial); err != nil {
				return resolvedTag, matched, attempts, err
			}
		}
		if count > 0 && matched >= count {
			return resolvedTag, matched, attempts, nil
		}
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	results := make(chan generatedKey, workers*2)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if runCtx.Err() != nil {
					return
				}
				rdata, priv := xperi.GenerateRDATADNSKEY(algo, keyFlags)
				atomic.AddUint64(&attempts, 1)
				tag := xperi.CalculateKeyTag(rdata)
				if tag != resolvedTag {
					continue
				}
				select {
				case results <- generatedKey{rdata: rdata, privKey: priv, tag: tag}:
				case <-runCtx.Done():
					return
				}
			}
		}()
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	var firstErr error
	for key := range results {
		if count > 0 && matched >= count {
			cancel()
			continue
		}
		matched++
		if onMatch != nil && firstErr == nil {
			if err := onMatch(matched, key); err != nil {
				firstErr = err
				cancel()
			}
		}
		if count > 0 && matched >= count {
			cancel()
		}
	}

	return resolvedTag, matched, atomic.LoadUint64(&attempts), firstErr
}

func main() {
	tagFlag := flag.Int("tag", -1, "target 16-bit KeyTag (0..65535); -1 uses the first generated key's tag")
	countFlag := flag.Int("count", 10, "number of colliding keys to generate (ignored if -duration is set and -count is 0)")
	durationFlag := flag.Duration("duration", 0, "optional time limit for throughput benchmarking (e.g. 10s)")
	workersFlag := flag.Int("workers", runtime.NumCPU(), "number of parallel worker goroutines")
	algoFlag := flag.String("algorithm", "ecdsap384", "DNSSEC algorithm: ecdsap384 (14), ecdsap256 (13), or ed25519 (15)")
	keyFlagsFlag := flag.Uint("flags", uint(xdns.DNSKEYFlagSecureEntryPoint), "DNSKEY flags: 257 (KSK) or 256 (ZSK)")
	outFlag := flag.String("out", "", "optional output directory for key_<n>/{private_key,public_key} pairs")
	flag.Parse()

	if *tagFlag < -1 || *tagFlag > 65535 {
		fmt.Fprintf(os.Stderr, "error: -tag must be -1 or between 0 and 65535\n")
		os.Exit(1)
	}
	if *countFlag < 0 || (*countFlag == 0 && *durationFlag <= 0) {
		fmt.Fprintf(os.Stderr, "error: specify a positive -count or -duration\n")
		os.Exit(1)
	}
	algo, err := parseAlgorithm(*algoFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	keyFlags, err := parseFlags(*keyFlagsFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	ctx := context.Background()
	var cancel context.CancelFunc
	count := *countFlag
	if *durationFlag > 0 {
		ctx, cancel = context.WithTimeout(ctx, *durationFlag)
		defer cancel()
		if flag.Lookup("count").Value.String() == flag.Lookup("count").DefValue {
			count = 0
		}
	}

	if *outFlag != "" {
		if err := os.MkdirAll(*outFlag, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "error: cannot create output directory: %v\n", err)
			os.Exit(1)
		}
	}

	start := time.Now()
	var firstPub string
	onMatch := func(index int, key generatedKey) error {
		if index == 1 {
			firstPub = base64.StdEncoding.EncodeToString(key.rdata.PublicKey)
		}
		if *outFlag != "" {
			return writeKeyDir(*outFlag, index, key)
		}
		return nil
	}

	tag, matched, attempts, err := generateCollidingKeys(
		ctx, algo, keyFlags, *tagFlag, count, *workersFlag, onMatch,
	)
	elapsed := time.Since(start)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	rate := float64(attempts) / elapsed.Seconds()
	fmt.Printf("Generated %d colliding DNSKEY(s) with KeyTag=%d (algo=%s, flags=%d, workers=%d)\n",
		matched, tag, *algoFlag, keyFlags, *workersFlag)
	fmt.Printf("Attempts: %d in %s (%.0f keys/s)\n", attempts, elapsed.Round(time.Millisecond), rate)
	if *outFlag != "" {
		fmt.Printf("Saved key pairs to: %s\n", *outFlag)
		if firstPub != "" {
			fmt.Printf("First DNSKEY (base64): %s\n", firstPub)
		}
	}
}
