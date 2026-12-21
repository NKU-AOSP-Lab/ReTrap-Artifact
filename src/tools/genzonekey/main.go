// Command genzonekey generates the key pairs of one of the artifact's signed
// zones and prints their KeyTags and the DS record of the KSK.
//
// It is used for the signed root zone (which gives a resolver that cannot be
// configured with a trust anchor below the root, Technitium, a trust path to
// the `test` zone) and for the signed `benign` zone that the benign authority
// serves. The keys are ordinary ECDSA P-384 keys and are not secret.
//
// Usage: go run ./tools/genzonekey -out benign/keys_root
//
//	go run ./tools/genzonekey -zone benign -out benign/keys
package main

import (
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"retrap/xdns"
	"retrap/xperi"
)

func main() {
	out := flag.String("out", "benign/keys_root", "output directory")
	zone := flag.String("zone", ".", "owner name of the zone the keys sign (for the DS record)")
	flag.Parse()

	for _, name := range []string{"ksk", "zsk"} {
		flags := xdns.DNSKEYFlagZoneKey
		if name == "ksk" {
			flags = xdns.DNSKEYFlagSecureEntryPoint
		}
		rdata, priv := xperi.GenerateRDATADNSKEY(xdns.DNSSECAlgorithmECDSAP384SHA384, flags)
		dir := filepath.Join(*out, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			panic(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "private_key"), priv, 0o600); err != nil {
			panic(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "public_key"), rdata.PublicKey, 0o644); err != nil {
			panic(err)
		}
		tag := xperi.CalculateKeyTag(rdata)
		ds := xperi.GenerateRDATADS(*zone, rdata, xdns.DNSSECDigestTypeSHA256)
		fmt.Printf("%s zone=%s keytag=%d algorithm=%d digesttype=%d digest=%s publickey=%s\n",
			name, *zone, tag, rdata.Algorithm, ds.DigestType,
			hex.EncodeToString(ds.Digest), base64.StdEncoding.EncodeToString(rdata.PublicKey))
	}
}
