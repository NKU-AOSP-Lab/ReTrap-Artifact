// dnssec_test.go defines unit tests for dnssec.go

package xperi

import (
	"encoding/base64"
	"encoding/hex"
	"net"
	"testing"

	"retrap/xdns"
)

func TestMyTest(t *testing.T) {
	nsrdata := xdns.DNSRDATANS{
		NSDNAME: "ns.test.",
	}
	t.Logf("NSRR: %s", nsrdata.Encode())

}

func TestGenerateKSKDS(t *testing.T) {
	kskPublic := ParseKeyBase64("MzJsFTtAo0j8qGpDIhEMnK4ImTyYwMwDPU5gt/FaXd6TOw6AvZDAj2hlhZvaxMXV6xCw1MU5iPv5ZQrb3NDLUU+TW07imJ5GD9YKi0Qiiypo+zhtL4aGaOG+870yHwuY")
	ksk := xdns.DNSRDATADNSKEY{
		Flags:     xdns.DNSKEYFlagSecureEntryPoint,
		Protocol:  3,
		Algorithm: xdns.DNSSECAlgorithmECDSAP384SHA384,
		PublicKey: kskPublic,
	}
	ds := GenerateRDATADS("test.", ksk, xdns.DNSSECDigestTypeSHA384)
	if len(ds.Digest) != 48 {
		t.Fatalf("expected 48-byte SHA-384 DS digest, got %d bytes", len(ds.Digest))
	}
	t.Logf("DS: %s\n, Digest: %s\n", ds.String(), hex.EncodeToString(ds.Digest))
}

// // TestGenerateCollidedDNSKEY tests GenerateCollidedDNSKEY function
// func TestGenerateCollidedDNSKEY(t *testing.T) {
// 	for i := 0; i < 200; i++ {
// 		key1, _ := GenerateRDATADNSKEY(xdns.DNSSECAlgorithmECDSAP384SHA384, xdns.DNSKEYFlagZoneKey)
// 		key2 := GenerateCollidedDNSKEY(key1)
// 		if CalculateKeyTag(key1) != CalculateKeyTag(key2) {
// 			t.Errorf("Key Tag not match: %d != %d", CalculateKeyTag(key1), CalculateKeyTag(key2))
// 		}
// 	}
// }

// TestGenerateRDATADNSKEY tests GenerateRDATADNSKEY function
func TestGenerateRDATADNSKEY(t *testing.T) {
	pubKey, privKey := GenerateRDATADNSKEY(xdns.DNSSECAlgorithmED25519, xdns.DNSKEYFlagSecureEntryPoint)
	t.Logf("Public Key: %s", base64.StdEncoding.EncodeToString(pubKey.PublicKey))
	t.Logf("Private Key: %s", base64.StdEncoding.EncodeToString(privKey))
}

// TestGenenrateDNSKEYWithTag tests GenerateDNSKEYWithTag function
func TestGenenrateDNSKEYWithTag(t *testing.T) {
	ksk, _ := GenerateRDATADNSKEY(xdns.DNSSECAlgorithmECDSAP384SHA384, xdns.DNSKEYFlagZoneKey)
	keytag := CalculateKeyTag(ksk)
	key := GenerateDNSKEYWithTag(ksk, 1)
	if keytag != CalculateKeyTag(key)+1 {
		t.Errorf("Key Tag not match: %d != %d", keytag, CalculateKeyTag(key)+1)
	}
}

// TestGenerateRandomRRSIG tests GenerateRandomRRSIG function
func TestGenerateRandomRRSIG(t *testing.T) {
	rrSet := []xdns.DNSResourceRecord{
		{
			Name:  "example.com.",
			Type:  xdns.DNSRRTypeA,
			Class: xdns.DNSClassIN,
			TTL:   7200,
			RData: &xdns.DNSRDATAA{
				Address: net.IPv4(10, 10, 3, 3),
			},
		},
	}
	rrsig := GenerateRandomRDATARRSIG(rrSet, xdns.DNSSECAlgorithmRSASHA256,
		7200, 3600, 12345, "example.com.")

	t.Logf("RRSIG: %s", rrsig.String())
}

// TestGenerateDNSKEY tests GenerateRDATADNSKEY function
func TestGenerateDNSKEY(t *testing.T) {
	pubKey, _ := GenerateRDATADNSKEY(xdns.DNSSECAlgorithmRSASHA256, xdns.DNSKEYFlagZoneKey)
	if pubKey.Flags != xdns.DNSKEYFlagZoneKey {
		t.Errorf("Flag not match")
	}
	if pubKey.Protocol != 3 {
		t.Errorf("Protocol not match")
	}
	if pubKey.Algorithm != xdns.DNSSECAlgorithmRSASHA256 {
		t.Errorf("Algorithm not match")
	}
	t.Logf("Public Key: %s", pubKey.String())
}

// TestCalculateKeyTag tests key tag calculation
func TestCalculateKeyTag(t *testing.T) {
	key := xdns.DNSRDATADNSKEY{
		Flags:     256,
		Protocol:  3,
		Algorithm: 13,
		PublicKey: []byte{
			0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xc7, 0x7f, 0x6d, 0x0b, 0x7b, 0x4e, 0x6d,
			0x4f, 0x6c, 0x1c, 0x1c, 0x4d, 0x7c, 0x1a, 0x3b, 0x3d, 0x6e, 0x7e, 0x1c, 0x5c, 0x4c, 0x0e, 0x4d,
		},
	}
	keyTag := CalculateKeyTag(key)
	t.Logf("Key Tag: %d", keyTag)
}

// TestGenerateRRSIG tests RRSIG record generation
func TestGenerateRRSIG(t *testing.T) {
	rrSet := []xdns.DNSResourceRecord{
		{
			Name:  "example.com.",
			Type:  xdns.DNSRRTypeA,
			Class: xdns.DNSClassIN,
			TTL:   7200,
			RData: &xdns.DNSRDATAA{
				Address: net.ParseIP("10.10.3.3"),
			},
		},
	}
	pubKey, privKey := GenerateRDATADNSKEY(xdns.DNSSECAlgorithmRSASHA256, xdns.DNSKEYFlagZoneKey)
	rrsig := GenerateRDATARRSIG(
		rrSet,
		xdns.DNSSECAlgorithmRSASHA256,
		7200,
		3600,
		int(CalculateKeyTag(pubKey)),
		"example.com.",
		privKey,
	)
	t.Logf("RRSIG: %s", rrsig.String())
}

// TestGenerateDS tests DS record generation
func TestGenerateDS(t *testing.T) {
	pubKey, _ := GenerateRDATADNSKEY(xdns.DNSSECAlgorithmRSASHA256, xdns.DNSKEYFlagZoneKey)
	ds := GenerateRDATADS("test", pubKey, xdns.DNSSECDigestTypeSHA1)
	t.Logf("DS: %s", ds.String())
}

// Example: Flag: SEP, KeyTag: 30130, Algo: ECDSAP384SHA384
var testedKeyBase64 = "MzJsFTtAo0j8qGpDIhEMnK4ImTyYwMwDPU5gt/FaXd6TOw6AvZDAj2hlhZvaxMXV6xCw1MU5iPv5ZQrb3NDLUU+TW07imJ5GD9YKi0Qiiypo+zhtL4aGaOG+870yHwuY"

// TestParseKeyBase64 tests parsing of Base64 encoded key
func TestParseKeyBase64(t *testing.T) {
	key := ParseKeyBase64(testedKeyBase64)
	t.Logf("Key Length:%d, Key: %v", len(key), key)
}

// TestCalculateKeyTagFromBase64 tests key tag calculation from Base64 encoded key
func TestCalculateKeyTagFromBase64(t *testing.T) {
	key := ParseKeyBase64(testedKeyBase64)
	kRDATA := xdns.DNSRDATADNSKEY{
		Flags:     xdns.DNSKEYFlagSecureEntryPoint,
		Protocol:  xdns.DNSKEYProtocolValue,
		Algorithm: xdns.DNSSECAlgorithmECDSAP384SHA384,
		PublicKey: key,
	}
	keyTag := CalculateKeyTag(kRDATA)
	if keyTag != 30130 {
		t.Errorf("Key Tag not match")
	}
}
