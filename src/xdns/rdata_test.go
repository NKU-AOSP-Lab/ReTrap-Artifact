// rdata_test.go is used to test the DNS resource record RDATA implemented in rdata.go.

package xdns

import (
	"bytes"
	"net"
	"testing"
)

// The A record RDATA object to be tested.
var testedDNSRDATAA = DNSRDATAA{
	Address: net.ParseIP("10.10.0.3"),
}

// The expected encoded result of the A record RDATA to be tested.
var testedDNSRDATAAEncoded = []byte{10, 10, 0, 3}

// TestDNSRDATAASize tests the Size method of the A record RDATA.
func TestDNSRDATAASize(t *testing.T) {
	size := testedDNSRDATAA.Size()
	if size != 4 {
		t.Errorf("function Size() = %d, want 4", size)
	}
}

// Test the String method of the A record RDATA.
func TestDNSRDATAAString(t *testing.T) {
	t.Logf("A RDATA String():\n%s", testedDNSRDATAA.String())
}

// Test the Encode method of the A record RDATA.
func TestDNSRDATAAEncode(t *testing.T) {
	encodedDNSRDATAA := testedDNSRDATAA.Encode()
	if !bytes.Equal(encodedDNSRDATAA, testedDNSRDATAAEncoded) {
		t.Errorf("function Encode() failed:\ngot:\n%v\nexpected:\n%v",
			encodedDNSRDATAA, testedDNSRDATAAEncoded)
	}
}

// Test the EncodeToBuffer method of the A record RDATA.
func TestDNSRDATAAEncodeToBuffer(t *testing.T) {
	// Normal case
	buffer := make([]byte, 4)
	_, err := testedDNSRDATAA.EncodeToBuffer(buffer)
	if err != nil {
		t.Errorf("function EncodeToBuffer() failed:\n%s", err)
	}
	if !bytes.Equal(buffer, testedDNSRDATAAEncoded) {
		t.Errorf("function EncodeToBuffer() failed:\ngot:\n%v\nexpected:\n%v",
			buffer, testedDNSRDATAAEncoded)
	}

	// Buffer length is insufficient
	buffer = make([]byte, 1)
	_, err = testedDNSRDATAA.EncodeToBuffer(buffer)
	if err == nil {
		t.Errorf("function EncodeToBuffer() failed:\n%s", "expected an error but got nil")
	}
}

// Test the DecodeFromBuffer method of the A record RDATA.
func TestDNSRDATAADecodeFromBuffer(t *testing.T) {
	// Normal case
	decodedDNSRDATAA := DNSRDATAA{}
	offset, err := decodedDNSRDATAA.DecodeFromBuffer(testedDNSRDATAAEncoded, 0, 0)
	if err != nil {
		t.Errorf("function DecodeFromBuffer() failed:\n%s", err)
	}
	if offset != 4 {
		t.Errorf("function DecodeFromBuffer() failed:\ngot:%d\nexpected: %d", offset, 4)
	}
	if !decodedDNSRDATAA.Address.Equal(testedDNSRDATAA.Address) {
		t.Errorf("function DecodeFromBuffer() failed:\ngot:\n%v\nexpected:\n%v",
			decodedDNSRDATAA.Address, testedDNSRDATAA.Address)
	}

	// Buffer length is insufficient
	decodedDNSRDATAA = DNSRDATAA{}
	_, err = decodedDNSRDATAA.DecodeFromBuffer(testedDNSRDATAAEncoded, 1, 0)
	if err == nil {
		t.Errorf("function DecodeFromBuffer() failed:\n%s", "expected an error but got nil")
	}
}

// The NS RDATA object to be tested.
var testedDNSRDATANS = DNSRDATANS{
	NSDNAME: "ns.example.com",
}

// The expected encoded result of the NS RDATA.
var testedDNSRDATANSEncoded = []byte{
	0x02, 'n', 's',
	0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
	0x03, 'c', 'o', 'm',
	0x00,
}

// Test the Size method of the NS RDATA
func TestDNSRDATANSSize(t *testing.T) {
	size := testedDNSRDATANS.Size()
	expectedSize := len(testedDNSRDATANSEncoded)
	if size != expectedSize {
		t.Errorf("function DNSRDATANSSize() failed:\ngot:%d\nexpected: %d",
			size, expectedSize)
	}
}

// Test the String method of the NS RDATA
func TestDNSRDATANSString(t *testing.T) {
	t.Logf("NS RDATA String():\n%s", testedDNSRDATANS.String())
}

// Test the Encode method of the NS RDATA
func TestDNSRDATANSEncode(t *testing.T) {
	encodedDNSRDATANS := testedDNSRDATANS.Encode()
	if !bytes.Equal(encodedDNSRDATANS, testedDNSRDATANSEncoded) {
		t.Errorf("function DNSRDATANSEncode() failed:\ngot:\n%v\nexpected:\n%v",
			encodedDNSRDATANS, testedDNSRDATANSEncoded)
	}
}

// Test the EncodeToBuffer method of the NS RDATA
func TestDNSRDATANSEncodeToBuffer(t *testing.T) {
	// Normal case
	buffer := make([]byte, len(testedDNSRDATANSEncoded))
	_, err := testedDNSRDATANS.EncodeToBuffer(buffer)
	if err != nil {
		t.Errorf("function DNSRDATANSEncodeToBuffer() failed:\n%s", err)
	}
	if !bytes.Equal(buffer, testedDNSRDATANSEncoded) {
		t.Errorf("function DNSRDATANSEncodeToBuffer() failed:\ngot:\n%v\nexpected:\n%v",
			buffer, testedDNSRDATANSEncoded)
	}

	// Buffer length is insufficient
	buffer = make([]byte, 1)
	_, err = testedDNSRDATANS.EncodeToBuffer(buffer)
	if err == nil {
		t.Errorf("function DNSRDATANSEncodeToBuffer() failed: expected an error but got nil")
	}
}

// Test the DecodeFromBuffer method of the NS RDATA
func TestDNSRDATANSDecodeFromBuffer(t *testing.T) {
	// Normal case
	decodedDNSRDATANS := DNSRDATANS{}
	offset, err := decodedDNSRDATANS.DecodeFromBuffer(testedDNSRDATANSEncoded, 0, 0)
	if err != nil {
		t.Errorf("function DNSRDATANSDecodeFromBuffer() failed:\n%s", err)
	}
	if offset != len(testedDNSRDATANSEncoded) {
		t.Errorf("function DNSRDATANSDecodeFromBuffer() failed:\ngot:%d\nexpected: %d",
			offset, len(testedDNSRDATANSEncoded))
	}
	if decodedDNSRDATANS != testedDNSRDATANS {
		t.Errorf("function DNSRDATANSDecodeFromBuffer() failed:\ngot:\n%v\nexpected:\n%v",
			decodedDNSRDATANS, testedDNSRDATANS)
	}

	// Buffer length is insufficient
	decodedDNSRDATANS = DNSRDATANS{}
	_, err = decodedDNSRDATANS.DecodeFromBuffer(testedDNSRDATANSEncoded, 1, 0)
	if err == nil {
		t.Error("function DNSRDATANSDecodeFromBuffer() failed: expected an error but got nil")
	}
}

// The CNAME record RDATA object to be tested.
var testedDNSRDATACNAME = DNSRDATACNAME{
	CNAME: "www.example.com",
}

// The expected encoded result of the CNAME record RDATA to be tested.
var testedDNSRDATACNAMEEncoded = []byte{
	0x03, 'w', 'w', 'w',
	0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
	0x03, 'c', 'o', 'm',
	0x00,
}

// Test the Size method of the CNAME RDATA
func TestDNSRDATACNAMESize(t *testing.T) {
	size := testedDNSRDATACNAME.Size()
	expectedSize := len(testedDNSRDATACNAMEEncoded)
	if size != expectedSize {
		t.Errorf("function DNSRDATACNAMESize() failed:\ngot:%d\nexpected: %d",
			size, expectedSize)
	}
}

// Test the String method of the CNAME RDATA
func TestDNSRDATACNAMEString(t *testing.T) {
	t.Logf("CNAME RDATA String():\n%s", testedDNSRDATACNAME.String())
}

// Test the EncodeToBuffer method of the CNAME RDATA
func TestDNSRDATACNAMEEncodeToBuffer(t *testing.T) {
	// Normal case
	buffer := make([]byte, len(testedDNSRDATACNAMEEncoded))
	_, err := testedDNSRDATACNAME.EncodeToBuffer(buffer)
	if err != nil {
		t.Errorf("function DNSRDATACNAMEEncodeToBuffer() failed:\n%s", err)
	}
	if !bytes.Equal(buffer, testedDNSRDATACNAMEEncoded) {
		t.Errorf("function DNSRDATACNAMEEncodeToBuffer() failed:\ngot:\n%v\nexpected:\n%v",
			buffer, testedDNSRDATACNAMEEncoded)
	}

	// Buffer length is insufficient
	buffer = make([]byte, 1)
	_, err = testedDNSRDATACNAME.EncodeToBuffer(buffer)
	if err == nil {
		t.Error("function DNSRDATACNAMEEncodeToBuffer() failed: expected an error but got nil")
	}
}

// Test the DecodeFromBuffer method of the CNAME RDATA
func TestDNSRDATACNAMEDecodeFromBuffer(t *testing.T) {
	// Normal case
	decodedDNSRDATACNAME := DNSRDATACNAME{}
	offset, err := decodedDNSRDATACNAME.DecodeFromBuffer(testedDNSRDATACNAMEEncoded, 0, 0)
	if err != nil {
		t.Errorf("function DNSRDATACNAMEDecodeFromBuffer() failed:\n%s", err)
	}
	if offset != len(testedDNSRDATACNAMEEncoded) {
		t.Errorf("function DNSRDATACNAMEDecodeFromBuffer() failed:\ngot:%d\nexpected: %d",
			offset, len(testedDNSRDATACNAMEEncoded))
	}
	if decodedDNSRDATACNAME != testedDNSRDATACNAME {
		t.Errorf("function DNSRDATACNAMEDecodeFromBuffer() failed:\ngot:\n%v\nexpected:\n%v",
			decodedDNSRDATACNAME, testedDNSRDATACNAME)
	}

	// Buffer length is insufficient
	decodedDNSRDATACNAME = DNSRDATACNAME{}
	_, err = decodedDNSRDATACNAME.DecodeFromBuffer(testedDNSRDATACNAMEEncoded, 1, 0)
	if err == nil {
		t.Error("function DNSRDATACNAMEDecodeFromBuffer() failed: expected an error but got nil")
	}
}

// The TXT record RDATA object to be tested.
var testedDNSRDATATXT = DNSRDATATXT{
	TXT: "TXT",
}
var testedDNSRDATATXTEncoded = []byte{
	0x03, 'T', 'X', 'T',
}

// Test the Size method of the TXT RDATA
func TestDNSRDATATXTSize(t *testing.T) {
	size := testedDNSRDATATXT.Size()
	expectedSize := len(testedDNSRDATATXTEncoded)
	if size != expectedSize {
		t.Errorf("function DNSRDATATXTSize() failed:\ngot:%d\nexpected: %d",
			size, expectedSize)
	}
}

// Test the String method of the TXT RDATA
func TestDNSRDATATXTString(t *testing.T) {
	t.Logf("TXT RDATA String():\n%s", testedDNSRDATATXT.String())
}

// Test the Encode method of the TXT RDATA
func TestDNSRDATATXTEncode(t *testing.T) {
	encodedDNSRDATATXT := testedDNSRDATATXT.Encode()
	if !bytes.Equal(encodedDNSRDATATXT, testedDNSRDATATXTEncoded) {
		t.Errorf("function DNSRDATATXTEncode() failed:\ngot:\n%v\nexpected:\n%v",
			encodedDNSRDATATXT, testedDNSRDATATXTEncoded)
	}
}

// Test the EncodeToBuffer method of the TXT RDATA
func TestDNSRDATATXTEncodeToBuffer(t *testing.T) {
	// Normal case
	buffer := make([]byte, len(testedDNSRDATATXTEncoded))
	_, err := testedDNSRDATATXT.EncodeToBuffer(buffer)
	if err != nil {
		t.Errorf("function DNSRDATATXTEncodeToBuffer() failed:\n%s", err)
	}
	if !bytes.Equal(buffer, testedDNSRDATATXTEncoded) {
		t.Errorf("function DNSRDATATXTEncodeToBuffer() failed:\ngot:\n%v\nexpected:\n%v",
			buffer, testedDNSRDATATXTEncoded)
	}

	// Buffer length is insufficient
	buffer = make([]byte, 1)
	_, err = testedDNSRDATATXT.EncodeToBuffer(buffer)
	if err == nil {
		t.Error("function DNSRDATATXTEncodeToBuffer() failed: expected an error but got nil")
	}
}

// Test RRSIG RDATA

// The RRSIG record RDATA object to be tested.
var testedDNSRDATARRSIG = DNSRDATARRSIG{
	TypeCovered: 1,
	Algorithm:   DNSSECAlgorithmRSASHA256,
	Labels:      3,
	OriginalTTL: 0x12345678,
	Expiration:  0x5f5e0d00,
	Inception:   0x5f5e0d00,
	KeyTag:      0x5f5e,
	SignerName:  "example.com",
	Signature:   []byte{0x01, 0x02, 0x03, 0x04},
}

// The expected encoded result of the RRSIG record RDATA to be tested.
var testedDNSRDATARRSIGEncoded = []byte{
	0x00, 0x01,
	0x08, 0x03,
	0x12, 0x34, 0x56, 0x78,
	0x5f, 0x5e, 0x0d, 0x00,
	0x5f, 0x5e, 0x0d, 0x00,
	0x5f, 0x5e,
	0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
	0x03, 'c', 'o', 'm',
	0x00,
	0x01, 0x02, 0x03, 0x04,
}

// Test the Size method of the RRSIG RDATA
func TestDNSRDATARRSIGSize(t *testing.T) {
	size := testedDNSRDATARRSIG.Size()
	expectedSize := len(testedDNSRDATARRSIGEncoded)
	if size != expectedSize {
		t.Errorf("function DNSRDATARRSIGSize() failed:\ngot:%d\nexpected: %d",
			size, expectedSize)
	}
}

// Test the String method of the RRSIG RDATA
func TestDNSRDATARRSIGString(t *testing.T) {
	t.Logf("RRSIG RDATA String():\n%s", testedDNSRDATARRSIG.String())
}

// Test the Encode method of the RRSIG RDATA
func TestDNSRDATARRSIGEncode(t *testing.T) {
	encodedDNSRDATARRSIG := testedDNSRDATARRSIG.Encode()
	if !bytes.Equal(encodedDNSRDATARRSIG, testedDNSRDATARRSIGEncoded) {
		t.Errorf("function DNSRDATARRSIGEncode() failed:\ngot:\n%v\nexpected:\n%v",
			encodedDNSRDATARRSIG, testedDNSRDATARRSIGEncoded)
	}
}

// Test the EncodeToBuffer method of the RRSIG RDATA
func TestDNSRDATARRSIGEncodeToBuffer(t *testing.T) {
	// Normal case
	buffer := make([]byte, len(testedDNSRDATARRSIGEncoded))
	_, err := testedDNSRDATARRSIG.EncodeToBuffer(buffer)
	if err != nil {
		t.Errorf("function DNSRDATARRSIGEncodeToBuffer() failed:\n%s", err)
	}
	if !bytes.Equal(buffer, testedDNSRDATARRSIGEncoded) {
		t.Errorf("function DNSRDATARRSIGEncodeToBuffer() failed:\ngot:\n%v\nexpected:\n%v",
			buffer, testedDNSRDATARRSIGEncoded)
	}

	// Buffer length is insufficient
	buffer = make([]byte, 1)
	_, err = testedDNSRDATARRSIG.EncodeToBuffer(buffer)
	if err == nil {
		t.Error("function DNSRDATARRSIGEncodeToBuffer() failed: expected an error but got nil")
	}
}

// Test the DecodeFromBuffer method of the RRSIG RDATA
func TestDNSRDATARRSIGDecodeFromBuffer(t *testing.T) {
	// Normal case
	decodedDNSRDATARRSIG := DNSRDATARRSIG{}
	offset, err := decodedDNSRDATARRSIG.DecodeFromBuffer(testedDNSRDATARRSIGEncoded, 0, len(testedDNSRDATARRSIGEncoded))
	if err != nil {
		t.Errorf("function DNSRDATARRSIGDecodeFromBuffer() failed:\n%s", err)
	}
	if offset != len(testedDNSRDATARRSIGEncoded) {
		t.Errorf("function DNSRDATARRSIGDecodeFromBuffer() failed:\ngot:%d\nexpected: %d",
			offset, len(testedDNSRDATARRSIGEncoded))
	}
	if !decodedDNSRDATARRSIG.Equal(&testedDNSRDATARRSIG) {
		t.Errorf("function DNSRDATARRSIGDecodeFromBuffer() failed:\ngot:\n%v\nexpected:\n%v",
			decodedDNSRDATARRSIG.String(), testedDNSRDATARRSIG.String())
	}

	// Buffer length is insufficient
	decodedDNSRDATARRSIG = DNSRDATARRSIG{}
	_, err = decodedDNSRDATARRSIG.DecodeFromBuffer(testedDNSRDATARRSIGEncoded, 1, 0)
	if err == nil {
		t.Error("function DNSRDATARRSIGDecodeFromBuffer() failed: expected an error but got nil")
	}
}

// Test DNSKEY RDATA

// The DNSKEY record RDATA object to be tested.
var testedDNSRDATADNSKEY = DNSRDATADNSKEY{
	Flags:     DNSKEYFlagZoneKey,
	Protocol:  DNSKEYProtocolValue,
	Algorithm: DNSSECAlgorithmRSASHA256,
	PublicKey: []byte{0x01, 0x02, 0x03, 0x04},
}

// The expected encoded result of the DNSKEY record RDATA to be tested.
var testedDNSRDATADNSKEYEncoded = []byte{
	0x01, 0x00,
	0x03,
	0x08,
	0x01, 0x02, 0x03, 0x04,
}

// Test the Size method of the DNSKEY RDATA
func TestDNSRDATADNSKEYSize(t *testing.T) {
	size := testedDNSRDATADNSKEY.Size()
	expectedSize := len(testedDNSRDATADNSKEYEncoded)
	if size != expectedSize {
		t.Errorf("function DNSRDATADNSKEYSize() failed:\ngot:%d\nexpected: %d",
			size, expectedSize)
	}
}

// Test the String method of the DNSKEY RDATA
func TestDNSRDATADNSKEYString(t *testing.T) {
	t.Logf("DNSKEY RDATA String():\n%s", testedDNSRDATADNSKEY.String())
}

// Test the Encode method of the DNSKEY RDATA
func TestDNSRDATADNSKEYEncode(t *testing.T) {
	encodedDNSRDATADNSKEY := testedDNSRDATADNSKEY.Encode()
	if !bytes.Equal(encodedDNSRDATADNSKEY, testedDNSRDATADNSKEYEncoded) {
		t.Errorf("function DNSRDATADNSKEYEncode() failed:\ngot:\n%v\nexpected:\n%v",
			encodedDNSRDATADNSKEY, testedDNSRDATADNSKEYEncoded)
	}
}

// Test the EncodeToBuffer method of the DNSKEY RDATA
func TestDNSRDATADNSKEYEncodeToBuffer(t *testing.T) {
	// Normal case
	buffer := make([]byte, len(testedDNSRDATADNSKEYEncoded))
	_, err := testedDNSRDATADNSKEY.EncodeToBuffer(buffer)
	if err != nil {
		t.Errorf("function DNSRDATADNSKEYEncodeToBuffer() failed:\n%s", err)
	}
	if !bytes.Equal(buffer, testedDNSRDATADNSKEYEncoded) {
		t.Errorf("function DNSRDATADNSKEYEncodeToBuffer() failed:\ngot:\n%v\nexpected:\n%v",
			buffer, testedDNSRDATADNSKEYEncoded)
	}

	// Buffer length is insufficient
	buffer = make([]byte, 1)
	_, err = testedDNSRDATADNSKEY.EncodeToBuffer(buffer)
	if err == nil {
		t.Error("function DNSRDATADNSKEYEncodeToBuffer() failed: expected an error but got nil")
	}
}

// Test the DecodeFromBuffer method of the DNSKEY RDATA
func TestDNSRDATADNSKEYDecodeFromBuffer(t *testing.T) {
	// Normal case
	decodedDNSRDATADNSKEY := DNSRDATADNSKEY{}
	offset, err := decodedDNSRDATADNSKEY.DecodeFromBuffer(testedDNSRDATADNSKEYEncoded, 0, len(testedDNSRDATADNSKEYEncoded))
	if err != nil {
		t.Errorf("function DNSRDATADNSKEYDecodeFromBuffer() failed:\n%s", err)
	}
	if offset != len(testedDNSRDATADNSKEYEncoded) {
		t.Errorf("function DNSRDATADNSKEYDecodeFromBuffer() failed:\ngot:%d\nexpected: %d",
			offset, len(testedDNSRDATADNSKEYEncoded))
	}
	if !decodedDNSRDATADNSKEY.Equal(&testedDNSRDATADNSKEY) {
		t.Errorf("function DNSRDATADNSKEYDecodeFromBuffer() failed:\ngot:\n%v\nexpected:\n%v",
			decodedDNSRDATADNSKEY.String(), testedDNSRDATADNSKEY.String())
	}

	// Buffer length is insufficient
	decodedDNSRDATADNSKEY = DNSRDATADNSKEY{}
	_, err = decodedDNSRDATADNSKEY.DecodeFromBuffer(testedDNSRDATADNSKEYEncoded, 1, 0)
	if err == nil {
		t.Error("function DNSRDATADNSKEYDecodeFromBuffer() failed: expected an error but got nil")
	}
}

// Test NSEC RDATA
// The NSEC record RDATA object to be tested.
var testedDNSRDATANSEC = DNSRDATANSEC{
	NextDomainName: "example.com",
	TypeBitMaps:    []DNSType{DNSRRTypeA, DNSRRTypeNS, DNSRRTypeCNAME},
}

// The expected encoded result of the NSEC record RDATA to be tested.
var testedDNSRDATANSECEncoded = []byte{
	0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
	0x03, 'c', 'o', 'm',
	0x00,
	0x00, 0x01, 0x64,
}

// Test the Size method of the NSEC RDATA
func TestDNSRDATANSECSize(t *testing.T) {
	size := testedDNSRDATANSEC.Size()
	expectedSize := len(testedDNSRDATANSECEncoded)
	if size != expectedSize {
		t.Errorf("function DNSRDATANSECSize() failed:\ngot:%d\nexpected: %d",
			size, expectedSize)
	}
}

// Test the String method of the NSEC RDATA
func TestDNSRDATANSECString(t *testing.T) {
	t.Logf("NSEC RDATA String():\n%s", testedDNSRDATANSEC.String())
}

// Test the Encode method of the NSEC RDATA
func TestDNSRDATANSECEncode(t *testing.T) {
	encodedDNSRDATANSEC := testedDNSRDATANSEC.Encode()
	if !bytes.Equal(encodedDNSRDATANSEC, testedDNSRDATANSECEncoded) {
		t.Errorf("function DNSRDATANSECEncode() failed:\ngot:\n%v\nexpected:\n%v",
			encodedDNSRDATANSEC, testedDNSRDATANSECEncoded)
	}
}

// Test the EncodeToBuffer method of the NSEC RDATA
func TestDNSRDATANSECEncodeToBuffer(t *testing.T) {
	// Normal case
	buffer := make([]byte, len(testedDNSRDATANSECEncoded))
	_, err := testedDNSRDATANSEC.EncodeToBuffer(buffer)
	if err != nil {
		t.Errorf("function DNSRDATANSECEncodeToBuffer() failed:\n%s", err)
	}
	if !bytes.Equal(buffer, testedDNSRDATANSECEncoded) {
		t.Errorf("function DNSRDATANSECEncodeToBuffer() failed:\ngot:\n%v\nexpected:\n%v",
			buffer, testedDNSRDATANSECEncoded)
	}

	// Buffer length is insufficient
	buffer = make([]byte, 1)
	_, err = testedDNSRDATANSEC.EncodeToBuffer(buffer)
	if err == nil {
		t.Error("function DNSRDATANSECEncodeToBuffer() failed: expected an error but got nil")
	}
}

// Test the DecodeFromBuffer method of the NSEC RDATA
func TestDNSRDATANSECDecodeFromBuffer(t *testing.T) {
	// Normal case
	decodedDNSRDATANSEC := DNSRDATANSEC{}
	offset, err := decodedDNSRDATANSEC.DecodeFromBuffer(testedDNSRDATANSECEncoded, 0, len(testedDNSRDATANSECEncoded))
	if err != nil {
		t.Errorf("function DNSRDATANSECDecodeFromBuffer() failed:\n%s", err)
	}
	if offset != len(testedDNSRDATANSECEncoded) {
		t.Errorf("function DNSRDATANSECDecodeFromBuffer() failed:\ngot:%d\nexpected: %d",
			offset, len(testedDNSRDATANSECEncoded))
	}
	if !decodedDNSRDATANSEC.Equal(&testedDNSRDATANSEC) {
		t.Errorf("function DNSRDATANSECDecodeFromBuffer() failed:\ngot:\n%v\nexpected:\n%v",
			decodedDNSRDATANSEC.String(), testedDNSRDATANSEC.String())
	}

	// Buffer length is insufficient
	decodedDNSRDATANSEC = DNSRDATANSEC{}
	_, err = decodedDNSRDATANSEC.DecodeFromBuffer(testedDNSRDATANSECEncoded, 1, 0)
	if err == nil {
		t.Error("function DNSRDATANSECDecodeFromBuffer() failed: expected an error but got nil")
	}
}

// Test NSEC3 RDATA
var testedDNSRDATANSEC3 = DNSRDATANSEC3{
	HashAlgorithm:       DNSSECDigestTypeSHA1,
	Flags:               NSEC3FlagOptOut,
	Iterations:          12,
	SaltLength:          0,
	Salt:                "aabbccdd",
	NextHashedOwnerName: "example",
	TypeBitMaps:         []DNSType{DNSRRTypeA, DNSRRTypeRRSIG},
}

// 1 1
// 0 12
// 8
// 97 97 98 98 99 99 100 100
// 20
// 99 82 96 22 213
// 115 203 233 166 230
// 231 187 154 234 235
// 204 161 95 168 4
// 0 1 64
func TestDNSRDATANSEC3(t *testing.T) {
	encodedDNSRDATANSEC3 := testedDNSRDATANSEC3.Encode()
	decodedDNSRDATANSEC3 := DNSRDATANSEC3{}
	offset, err := decodedDNSRDATANSEC3.DecodeFromBuffer(encodedDNSRDATANSEC3, 0, len(encodedDNSRDATANSEC3))
	if err != nil {
		t.Fatalf("function DNSRDATANSEC3DecodeFromBuffer() failed:\n%s", err)
	}
	if offset != len(encodedDNSRDATANSEC3) {
		t.Errorf("function DNSRDATANSEC3DecodeFromBuffer() offset mismatch: got %d, expected %d",
			offset, len(encodedDNSRDATANSEC3))
	}
	if decodedDNSRDATANSEC3.HashAlgorithm != testedDNSRDATANSEC3.HashAlgorithm ||
		decodedDNSRDATANSEC3.Flags != testedDNSRDATANSEC3.Flags ||
		decodedDNSRDATANSEC3.Iterations != testedDNSRDATANSEC3.Iterations ||
		decodedDNSRDATANSEC3.Salt != testedDNSRDATANSEC3.Salt ||
		decodedDNSRDATANSEC3.HashLength != 20 ||
		decodedDNSRDATANSEC3.NextHashedOwnerName == "" ||
		len(decodedDNSRDATANSEC3.TypeBitMaps) != len(testedDNSRDATANSEC3.TypeBitMaps) {
		t.Errorf("function DNSRDATANSEC3DecodeFromBuffer() mismatch:\ngot:\n%s",
			decodedDNSRDATANSEC3.String())
	}
}

// Test DS RDATA

// The DS record RDATA object to be tested.
var testedDNSRDATADS = DNSRDATADS{
	KeyTag:     0x1234,
	Algorithm:  DNSSECAlgorithmRSASHA256,
	DigestType: 1,
	Digest:     []byte{0x01, 0x02, 0x03, 0x04},
}

// The expected encoded result of the DS record RDATA to be tested.
var testedDNSRDATADSEncoded = []byte{
	0x12, 0x34,
	0x08,
	0x01,
	0x01, 0x02, 0x03, 0x04,
}

// Test the Size method of the DS RDATA
func TestDNSRDATADSSize(t *testing.T) {
	size := testedDNSRDATADS.Size()
	expectedSize := len(testedDNSRDATADSEncoded)
	if size != expectedSize {
		t.Errorf("function DNSRDATADSSize() failed:\ngot:%d\nexpected: %d",
			size, expectedSize)
	}
}

// Test the String method of the DS RDATA
func TestDNSRDATADSString(t *testing.T) {
	t.Logf("DS RDATA String():\n%s", testedDNSRDATADS.String())
}

// Test the Encode method of the DS RDATA
func TestDNSRDATADSEncode(t *testing.T) {
	encodedDNSRDATADS := testedDNSRDATADS.Encode()
	if !bytes.Equal(encodedDNSRDATADS, testedDNSRDATADSEncoded) {
		t.Errorf("function DNSRDATADSEncode() failed:\ngot:\n%v\nexpected:\n%v",
			encodedDNSRDATADS, testedDNSRDATADSEncoded)
	}
}

// Test the EncodeToBuffer method of the DS RDATA
func TestDNSRDATADSEncodeToBuffer(t *testing.T) {
	// Normal case
	buffer := make([]byte, len(testedDNSRDATADSEncoded))
	_, err := testedDNSRDATADS.EncodeToBuffer(buffer)
	if err != nil {
		t.Errorf("function DNSRDATADSEncodeToBuffer() failed:\n%s", err)
	}
	if !bytes.Equal(buffer, testedDNSRDATADSEncoded) {
		t.Errorf("function DNSRDATADSEncodeToBuffer() failed:\ngot:\n%v\nexpected:\n%v",
			buffer, testedDNSRDATADSEncoded)
	}

	// Buffer length is insufficient
	buffer = make([]byte, 1)
	_, err = testedDNSRDATADS.EncodeToBuffer(buffer)
	if err == nil {
		t.Error("function DNSRDATADSEncodeToBuffer() failed: expected an error but got nil")
	}
}

// Test the DecodeFromBuffer method of the DS RDATA
func TestDNSRDATADSDecodeFromBuffer(t *testing.T) {
	// Normal case
	decodedDNSRDATADS := DNSRDATADS{}
	offset, err := decodedDNSRDATADS.DecodeFromBuffer(testedDNSRDATADSEncoded, 0, len(testedDNSRDATADSEncoded))
	if err != nil {
		t.Errorf("function DNSRDATADSDecodeFromBuffer() failed:\n%s", err)
	}
	if offset != len(testedDNSRDATADSEncoded) {
		t.Errorf("function DNSRDATADSDecodeFromBuffer() failed:\ngot:%d\nexpected: %d",
			offset, len(testedDNSRDATADSEncoded))
	}
	if decodedDNSRDATADS.Equal(&testedDNSRDATADS) {
		t.Errorf("function DNSRDATADSDecodeFromBuffer() failed:\ngot:\n%v\nexpected:\n%v",
			decodedDNSRDATADS.String(), testedDNSRDATADS.String())
	}

	// Buffer length is insufficient
	decodedDNSRDATADS = DNSRDATADS{}
	_, err = decodedDNSRDATADS.DecodeFromBuffer(testedDNSRDATADSEncoded, 1, 0)
	if err == nil {
		t.Error("function DNSRDATADSDecodeFromBuffer() failed: expected an error but got nil")
	}
}

// func TestDNSRDATAOPTEncode(t *testing.T) {
// 	opt := DNSRDATAOPT{
// 		OptionCode:   0,
// 		OptionLength: 4,
// 		OptionData:   []byte{0x00, 0x01, 0x02, 0x03},
// 	}
// 	encoded := opt.Encode()
// 	expected := []byte{
// 		0x00, 0x00, 0x00, 0x04,
// 		0x00, 0x01, 0x02, 0x03,
// 	}
// 	if !bytes.Equal(encoded, expected) {
// 		t.Errorf("function DNSRDATAOPT.Encode() failed:\ngot:\n%v\nexpected:\n%v",
// 			encoded, expected)
// 	}
// }

// func TestDNSRDATAOPTDecodeFromBuffer(t *testing.T) {
// 	encoded := []byte{
// 		0x00, 0x00, 0x00, 0x04,
// 		0x00, 0x01, 0x02, 0x03,
// 	}
// 	opt := DNSRDATAOPT{}
// 	_, err := opt.DecodeFromBuffer(encoded, 0, len(encoded))
// 	if err != nil {
// 		t.Errorf("function DNSRDATAOPT.DecodeFromBuffer() failed:\n%s", err)
// 	}
// 	if opt.OptionCode != 0 || opt.OptionLength != 4 || !bytes.Equal(opt.OptionData, []byte{0x00, 0x01, 0x02, 0x03}) {
// 		t.Errorf("function DNSRDATAOPT.DecodeFromBuffer() failed:\ngot:\n%v\nexpected:\n%v",
// 			opt, DNSRDATAOPT{
// 				OptionCode:   0,
// 				OptionLength: 4,
// 				OptionData:   []byte{0x00, 0x01, 0x02, 0x03},
// 			})
// 	}
// }
