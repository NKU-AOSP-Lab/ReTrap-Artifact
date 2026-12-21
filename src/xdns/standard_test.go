// standard_test.go

package xdns

import (
	"bytes"
	"net"
	"testing"
)

// Test domain: www.example.com
var testedDomainName = "www.example.com"     // Relative domain name
var testedAbsDomainName = "www.example.com." // Absolute domain name

// Encoded result for www.example.com.
// 3, www, 7, example, 3, com, 0
var expectedEncodedName = []byte{
	0x03, 0x77, 0x77, 0x77,
	0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
	0x03, 0x63, 0x6f, 0x6d,
	0x00,
}

// Test GetDomainNameWireLen function
func TestGetDomainNameWireLen(t *testing.T) {
	// Test relative domain name
	nameLength := GetDomainNameWireLen(&testedDomainName)
	expectedLength := len(expectedEncodedName)
	if nameLength != expectedLength {
		t.Errorf("GetDomainNameWireLen() failed: got %d, expected %d", nameLength, expectedLength)
	}

	// Test absolute domain name
	nameLength = GetDomainNameWireLen(&testedAbsDomainName)
	if nameLength != expectedLength {
		t.Errorf("GetDomainNameWireLen() failed: got %d, expected %d", nameLength, expectedLength)
	}
}

// Test EncodeDomainName function
func TestEncodeDomainName(t *testing.T) {
	// Test relative domain name
	encodedName := EncodeDomainName(&testedDomainName)
	if !bytes.Equal(encodedName, expectedEncodedName) {
		t.Errorf("EncodeDomainName() failed: got %v, expected %v", encodedName, expectedEncodedName)
	}

	// Test absolute domain name
	encodedName = EncodeDomainName(&testedAbsDomainName)
	if !bytes.Equal(encodedName, expectedEncodedName) {
		t.Errorf("EncodeDomainName() failed: got %v, expected %v", encodedName, expectedEncodedName)
	}
}

// Test DecodeDomainName function
func TestDecodeDomainName(t *testing.T) {
	decodedName := DecodeDomainName(expectedEncodedName)
	if decodedName != testedDomainName {
		t.Errorf("DecodeDomainName() failed: got %s, expected %s", decodedName, testedDomainName)
	}
}

// Test EncodeDomainNameToBuffer function
func TestEncodeDomainNameToBuffer(t *testing.T) {
	// Test correct encoding
	buffer := make([]byte, len(expectedEncodedName))
	_, err := EncodeDomainNameToBuffer(&testedDomainName, buffer)
	if err != nil {
		t.Errorf("EncodeDomainNameToBuffer() failed: got %s, expected nil", err)
	}
	if !bytes.Equal(buffer, expectedEncodedName) {
		t.Errorf("EncodeDomainNameToBuffer() failed: got %v, expected %v", buffer, expectedEncodedName)
	}

	// Test handling of buffer too small
	buffer = make([]byte, len(expectedEncodedName)-1)
	_, err = EncodeDomainNameToBuffer(&testedDomainName, buffer)
	if err == nil {
		t.Errorf("EncodeDomainNameToBuffer() failed: got nil, expected error")
	}
}

// Test CanonicalSortRRSet function
func TestCanonicalSortRRSet(t *testing.T) {
	rrSet := []DNSResourceRecord{
		{
			Name:  "example.com.",
			Type:  DNSRRTypeA,
			Class: DNSClassIN,
			TTL:   7200,
			RData: &DNSRDATAA{Address: net.IPv4(10, 10, 3, 6)},
		},
		{
			Name:  "example.com.",
			Type:  DNSRRTypeA,
			Class: DNSClassIN,
			TTL:   7200,
			RData: &DNSRDATAA{Address: net.IPv4(10, 10, 3, 4)},
		},
		{
			Name:  "example.com.",
			Type:  DNSRRTypeA,
			Class: DNSClassIN,
			TTL:   7200,
			RData: &DNSRDATAA{Address: net.IPv4(10, 10, 3, 5)},
		},
	}
	CanonicalSortRRSet(rrSet)
	t.Logf("CanonicalSortRRSet: %v", rrSet)
}

// Test CompressDNSMessage function
func TestCompressDNSMessage(t *testing.T) {
	msg := DNSMessage{
		Header: DNSHeader{
			ID:      0x1234,
			QR:      true,
			OpCode:  DNSOpCodeQuery,
			AA:      false,
			TC:      false,
			RD:      true,
			RA:      false,
			Z:       0,
			RCode:   DNSResponseCodeNoErr,
			QDCount: 1,
			ANCount: 3,
			NSCount: 0,
		},
		Question: []DNSQuestion{{
			Name:  "example.com",
			Type:  DNSRRTypeA,
			Class: DNSClassIN,
		}},
		Answer: []DNSResourceRecord{
			{Name: "example.com", Type: DNSRRTypeA, Class: DNSClassIN, TTL: 7200, RData: &DNSRDATAA{Address: net.IPv4(10, 10, 3, 6)}},
			{Name: "example.com", Type: DNSRRTypeA, Class: DNSClassIN, TTL: 7200, RData: &DNSRDATAA{Address: net.IPv4(10, 10, 3, 4)}},
			{Name: "example.com", Type: DNSRRTypeA, Class: DNSClassIN, TTL: 7200, RData: &DNSRDATAA{Address: net.IPv4(10, 10, 3, 5)}},
		},
	}
	t.Logf("Original DNS Message: %v", msg)
	msgBytes := msg.Encode()
	cMsg, err := CompressDNSMessage(msgBytes)
	if err != nil {
		t.Errorf("CompressDNSMessage() failed: %s", err)
	}

	nrMsg := DNSMessage{}
	nrMsg.DecodeFromBuffer(msgBytes, 0)
	t.Logf("Decoded Original DNS Message: %v", nrMsg)

	rMsg := DNSMessage{}
	rMsg.DecodeFromBuffer(cMsg, 0)
	t.Logf("Decoded Compressed DNS Message: %v", rMsg)
}
