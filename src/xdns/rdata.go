// The rdata.go file defines the DNSRRRDATA interface for representing the RDATA of DNS resource records.

package xdns

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
)

// The DNSRRRDATA interface represents the RDATA section of a DNS resource record.
// Its commonly used methods: Size, String, Encode, and EncodeToBuffer.
//
// The specific format of RDATA depends on the type of DNS resource record.
// The encoding of the RDATA section varies greatly for different types of DNS resource records.
// For example,
//   - For A type DNS resource records, the RDATA section is a 4-byte IPv4 address.
//   - For MX type DNS resource records, the RDATA section is a 2-byte priority and a domain name.
//
// To achieve flexibility for RDATA, the DNSRRRDATA interface was introduced.
// Any type that implements the DNSRRRDATA interface can serve as the RDATA section of a DNS resource record.
type DNSRRRDATA interface {
	// The Type method returns the type of the RDATA section.
	//  - Its return value is DNSType.
	// Many objects (such as the DNS struct) and the DNSRRRDATA interface have methods like Size, String, Encode, etc.,
	// but the DNS struct does not have a Type method, instead it directly defines a Type field of type DNSType.
	// The Type method specializes the DNSRRRDATA interface so that objects like the DNS struct are not implementations of DNSRRRDATA.
	Type() DNSType

	// The Size method returns the size of the RDATA section.
	//  - Its return value is the *exact* size of the RDATA section.
	Size() int

	// The String method returns a *readable* string representation of the RDATA section of the resource record.
	//  - Its return value is the string representation of the RDATA section.
	String() string

	// The Equal method determines whether two RDATA sections are equal.
	//  - It takes a parameter of type DNSRRRDATA.
	//  - Its return value indicates whether the two RDATA sections are equal.
	//
	Equal(DNSRRRDATA) bool

	/* TODO: Mais, implement when actually needed?
	   // The Masterlize method returns the string representation of the RDATA section in *Master File ASCII format*.
	   //  - Its return value is the string representation of the RDATA section.
	   Masterlize() string
	*/

	// The Encode method returns the encoded RDATA section.
	//  - Its return value is the encoded byte slice.
	Encode() []byte

	// The EncodeToBuffer method writes the encoded RDATA section to the buffer.
	//  - It takes a buffer slice as a parameter.
	//  - The return values are the number of bytes written and an error.
	EncodeToBuffer(buffer []byte) (int, error)

	// The DecodeFromBuffer method decodes the RDATA section from a buffer containing a DNS message.
	// It takes the following parameters:
	//  - buffer
	//  - offset
	//  - length of the RDATA section; for some RDATA types that do not depend on RDLEN, 0 can be passed.
	// The return values are:
	//  - decoded offset
	//  - error
	//
	// If an error occurs, it returns -1 and the corresponding error.
	DecodeFromBuffer(buffer []byte, offset int, rdLen int) (int, error)
}

// The DNSRRRDATAFactory function returns the corresponding RDATA struct based on the type of DNS resource record.
func DNSRRRDATAFactory(rtype DNSType) DNSRRRDATA {
	switch rtype {
	case DNSRRTypeA:
		return &DNSRDATAA{}
	case DNSRRTypeNS:
		return &DNSRDATANS{}
	case DNSRRTypeCNAME:
		return &DNSRDATACNAME{}
	case DNSRRTypeTXT:
		return &DNSRDATATXT{}
	// case DNSRRTypeSOA:
	// 	return &DNSRDATASOA{}
	case DNSRRTypeRRSIG:
		return &DNSRDATARRSIG{}
	case DNSRRTypeDNSKEY:
		return &DNSRDATADNSKEY{}
	default:
		return &DNSRDATAUnknown{
			RRType: rtype,
			RData:  nil,
		}
	}

}

// DNSRDATAUnknown struct represents the RDATA section of an unknown type DNS resource record.
// - It contains a DNS resource record type and a byte slice for the RDATA section.
type DNSRDATAUnknown struct {
	RRType DNSType
	RData  []byte
}

func (rdata *DNSRDATAUnknown) Type() DNSType {
	return rdata.RRType
}

func (rdata *DNSRDATAUnknown) Size() int {
	return len(rdata.RData)
}

func (rdata *DNSRDATAUnknown) String() string {
	return fmt.Sprint(
		"### RDATA Section ###\n",
		"Unknown RDATA: ", rdata.RData,
	)
}

func (rdata *DNSRDATAUnknown) Encode() []byte {
	return rdata.RData
}

func (rdata *DNSRDATAUnknown) Equal(rr DNSRRRDATA) bool {
	rru, ok := rr.(*DNSRDATAUnknown)
	if !ok {
		return false
	}
	return rdata.RRType == rru.RRType && bytes.Equal(rdata.RData, rru.RData)
}

func (rdata *DNSRDATAUnknown) EncodeToBuffer(buffer []byte) (int, error) {
	if len(buffer) < rdata.Size() {
		return -1, fmt.Errorf("method DNSRDATAUnknown EncodeToBuffer failed: buffer length %d is less than Unknown RDATA size %d", len(buffer), rdata.Size())
	}
	copy(buffer, rdata.RData)
	return rdata.Size(), nil
}

func (rdata *DNSRDATAUnknown) DecodeFromBuffer(buffer []byte, offset int, rdLen int) (int, error) {
	if len(buffer) < offset+rdata.Size() {
		return -1, fmt.Errorf("method DNSRDATAUnknown DecodeFromBuffer failed: buffer length %d is less than offset %d + Unknown RDATA size %d", len(buffer), offset, rdata.Size())
	}
	rdata.RData = buffer[offset : offset+rdLen]
	return offset + rdata.Size(), nil
}

// A RDATA encoding format
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// |                    ADDRESS                    |
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+

// DNSRDATAA struct represents the RDATA section of the A type DNS resource record.
//   - It contains a 32-bit IPv4 address.
//
// RFC 1035 Section 3.4.1 defines the encoding format of the RDATA section for A type DNS resource records.
// Its Type value is 1.
type DNSRDATAA struct {
	Address net.IP
}

func (rdata *DNSRDATAA) Type() DNSType {
	return DNSRRTypeA
}

func (rdata *DNSRDATAA) Size() int {
	return net.IPv4len
}

func (rdata *DNSRDATAA) String() string {
	return fmt.Sprint(
		"### RDATA Section ###\n",
		"Address: ", rdata.Address.String(),
	)
}

func (rdata *DNSRDATAA) Equal(rr DNSRRRDATA) bool {
	rra, ok := rr.(*DNSRDATAA)
	if !ok {
		return false
	}
	return rdata.Address.Equal(rra.Address)
}

func (rdata *DNSRDATAA) Encode() []byte {
	return rdata.Address.To4()
}

// The EncodeToBuffer method writes the encoded RDATA section to the buffer.
//   - It takes a buffer slice as a parameter.
//   - The return values are the number of bytes written and an error.
//
// If the buffer length is insufficient, it returns -1 and an error.
func (rdata *DNSRDATAA) EncodeToBuffer(buffer []byte) (int, error) {
	if len(buffer) < rdata.Size() {
		return -1, fmt.Errorf("method DNSRDATAA EncodeToBuffer failed: buffer length %d is less than A RDATA size %d", len(buffer), rdata.Size())
	}
	copy(buffer, rdata.Encode())
	return rdata.Size(), nil
}

// The DecodeFromBuffer method decodes the RDATA section from a buffer containing a DNS message.
//   - It takes a buffer and an offset as parameters.
//   - The return values are the decoded offset and an error.
//
// If an error occurs, it returns -1 and the corresponding error.
func (rdata *DNSRDATAA) DecodeFromBuffer(buffer []byte, offset int, rdLen int) (int, error) {
	if len(buffer) < offset+rdata.Size() {
		return -1, fmt.Errorf("method DNSRDATAA DecodeFromBuffer failed: buffer length %d is less than offset %d + A RDATA size %d", len(buffer), offset, rdata.Size())
	}
	rdata.Address = net.IPv4(buffer[offset], buffer[offset+1], buffer[offset+2], buffer[offset+3])
	return offset + rdata.Size(), nil
}

// NS RDATA encoding format
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// |                   NSDNAME                     |
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+

// DNSRDATANS struct represents the RDATA section of the NS type DNS resource record.
//   - It contains a <domain-name> that points to the authoritative DNS server for the queried zone.
//
// RFC 1035 Section 3.3.11 defines the NS type DNS resource record.
// Its Type value is 2.
type DNSRDATANS struct {
	NSDNAME string
}

func (rdata *DNSRDATANS) Type() DNSType {
	return DNSRRTypeNS
}

func (rdata *DNSRDATANS) Size() int {
	return GetDomainNameWireLen(&rdata.NSDNAME)
}

func (rdata *DNSRDATANS) String() string {
	return fmt.Sprint(
		"### RDATA Section ###\n",
		"NS: ", rdata.NSDNAME,
	)
}

func (rdata *DNSRDATANS) Equal(rr DNSRRRDATA) bool {
	rrns, ok := rr.(*DNSRDATANS)
	if !ok {
		return false
	}
	return rdata.NSDNAME == rrns.NSDNAME
}

func (rdata *DNSRDATANS) Encode() []byte {
	bytesArray := make([]byte, rdata.Size())
	_, err := EncodeDomainNameToBuffer(&rdata.NSDNAME, bytesArray)
	if err != nil {
		panic(fmt.Sprintf("method DNSRDATANS Encode failed: encode NSDNAME failed.\n%v", err))
	}
	return bytesArray
}

func (rdata *DNSRDATANS) EncodeToBuffer(buffer []byte) (int, error) {
	rdataSize, err := EncodeDomainNameToBuffer(&rdata.NSDNAME, buffer)
	if err != nil {
		return -1, fmt.Errorf("method DNSRDATANS EncodeToBuffer failed: encode NSDNAME failed.\n%v", err)
	}
	return rdataSize, nil
}

func (rdata *DNSRDATANS) DecodeFromBuffer(buffer []byte, offset int, rdLen int) (int, error) {
	var err error
	rdata.NSDNAME, offset, err = DecodeDomainNameFromBuffer(buffer, offset)
	if err != nil {
		return -1, fmt.Errorf("method DNSRDATANS DecodeFromBuffer failed: decode NSDNAME failed.\n%v", err)
	}
	return offset, nil
}

// CNAME RDATA encoding format
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// |                     CNAME                     |
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+

// DNSRDATACNAME struct represents the RDATA section of the CNAME type DNS resource record.
//   - It contains a <domain-name> that points to the canonical name or primary name of the owner name.
//     The owner name is an alias for the name it points to.
//
// RFC 1035 Section 3.3.1 defines the CNAME type DNS resource record.
// Its Type value is 5.
type DNSRDATACNAME struct {
	CNAME string
}

func (rdata *DNSRDATACNAME) Type() DNSType {
	return DNSRRTypeCNAME
}

func (rdata *DNSRDATACNAME) Size() int {
	return GetDomainNameWireLen(&rdata.CNAME)
}

func (rdata *DNSRDATACNAME) String() string {
	return fmt.Sprint(
		"### RDATA Section ###\n",
		"CNAME: ", rdata.CNAME,
	)
}

func (rdata *DNSRDATACNAME) Equal(rr DNSRRRDATA) bool {
	rrcname, ok := rr.(*DNSRDATACNAME)
	if !ok {
		return false
	}
	return rdata.CNAME == rrcname.CNAME
}

func (rdata *DNSRDATACNAME) Encode() []byte {
	return EncodeDomainName(&rdata.CNAME)
}

func (rdata *DNSRDATACNAME) EncodeToBuffer(buffer []byte) (int, error) {
	len, err := EncodeDomainNameToBuffer(&rdata.CNAME, buffer)
	if err != nil {
		return -1, fmt.Errorf("method DNSRDATACNAME EncodeToBuffer failed: encode CNAME failed.\n%v", err)
	}
	return len, nil
}

func (rdata *DNSRDATACNAME) DecodeFromBuffer(buffer []byte, offset int, rdLen int) (int, error) {
	var err error
	rdata.CNAME, offset, err = DecodeDomainNameFromBuffer(buffer, offset)
	if err != nil {
		return -1, fmt.Errorf("method DNSRDATACNAME DecodeFromBuffer failed: decode CNAME failed.\n%v", err)
	}
	return offset, nil
}

// SOA RDATA Wire Format
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// /                     MNAME                     /
// /                                               /
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// /                     RNAME                     /
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// |                    SERIAL                     |
// |                                               |
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// |                    REFRESH                    |
// |                                               |
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// |                     RETRY                     |
// |                                               |
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// |                    EXPIRE                     |
// |                                               |
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// |                    MINIMUM                    |
// |                                               |
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
type DNSRDATASOA struct {
	// <domain-name> MNAME
	MName string
	// <domain-name> RNAME
	RName string
	// <serial-number> SERIAL
	Serial uint32
	// <refresh-interval> REFRESH
	Refresh uint32
	// <retry-interval> RETRY
	Retry uint32
	// <expire-limit> EXPIRE
	Expire uint32
	// <minimum> MINIMUM
	Minimum uint32
}

func (rdata *DNSRDATASOA) Type() DNSType {
	return DNSRRTypeSOA
}

func (rdata *DNSRDATASOA) Size() int {
	return GetDomainNameWireLen(&rdata.MName) +
		GetDomainNameWireLen(&rdata.RName) +
		4*5 // 4 bytes for each of SERIAL, REFRESH, RETRY, EXPIRE, MINIMUM
}

func (rdata *DNSRDATASOA) String() string {
	return fmt.Sprint(
		"### RDATA Section ###\n",
		"MName: ", rdata.MName,
		"\nRName: ", rdata.RName,
		"\nSerial: ", rdata.Serial,
		"\nRefresh: ", rdata.Refresh,
		"\nRetry: ", rdata.Retry,
		"\nExpire: ", rdata.Expire,
		"\nMinimum: ", rdata.Minimum,
	)
}

func (rdata *DNSRDATASOA) Equal(rr DNSRRRDATA) bool {
	rrsoa, ok := rr.(*DNSRDATASOA)
	if !ok {
		return false
	}
	return rdata.MName == rrsoa.MName &&
		rdata.RName == rrsoa.RName &&
		rdata.Serial == rrsoa.Serial &&
		rdata.Refresh == rrsoa.Refresh &&
		rdata.Retry == rrsoa.Retry &&
		rdata.Expire == rrsoa.Expire &&
		rdata.Minimum == rrsoa.Minimum
}

func (rdata *DNSRDATASOA) Encode() []byte {
	bytesArray := make([]byte, rdata.Size())
	offset := 0
	nLen, err := EncodeDomainNameToBuffer(&rdata.MName, bytesArray[offset:])
	if err != nil {
		panic(fmt.Sprintf("method DNSRDATASOA Encode failed: encode MName failed.\n%v", err))
	}
	offset += nLen
	nLen, err = EncodeDomainNameToBuffer(&rdata.RName, bytesArray[offset:])
	offset += nLen
	if err != nil {
		panic(fmt.Sprintf("method DNSRDATASOA Encode failed: encode RName failed.\n%v", err))
	}
	binary.BigEndian.PutUint32(bytesArray[offset+4:], rdata.Serial)
	binary.BigEndian.PutUint32(bytesArray[offset+8:], rdata.Refresh)
	binary.BigEndian.PutUint32(bytesArray[offset+12:], rdata.Retry)
	binary.BigEndian.PutUint32(bytesArray[offset+16:], rdata.Expire)
	binary.BigEndian.PutUint32(bytesArray[offset+20:], rdata.Minimum)
	return bytesArray
}

func (rdata *DNSRDATASOA) EncodeToBuffer(buffer []byte) (int, error) {
	if len(buffer) < 20 {
		return -1, fmt.Errorf("method DNSRDATASOA EncodeToBuffer failed: buffer length %d is less than SOA RDATA size %d", len(buffer), rdata.Size())
	}
	offset := 0
	nLen, err := EncodeDomainNameToBuffer(&rdata.MName, buffer[offset:])
	offset += nLen
	if err != nil {
		return -1, fmt.Errorf("method DNSRDATASOA EncodeToBuffer failed: encode MName failed.\n%v", err)
	}
	nLen, err = EncodeDomainNameToBuffer(&rdata.RName, buffer[offset:])
	offset += nLen
	if err != nil {
		return -1, fmt.Errorf("method DNSRDATASOA EncodeToBuffer failed: encode RName failed.\n%v", err)
	}
	binary.BigEndian.PutUint32(buffer[offset:], rdata.Serial)
	binary.BigEndian.PutUint32(buffer[offset+4:], rdata.Refresh)
	binary.BigEndian.PutUint32(buffer[offset+8:], rdata.Retry)
	binary.BigEndian.PutUint32(buffer[offset+12:], rdata.Expire)
	binary.BigEndian.PutUint32(buffer[offset+16:], rdata.Minimum)
	return offset + 20, nil
}

func (rdata *DNSRDATASOA) DecodeFromBuffer(buffer []byte, offset int, rdLen int) (int, error) {
	var err error
	nLen := 0

	rdata.MName, nLen, err = DecodeDomainNameFromBuffer(buffer, offset)
	offset += nLen
	if err != nil {
		return -1, fmt.Errorf("method DNSRDATASOA DecodeFromBuffer failed: decode MName failed.\n%v", err)
	}

	rdata.RName, nLen, err = DecodeDomainNameFromBuffer(buffer, offset)
	offset += nLen
	if err != nil {
		return -1, fmt.Errorf("method DNSRDATASOA DecodeFromBuffer failed: decode RName failed.\n%v", err)
	}

	rdata.Serial = binary.BigEndian.Uint32(buffer[offset : offset+4])
	offset += 4
	rdata.Refresh = binary.BigEndian.Uint32(buffer[offset : offset+4])
	offset += 4
	rdata.Retry = binary.BigEndian.Uint32(buffer[offset : offset+4])
	offset += 4
	rdata.Expire = binary.BigEndian.Uint32(buffer[offset : offset+4])
	offset += 4
	rdata.Minimum = binary.BigEndian.Uint32(buffer[offset : offset+4])
	offset += 4
	return offset, nil
}

// <character-string>: A length byte followed by a sequence of characters.
// The length byte specifies the length of the character sequence, with a range of 0-255.
// The length of <character-string> ranges from 1 to 256, where 1 represents an empty string.

// TXT RDATA encoding format
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// |                   TXT-DATA                    |
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+

// DNSRDATATXT struct represents the RDATA section of the TXT type DNS resource record.
//   - It contains <character-string> for storing arbitrary textual information, the semantics of which are defined by its zone.
//
// RFC 1035 Section 3.3.14 defines the TXT type DNS resource record.
// Its Type value is 16.
type DNSRDATATXT struct {
	// <character-string>
	TXT string
}

func (rdata *DNSRDATATXT) Type() DNSType {
	return DNSRRTypeTXT
}

func (rdata *DNSRDATATXT) Size() int {
	return GetCharacterStrWireLen(&rdata.TXT)
}

func (rdata *DNSRDATATXT) String() string {
	return fmt.Sprint(
		"### RDATA Section ###\n",
		"TXT: ", rdata.TXT,
	)
}

func (rdata *DNSRDATATXT) Equal(rr DNSRRRDATA) bool {
	rrtxt, ok := rr.(*DNSRDATATXT)
	if !ok {
		return false
	}
	return rdata.TXT == rrtxt.TXT
}

func (rTXT *DNSRDATATXT) Encode() []byte {
	return EncodeCharacterStr(&rTXT.TXT)
}

func (rdata *DNSRDATATXT) EncodeToBuffer(buffer []byte) (int, error) {
	sz, err := EncodeCharacterStrToBuffer(&rdata.TXT, buffer)
	if err != nil {
		return -1, fmt.Errorf("method DNSRDATATXT EncodeToBuffer failed: encode TXT failed.\n%v", err)
	}
	return sz, nil
}

func (rdata *DNSRDATATXT) DecodeFromBuffer(buffer []byte, offset int, rdLen int) (int, error) {
	rdEnd := offset + rdLen
	if len(buffer) < rdEnd {
		return -1, fmt.Errorf("method DNSRDATATXT DecodeFromBuffer failed: buffer length %d is less than offset %d + TXT RDATA size %d", len(buffer), offset, rdata.Size())
	}
	rdata.TXT = DecodeCharacterStr(buffer[offset:rdEnd])
	return offset + rdata.Size(), nil
}

// RRSIG RDATA encoding format
// 1 1 1 1 1 1 1 1 1 1 2 2 2 2 2 2 2 2 2 2 3 3
// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |          Type Covered        |   Algorithm   |     Labels     |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                          Original TTL                         |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                      Signature Expiration                     |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                      Signature Inception                      |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |            Key Tag           |                                /
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+          Signer’s Name        /
// /                                                               /
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// /                                                               /
// /                            Signature                          /
// /                                                               /
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

// DNSRRSIGRDATA struct represents the RDATA section of the RRSIG type DNS resource record.
//   - It contains the following fields:
//   - TypeCovered: 16-bit unsigned integer, indicates the type of the signed resource record.
//   - Algorithm: 8-bit unsigned integer, indicates the signature algorithm.
//   - Labels: 8-bit unsigned integer, indicates the number of labels in the signed domain name.
//   - OriginalTTL: 32-bit unsigned integer, indicates the TTL of the signed resource record.
//   - Expiration: 32-bit unsigned integer, indicates the signature expiration time.
//   - Inception: 32-bit unsigned integer, indicates the signature inception time.
//   - KeyTag: 16-bit unsigned integer, indicates the key tag of the signing public key.
//   - SignerName: string, represents the signer’s name.
//   - Signature: byte slice, represents the signature.
//
// RFC 4034 Section 3.1 defines the encoding format of the RDATA section for RRSIG type DNS resource records.
// Its Type value is 46.
type DNSRDATARRSIG struct {
	TypeCovered                        DNSType
	Algorithm                          DNSSECAlgorithm
	Labels                             uint8
	OriginalTTL, Expiration, Inception uint32
	KeyTag                             uint16
	SignerName                         string
	Signature                          []byte
}

func (rdata *DNSRDATARRSIG) Type() DNSType {
	return DNSRRTypeRRSIG
}

func (rdata *DNSRDATARRSIG) Size() int {
	return 18 + GetDomainNameWireLen(&rdata.SignerName) + len(rdata.Signature)
}

func (rdata *DNSRDATARRSIG) String() string {
	return fmt.Sprint(
		"### RDATA Section ###\n",
		"Type Covered: ", rdata.TypeCovered,
		"\nAlgorithm: ", rdata.Algorithm,
		"\nLabels: ", rdata.Labels,
		"\nOriginal TTL: ", rdata.OriginalTTL,
		"\nExpiration: ", rdata.Expiration,
		"\nInception: ", rdata.Inception,
		"\nKey Tag: ", rdata.KeyTag,
		"\nSigner Name: ", rdata.SignerName,
		"\nSignature: ", rdata.Signature,
	)
}

func (rdata *DNSRDATARRSIG) Equal(rr DNSRRRDATA) bool {
	rrsig, ok := rr.(*DNSRDATARRSIG)
	if !ok {
		return false
	}
	return rdata.TypeCovered == rrsig.TypeCovered &&
		rdata.Algorithm == rrsig.Algorithm &&
		rdata.Labels == rrsig.Labels &&
		rdata.OriginalTTL == rrsig.OriginalTTL &&
		rdata.Expiration == rrsig.Expiration &&
		rdata.Inception == rrsig.Inception &&
		rdata.KeyTag == rrsig.KeyTag &&
		rdata.SignerName == rrsig.SignerName &&
		bytes.Equal(rdata.Signature, rrsig.Signature)
}

func (rdata *DNSRDATARRSIG) Encode() []byte {
	bytesArray := make([]byte, rdata.Size())
	binary.BigEndian.PutUint16(bytesArray, uint16(rdata.TypeCovered))
	bytesArray[2] = byte(rdata.Algorithm)
	bytesArray[3] = rdata.Labels
	binary.BigEndian.PutUint32(bytesArray[4:], rdata.OriginalTTL)
	binary.BigEndian.PutUint32(bytesArray[8:], rdata.Expiration)
	binary.BigEndian.PutUint32(bytesArray[12:], rdata.Inception)
	binary.BigEndian.PutUint16(bytesArray[16:], uint16(rdata.KeyTag))
	offset, _ := EncodeDomainNameToBuffer(&rdata.SignerName, bytesArray[18:])
	copy(bytesArray[offset+18:], rdata.Signature)
	return bytesArray
}

func (rdata *DNSRDATARRSIG) EncodeToBuffer(buffer []byte) (int, error) {
	if len(buffer) < rdata.Size() {
		return -1, fmt.Errorf("buffer length %d is less than RRSIG RDATA size %d", len(buffer), rdata.Size())
	}
	binary.BigEndian.PutUint16(buffer, uint16(rdata.TypeCovered))
	buffer[2] = byte(rdata.Algorithm)
	buffer[3] = rdata.Labels
	binary.BigEndian.PutUint32(buffer[4:], rdata.OriginalTTL)
	binary.BigEndian.PutUint32(buffer[8:], rdata.Expiration)
	binary.BigEndian.PutUint32(buffer[12:], rdata.Inception)
	binary.BigEndian.PutUint16(buffer[16:], uint16(rdata.KeyTag))
	offset, err := EncodeDomainNameToBuffer(&rdata.SignerName, buffer[18:])
	if err != nil {
		return -1, fmt.Errorf("method DNSRDATARRSIG EncodeToBuffer failed: encode RRSIG Signer Name failed.\n%v", err)
	}
	copy(buffer[offset+18:], rdata.Signature)
	return rdata.Size(), nil
}

func (rdata *DNSRDATARRSIG) DecodeFromBuffer(buffer []byte, offset int, rdLen int) (int, error) {
	if rdLen < 18 {
		return -1, fmt.Errorf("method DNSRDATARRSIG DecodeFromBuffer failed: RRSIG RDATA size %d is less than 18", rdLen)
	}
	if len(buffer) < offset+18 {
		return -1, fmt.Errorf("method DNSRDATARRSIG DecodeFromBuffer failed: buffer length %d is less than offset %d + RRSIG RDATA size %d", len(buffer), offset, rdata.Size())
	}
	var err error
	rdEnd := offset + rdLen
	rdata.TypeCovered = DNSType(binary.BigEndian.Uint16(buffer[offset:]))
	rdata.Algorithm = DNSSECAlgorithm(buffer[offset+2])
	rdata.Labels = buffer[offset+3]
	rdata.OriginalTTL = binary.BigEndian.Uint32(buffer[offset+4:])
	rdata.Expiration = binary.BigEndian.Uint32(buffer[offset+8:])
	rdata.Inception = binary.BigEndian.Uint32(buffer[offset+12:])
	rdata.KeyTag = binary.BigEndian.Uint16(buffer[offset+16:])
	rdata.SignerName, offset, err = DecodeDomainNameFromBuffer(buffer, offset+18)
	if err != nil {
		return -1, fmt.Errorf("method DNSRDATARRSIG DecodeFromBuffer failed: decode RRSIG Signer Name failed.\n%v", err)
	}

	rdata.Signature = make([]byte, rdEnd-offset)
	copy(rdata.Signature, buffer[offset:rdEnd])
	return rdEnd, nil
}

// DNSKEY RDATA encoding format
// 1 1 1 1 1 1 1 1 1 1 2 2 2 2 2 2 2 2 2 2 3 3
// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |             Flags            |    Protocol   |    Algorithm   |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// /                                                               /
// /                           Public Key                          /
// /                                                               /
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

// DNSRRSIGRDATA struct represents the RDATA section of the DNSKEY type DNS resource record.
// It contains the following fields:
//   - Flags: 16-bit unsigned integer, indicates the key type.
//   - Protocol: 8-bit unsigned integer, indicates the key protocol.
//   - Algorithm: 8-bit unsigned integer, indicates the key algorithm.
//   - PublicKey: byte slice, represents the raw bytes of the key (note: not the Base64-encoded form).
//
// RFC 4034 Section 2.1 defines the encoding format of the RDATA section for DNSKEY type DNS resource records.
// Its Type value is 48.
type DNSRDATADNSKEY struct {
	Flags     DNSKEYFlag
	Protocol  DNSKEYProtocol
	Algorithm DNSSECAlgorithm
	PublicKey []byte
}

func (rdata *DNSRDATADNSKEY) Type() DNSType {
	return DNSRRTypeDNSKEY
}

func (rdata *DNSRDATADNSKEY) Size() int {
	return 4 + len(rdata.PublicKey)
}

func (rdata *DNSRDATADNSKEY) String() string {
	return fmt.Sprint(
		"### RDATA Section ###\n",
		"Flags: ", rdata.Flags,
		"\nProtocol: ", rdata.Protocol,
		"\nAlgorithm: ", rdata.Algorithm,
		"\nPublic Key: ", rdata.PublicKey,
	)
}

func (rdata *DNSRDATADNSKEY) Equal(rr DNSRRRDATA) bool {
	rrkey, ok := rr.(*DNSRDATADNSKEY)
	if !ok {
		return false
	}
	return rdata.Flags == rrkey.Flags &&
		rdata.Protocol == rrkey.Protocol &&
		rdata.Algorithm == rrkey.Algorithm &&
		bytes.Equal(rdata.PublicKey, rrkey.PublicKey)
}

func (rdata *DNSRDATADNSKEY) Encode() []byte {
	bytesArray := make([]byte, rdata.Size())
	binary.BigEndian.PutUint16(bytesArray, uint16(rdata.Flags))
	bytesArray[2] = uint8(rdata.Protocol)
	bytesArray[3] = uint8(rdata.Algorithm)
	copy(bytesArray[4:], rdata.PublicKey)
	return bytesArray
}

func (rdata *DNSRDATADNSKEY) EncodeToBuffer(buffer []byte) (int, error) {
	if len(buffer) < rdata.Size() {
		return -1, fmt.Errorf("method DNSRDATADNSKEY EncodeToBuffer failed: buffer length %d is less than DNSKEY RDATA size %d", len(buffer), rdata.Size())
	}
	binary.BigEndian.PutUint16(buffer, uint16(rdata.Flags))
	buffer[2] = uint8(rdata.Protocol)
	buffer[3] = byte(rdata.Algorithm)
	copy(buffer[4:], rdata.PublicKey)
	return rdata.Size(), nil
}

func (rdata *DNSRDATADNSKEY) DecodeFromBuffer(buffer []byte, offset int, rdLen int) (int, error) {
	rdEnd := offset + rdLen
	if rdLen < 4 {
		return -1, fmt.Errorf("method DNSRDATADNSKEY DecodeFromBuffer failed: DNSKEY RDATA size %d is less than 4", rdLen)
	}
	if len(buffer) < offset+4 {
		return -1, fmt.Errorf("method DNSRDATADNSKEY DecodeFromBuffer failed: buffer length %d is less than offset %d + DNSKEY RDATA size %d", len(buffer), offset, rdata.Size())
	}
	rdata.Flags = DNSKEYFlag(binary.BigEndian.Uint16(buffer[offset:]))
	rdata.Protocol = DNSKEYProtocol(buffer[offset+2])
	rdata.Algorithm = DNSSECAlgorithm(buffer[offset+3])

	rdata.PublicKey = make([]byte, rdEnd-offset-4)
	copy(rdata.PublicKey, buffer[offset+4:rdEnd])

	return rdEnd, nil
}

// DS RDATA encoding format
// 1 1 1 1 1 1 1 1 1 1 2 2 2 2 2 2 2 2 2 2 3 3
// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |           Key Tag            |   Algorithm   |   Digest Type  |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// /                                                               /
// /                            Digest                             /
// /                                                               /
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

// DNSRDATADS struct represents the RDATA section of the DS type DNS resource record.
// It contains the following fields:
//   - KeyTag: 16-bit unsigned integer, indicates the key tag.
//   - Algorithm: 8-bit unsigned integer, indicates the key algorithm.
//   - DigestType: 8-bit unsigned integer, indicates the digest type.
//   - Digest: byte slice, represents the digest.
//
// RFC 4034 Section 5.1 defines the encoding format of the RDATA section for DS type DNS resource records.
// Its Type value is 43.
type DNSRDATADS struct {
	KeyTag     uint16
	Algorithm  DNSSECAlgorithm
	DigestType DNSSECDigestType
	Digest     []byte
}

func (rdata *DNSRDATADS) Type() DNSType {
	return DNSRRTypeDS
}

func (rdata *DNSRDATADS) Size() int {
	return 4 + len(rdata.Digest)
}

func (rdata *DNSRDATADS) String() string {
	return fmt.Sprint(
		"### RDATA Section ###\n",
		"Key Tag: ", rdata.KeyTag,
		"\nAlgorithm: ", rdata.Algorithm,
		"\nDigest Type: ", rdata.DigestType,
		"\nDigest: ", rdata.Digest,
	)
}

func (rdata *DNSRDATADS) Equal(rr DNSRRRDATA) bool {
	rrds, ok := rr.(*DNSRDATADS)
	if !ok {
		return false
	}
	return rdata.KeyTag == rrds.KeyTag &&
		rdata.Algorithm == rrds.Algorithm &&
		rdata.DigestType == rrds.DigestType &&
		bytes.Equal(rdata.Digest, rrds.Digest)
}

func (rdata *DNSRDATADS) Encode() []byte {
	bytesArray := make([]byte, rdata.Size())
	binary.BigEndian.PutUint16(bytesArray, rdata.KeyTag)
	bytesArray[2] = byte(rdata.Algorithm)
	bytesArray[3] = byte(rdata.DigestType)
	copy(bytesArray[4:], rdata.Digest)
	return bytesArray
}

func (rdata *DNSRDATADS) EncodeToBuffer(buffer []byte) (int, error) {
	if len(buffer) < rdata.Size() {
		return -1, fmt.Errorf("method DNSRDATADS EncodeToBuffer failed: buffer length %d is less than DS RDATA size %d", len(buffer), rdata.Size())
	}
	binary.BigEndian.PutUint16(buffer, rdata.KeyTag)
	buffer[2] = byte(rdata.Algorithm)
	buffer[3] = byte(rdata.DigestType)
	copy(buffer[4:], rdata.Digest)
	return rdata.Size(), nil
}

func (rdata *DNSRDATADS) DecodeFromBuffer(buffer []byte, offset int, rdLen int) (int, error) {
	rdEnd := offset + rdLen
	if rdLen < 4 {
		return -1, fmt.Errorf("method DNSRDATADS DecodeFromBuffer failed: DS RDATA size %d is less than 4", rdLen)
	}
	if len(buffer) < rdEnd {
		return -1, fmt.Errorf("method DNSRDATADS DecodeFromBuffer failed: buffer length %d is less than offset %d + DS RDATA size %d", len(buffer), offset, rdata.Size())
	}
	rdata.KeyTag = binary.BigEndian.Uint16(buffer[offset:])
	rdata.Algorithm = DNSSECAlgorithm(buffer[offset+2])
	rdata.DigestType = DNSSECDigestType(buffer[offset+3])
	copy(rdata.Digest, buffer[offset+4:rdEnd])
	return rdEnd, nil
}

// NSEC RDATA encoding format
// 1 1 1 1 1 1 1 1 1 1 2 2 2 2 2 2 2 2 2 2 3 3
// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// /                       Next Domain Name                        /
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// /                        Type Bit Maps                          /
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

// DNSRDATANSEC struct represents the RDATA section of the NSEC type DNS resource record.
// It contains the following fields:
//   - NextDomainName: the next domain name.
//   - TypeBitMaps: type bitmaps.
//
// RFC 4034 Section 2.1 defines the encoding format of the RDATA section for NSEC type DNS resource records.
// Its Type value is 47.
type DNSRDATANSEC struct {
	NextDomainName string
	// Type Bit Maps Field = ( Window Block # | Bitmap Length | Bitmap )+
	TypeBitMaps []DNSType
}

func (rdata *DNSRDATANSEC) Type() DNSType {
	return DNSRRTypeNSEC
}

func (rdata *DNSRDATANSEC) Size() int {
	return GetDomainNameWireLen(&rdata.NextDomainName) + len(EncodeTypeBitMaps(rdata.TypeBitMaps))
}

func (rdata *DNSRDATANSEC) String() string {
	return fmt.Sprint(
		"### RDATA Section ###\n",
		"Next Domain Name: ", rdata.NextDomainName,
		"\nType Bit Maps: ", rdata.TypeBitMaps,
	)
}

func EncodeTypeBitMaps(typeList []DNSType) []byte {
	var bytesArray []byte

	numericalList := make([]int, 0)
	for _, t := range typeList {
		numericalList = append(numericalList, int(t))
	}
	sort.Ints(numericalList)

	type bitMap struct {
		index  uint8
		length uint8
		bits   []byte
	}
	var typeBitMaps []bitMap

	tBitMap := bitMap{
		index:  0,
		length: 0,
		bits:   []byte{},
	}

	for _, t := range numericalList {
		if tBitMap.index < uint8(t/256) {
			if tBitMap.length > 0 {
				typeBitMaps = append(typeBitMaps, tBitMap)
			}
			tBitMap = bitMap{
				index:  uint8(t / 256),
				length: 0,
				bits:   []byte{},
			}
		}
		var temp []byte
		z := int(t) / 8

		for i := 0; i < z; i++ {
			temp = append(temp, 0)
		}
		temp = append(temp, 0x80>>(t%8))

		for i := 1; i <= len(temp); i++ {
			if i > int(tBitMap.length) {
				tBitMap.bits = append(tBitMap.bits, temp[i-1])
			} else {
				tBitMap.bits[i-1] |= temp[i-1]
			}
		}

		tBitMap.length = uint8(z + 1)
	}
	if tBitMap.length > 0 {
		typeBitMaps = append(typeBitMaps, tBitMap)
	}

	for _, t := range typeBitMaps {
		bytesArray = append(bytesArray, t.index)
		bytesArray = append(bytesArray, t.length)
		bytesArray = append(bytesArray, t.bits...)
	}

	return bytesArray
}

func (rdata *DNSRDATANSEC) Equal(rr DNSRRRDATA) bool {
	rrnsec, ok := rr.(*DNSRDATANSEC)
	if !ok {
		return false
	}

	typeList := make([]int, 0)
	sort.Ints(typeList)

	for _, t := range rdata.TypeBitMaps {
		typeList = append(typeList, int(t))
	}

	rrTypeList := make([]int, 0)
	for _, t := range rrnsec.TypeBitMaps {
		rrTypeList = append(rrTypeList, int(t))
	}
	sort.Ints(rrTypeList)

	if len(typeList) != len(rrTypeList) {
		return false
	}
	for i := 0; i < len(typeList); i++ {
		if typeList[i] != rrTypeList[i] {
			return false
		}
	}

	return rdata.NextDomainName == rrnsec.NextDomainName
}

// Encode encodes the NSEC RDATA into a byte slice.
func (rdata *DNSRDATANSEC) Encode() []byte {
	nextDomainName := EncodeDomainName(&rdata.NextDomainName)
	typeBitMaps := EncodeTypeBitMaps(rdata.TypeBitMaps)
	bytesArray := make([]byte, len(nextDomainName)+len(typeBitMaps))
	copy(bytesArray, nextDomainName)
	copy(bytesArray[len(nextDomainName):], typeBitMaps)
	return bytesArray
}

func (rdata *DNSRDATANSEC) EncodeToBuffer(buffer []byte) (int, error) {
	nextDomainName := EncodeDomainName(&rdata.NextDomainName)
	typeBitMaps := EncodeTypeBitMaps(rdata.TypeBitMaps)
	size := len(nextDomainName) + len(typeBitMaps)
	if len(buffer) < size {
		return -1, fmt.Errorf("buffer length %d is less than NSEC RDATA size %d", len(buffer), rdata.Size())
	}
	copy(buffer, nextDomainName)
	copy(buffer[len(nextDomainName):], typeBitMaps)
	return rdata.Size(), nil
}

func DecodeTypeBitMaps(typeBitMaps []byte) []DNSType {
	var typeList []DNSType
	for i := 0; i < len(typeBitMaps); {
		index := int(typeBitMaps[i])
		length := int(typeBitMaps[i+1])
		for j := 0; j < int(length); j++ {
			for k := 0; k < 8; k++ {
				if typeBitMaps[i+2+j]&(0x80>>k) != 0 {
					typeList = append(typeList, DNSType(index*256+j*8+k))
				}
			}
		}
		i += 2 + int(length)
	}
	return typeList
}

func (rdata *DNSRDATANSEC) DecodeFromBuffer(buffer []byte, offset int, rdLen int) (int, error) {
	var err error
	var rdEnd = offset + rdLen
	if len(buffer) < rdEnd {
		return -1, fmt.Errorf("method DNSRDATANSEC DecodeFromBuffer failed: buffer length %d is less than offset %d + NSEC RDATA size %d", len(buffer), offset, rdata.Size())
	}
	rdata.NextDomainName, offset, err = DecodeDomainNameFromBuffer(buffer, offset)
	if err != nil {
		return -1, fmt.Errorf("method DNSRDATANSEC DecodeFromBuffer failed: decode NSEC Next Domain Name failed.\n%v", err)
	}
	rdata.TypeBitMaps = DecodeTypeBitMaps(buffer[offset:rdEnd])
	return rdEnd, nil
}

// NSEC3 RDATA encoding format
// 1 1 1 1 1 1 1 1 1 1 2 2 2 2 2 2 2 2 2 2 3 3
// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |   Hash Alg.  |   Flags   |           Iterations              |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |  Salt Length |                  Salt                         /
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |  Hash Length |           Next Hashed Owner Name              /
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// /                      Type Bit Maps                           /
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

// DNSRDATANSEC3 struct represents the RDATA section of the NSEC3 type DNS resource record.
// It contains the following fields:
//   - HashAlgorithm: 8-bit unsigned integer, indicates the hash algorithm.
//   - Flags: 8-bit unsigned integer, indicates flags.
//   - Iterations: 16-bit unsigned integer, indicates the number of iterations.
//   - SaltLength: 8-bit unsigned integer, indicates the length of the salt.
//   - Salt: string, represents the salt.
//   - HashLength: 8-bit unsigned integer, indicates the length of the hash.
//   - NextHashedOwnerName: the next hashed owner name.
//   - TypeBitMaps: type bitmaps.
//
// RFC 5155 Section 3.2 defines the encoding format of the RDATA section for NSEC3 type DNS resource records.
// Its Type value is 50.

type DNSRDATANSEC3 struct {
	HashAlgorithm       DNSSECDigestType
	Flags               NSEC3Flags
	Iterations          uint16
	SaltLength          uint8
	Salt                string
	HashLength          uint8
	NextHashedOwnerName string
	TypeBitMaps         []DNSType
}

type NSEC3Flags uint8

const (
	NSEC3FlagOptOut   NSEC3Flags = 1
	NSEC3FlagReserved NSEC3Flags = 0
)

func (rdata *DNSRDATANSEC3) Type() DNSType {
	return DNSRRTypeNSEC3
}

func (rdata *DNSRDATANSEC3) Size() int {
	saltBytes := []byte(rdata.Salt)
	nextHashOwnerName := rdata.HashOwnerName(rdata.NextHashedOwnerName)
	typeBitMaps := EncodeTypeBitMaps(rdata.TypeBitMaps)
	size := 6 + len(saltBytes) + len(nextHashOwnerName) + len(typeBitMaps)
	return size
}

func (rdata *DNSRDATANSEC3) String() string {
	return fmt.Sprint(
		"### RDATA Section ###\n",
		"Hash Algorithm: ", rdata.HashAlgorithm,
		"\nFlags: ", rdata.Flags,
		"\nIterations: ", rdata.Iterations,
		"\nSalt Length: ", rdata.SaltLength,
		"\nSalt: ", rdata.Salt,
		"\nHash Length: ", rdata.HashLength,
		"\nNext Hashed Owner Name: ", rdata.NextHashedOwnerName,
		"\nType Bit Maps: ", rdata.TypeBitMaps,
	)
}

func (rdata *DNSRDATANSEC3) Equal(rr DNSRRRDATA) bool {
	rrnsec3, ok := rr.(*DNSRDATANSEC3)
	if !ok {
		return false
	}

	typeList := make([]int, 0)
	sort.Ints(typeList)

	for _, t := range rdata.TypeBitMaps {
		typeList = append(typeList, int(t))
	}

	rrTypeList := make([]int, 0)
	for _, t := range rrnsec3.TypeBitMaps {
		rrTypeList = append(rrTypeList, int(t))
	}
	sort.Ints(rrTypeList)

	if len(typeList) != len(rrTypeList) {
		return false
	}
	for i := 0; i < len(typeList); i++ {
		if typeList[i] != rrTypeList[i] {
			return false
		}
	}

	return rdata.HashAlgorithm == rrnsec3.HashAlgorithm &&
		rdata.Flags == rrnsec3.Flags &&
		rdata.Iterations == rrnsec3.Iterations &&
		rdata.Salt == rrnsec3.Salt &&
		rdata.NextHashedOwnerName == rrnsec3.NextHashedOwnerName
}

func (rdata *DNSRDATANSEC3) HashOwnerName(ownerName string) []byte {
	nextHashOwnerName := EncodeDomainName(&ownerName)
	switch rdata.HashAlgorithm {
	case DNSSECDigestTypeSHA1:
		for i := 0; i <= int(rdata.Iterations); i++ {
			digest := sha1.Sum(append(nextHashOwnerName, []byte(rdata.Salt)...))
			nextHashOwnerName = digest[:]
		}
		return nextHashOwnerName
	case DNSSECDigestTypeSHA256:
		for i := 0; i <= int(rdata.Iterations); i++ {
			digest := sha256.Sum256(append(nextHashOwnerName, []byte(rdata.Salt)...))
			nextHashOwnerName = digest[:]
		}
	case DNSSECDigestTypeSHA384:
		for i := 0; i <= int(rdata.Iterations); i++ {
			digest := sha512.Sum384(append(nextHashOwnerName, []byte(rdata.Salt)...))
			nextHashOwnerName = digest[:]
		}
	case DNSSECDigestTypeSHA512:
		for i := 0; i <= int(rdata.Iterations); i++ {
			digest := sha512.Sum512(append(nextHashOwnerName, []byte(rdata.Salt)...))
			nextHashOwnerName = digest[:]
		}
	}
	return nextHashOwnerName
}

func (rdata *DNSRDATANSEC3) Encode() []byte {
	bytesArray := make([]byte, 0)
	bytesArray = append(bytesArray, uint8(rdata.HashAlgorithm))
	bytesArray = append(bytesArray, uint8(rdata.Flags))
	bytesArray = append(bytesArray, byte(rdata.Iterations>>8), byte(rdata.Iterations))
	if rdata.SaltLength == 0 {
		bytesArray = append(bytesArray, uint8(len([]byte(rdata.Salt))))
	} else {
		bytesArray = append(bytesArray, rdata.SaltLength)
	}
	bytesArray = append(bytesArray, []byte(rdata.Salt)...)
	nextHashOwnerName := rdata.HashOwnerName(rdata.NextHashedOwnerName)
	if rdata.HashLength == 0 {
		bytesArray = append(bytesArray, uint8(len(nextHashOwnerName)))
	} else {
		bytesArray = append(bytesArray, rdata.HashLength)
	}
	bytesArray = append(bytesArray, nextHashOwnerName...)
	typeBitMaps := EncodeTypeBitMaps(rdata.TypeBitMaps)
	bytesArray = append(bytesArray, typeBitMaps...)
	return bytesArray
}

func (rdata *DNSRDATANSEC3) EncodeToBuffer(buffer []byte) (int, error) {
	saltBytes := []byte(rdata.Salt)
	nextHashOwnerName := rdata.HashOwnerName(rdata.NextHashedOwnerName)
	typeBitMaps := EncodeTypeBitMaps(rdata.TypeBitMaps)
	size := 6 + len(saltBytes) + len(nextHashOwnerName) + len(typeBitMaps)
	if len(buffer) < size {
		return -1, fmt.Errorf("buffer length %d is less than NSEC3 RDATA size %d", len(buffer), size)
	}
	buffer[0] = byte(rdata.HashAlgorithm)
	buffer[1] = uint8(rdata.Flags)
	binary.BigEndian.PutUint16(buffer[2:], rdata.Iterations)
	if rdata.SaltLength == 0 {
		buffer[4] = byte(len(saltBytes))
	} else {
		buffer[4] = rdata.SaltLength
	}
	copy(buffer[5:], saltBytes)
	if rdata.HashLength == 0 {
		buffer[5+len(saltBytes)] = byte(len(nextHashOwnerName))
	} else {
		buffer[5+len(saltBytes)] = rdata.HashLength
	}
	buffer[6+len(saltBytes)] = byte(len(nextHashOwnerName))
	copy(buffer[7+len(saltBytes):], nextHashOwnerName)
	copy(buffer[7+len(saltBytes)+len(nextHashOwnerName):], typeBitMaps)
	return size, nil
}

func (rdata *DNSRDATANSEC3) DecodeFromBuffer(buffer []byte, offset int, rdLen int) (int, error) {
	var err error
	var rdEnd = offset + rdLen
	if rdLen < 6 {
		return -1, fmt.Errorf("method DNSRDATANSEC3 DecodeFromBuffer failed: NSEC3 RDATA size %d is less than 6", rdLen)
	}
	if len(buffer) < rdEnd {
		return -1, fmt.Errorf("method DNSRDATANSEC3 DecodeFromBuffer failed: buffer length %d is less than offset %d + NSEC3 RDATA size %d", len(buffer), offset, rdata.Size())
	}
	rdata.HashAlgorithm = DNSSECDigestType(buffer[offset])
	rdata.Flags = NSEC3Flags(buffer[offset+1])
	rdata.Iterations = binary.BigEndian.Uint16(buffer[offset+2:])
	rdata.SaltLength = buffer[offset+4]
	rdata.Salt = string(buffer[offset+5 : offset+5+int(rdata.SaltLength)])
	if err != nil {
		return -1, fmt.Errorf("method DNSRDATANSEC3 DecodeFromBuffer failed: decode NSEC3 Salt failed.\n%v", err)
	}
	offset += 5 + int(rdata.SaltLength)
	rdata.HashLength = buffer[offset]
	rdata.NextHashedOwnerName = base32.StdEncoding.EncodeToString(buffer[offset+1 : offset+1+int(rdata.HashLength)])
	if err != nil {
		return -1, fmt.Errorf("method DNSRDATANSEC3 DecodeFromBuffer failed: decode NSEC3 Next Hashed Owner Name failed.\n%v", err)
	}
	rdata.TypeBitMaps = DecodeTypeBitMaps(buffer[offset+1+int(rdata.HashLength) : rdEnd])
	return rdEnd, nil
}

// OPT RDATA Wire Format
// 1 1 1 1 1 1 1 1 1 1 2 2 2 2 2 2 2 2 2 2 3 3
// +0 (MSB)                            +1 (LSB)
// +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
// |                          OPTION-CODE                          |
// +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
// |                         OPTION-LENGTH                         |
// +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
// |                                                               |
// /                          OPTION-DATA                          /
// /                                                               /
// +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
type DNSRDATAOPT struct {
	OPTOptions []DNSRDATAOPTOPTION
}

func (rdata *DNSRDATAOPT) Type() DNSType {
	return DNSRRTypeOPT
}

func (rdata *DNSRDATAOPT) Size() int {
	size := 0
	for _, option := range rdata.OPTOptions {
		size += option.Size()
	}
	return size
}

func (rdata *DNSRDATAOPT) String() string {
	str := "### RDATA Section ###\n"
	for i, option := range rdata.OPTOptions {
		str += fmt.Sprintf("### OPT Option %d ###\n", i)
		str += option.String()
	}
	return str
}

func (rdata *DNSRDATAOPT) Equal(rr DNSRRRDATA) bool {
	rropt, ok := rr.(*DNSRDATAOPT)
	if !ok {
		return false
	}
	if len(rdata.OPTOptions) != len(rropt.OPTOptions) {
		return false
	}
	for i := range rdata.OPTOptions {
		if !rdata.OPTOptions[i].Equal(&rropt.OPTOptions[i]) {
			return false
		}
	}
	return true
}

func (rdata *DNSRDATAOPT) Encode() []byte {
	var buf []byte
	for _, opt := range rdata.OPTOptions {
		buf = append(buf, opt.Encode()...)
	}
	return buf
}

func (rdata *DNSRDATAOPT) EncodeToBuffer(buffer []byte) (int, error) {
	offset := 0
	for _, opt := range rdata.OPTOptions {
		n, err := opt.EncodeToBuffer(buffer[offset:])
		if err != nil {
			return -1, err
		}
		offset += n
	}
	return offset, nil
}

func (rdata *DNSRDATAOPT) DecodeFromBuffer(buffer []byte, offset int, rdLen int) (int, error) {
	rdEnd := offset + rdLen
	if len(buffer) < rdEnd {
		return -1, fmt.Errorf("method DNSRDATAOPT DecodeFromBuffer failed: buffer length %d is less than offset %d + OPT RDATA size %d", len(buffer), offset, rdLen)
	}

	currentOffset := offset
	rdata.OPTOptions = make([]DNSRDATAOPTOPTION, 0)

	for currentOffset < rdEnd {
		if currentOffset+4 > rdEnd {
			return -1, fmt.Errorf("method DNSRDATAOPT DecodeFromBuffer failed: truncated option header at offset %d", currentOffset)
		}
		// Peek length to determine option size
		optLen := binary.BigEndian.Uint16(buffer[currentOffset+2:])
		totalOptLen := 4 + int(optLen)

		if currentOffset+totalOptLen > rdEnd {
			return -1, fmt.Errorf("method DNSRDATAOPT DecodeFromBuffer failed: truncated option data at offset %d, expected length %d", currentOffset, totalOptLen)
		}

		var option DNSRDATAOPTOPTION
		newOffset, err := option.DecodeFromBuffer(buffer, currentOffset, totalOptLen)
		if err != nil {
			return -1, err
		}
		rdata.OPTOptions = append(rdata.OPTOptions, option)
		currentOffset = newOffset
	}
	return rdEnd, nil
}

type DNSRDATAOPTOPTION struct {
	OptionCode   uint16
	OptionLength uint16
	OptionData   []byte
}

func (rdata *DNSRDATAOPTOPTION) Size() int {
	return 4 + len(rdata.OptionData)
}

func (rdata *DNSRDATAOPTOPTION) String() string {
	return fmt.Sprint(
		"### RDATA Section ###\n",
		"Option Code: ", rdata.OptionCode,
		"\nOption Length: ", rdata.OptionLength,
		"\nOption Data: ", rdata.OptionData,
	)
}

func (rdata *DNSRDATAOPTOPTION) Equal(option *DNSRDATAOPTOPTION) bool {

	return rdata.OptionCode == option.OptionCode &&
		rdata.OptionLength == option.OptionLength &&
		bytes.Equal(rdata.OptionData, option.OptionData)
}

func (rdata *DNSRDATAOPTOPTION) Encode() []byte {
	bytesArray := make([]byte, rdata.Size())
	binary.BigEndian.PutUint16(bytesArray, rdata.OptionCode)
	binary.BigEndian.PutUint16(bytesArray[2:], rdata.OptionLength)
	copy(bytesArray[4:], rdata.OptionData)
	return bytesArray
}

func (rdata *DNSRDATAOPTOPTION) EncodeToBuffer(buffer []byte) (int, error) {
	if len(buffer) < rdata.Size() {
		return -1, fmt.Errorf("method DNSRDATAOPTOPTION EncodeToBuffer failed: buffer length %d is less than OPT RDATA size %d", len(buffer), rdata.Size())
	}
	binary.BigEndian.PutUint16(buffer, rdata.OptionCode)
	binary.BigEndian.PutUint16(buffer[2:], rdata.OptionLength)
	copy(buffer[4:], rdata.OptionData)
	return rdata.Size(), nil
}

func (rdata *DNSRDATAOPTOPTION) DecodeFromBuffer(buffer []byte, offset int, rdLen int) (int, error) {
	rdEnd := offset + rdLen
	if rdLen < 4 {
		return -1, fmt.Errorf("method DNSRDATAOPTOPTION DecodeFromBuffer failed: OPT RDATA size %d is less than 4", rdLen)
	}
	if len(buffer) < rdEnd {
		return -1, fmt.Errorf("method DNSRDATAOPTOPTION DecodeFromBuffer failed: buffer length %d is less than offset %d + OPT RDATA size %d", len(buffer), offset, rdata.Size())
	}
	rdata.OptionCode = binary.BigEndian.Uint16(buffer[offset:])
	rdata.OptionLength = binary.BigEndian.Uint16(buffer[offset+2:])
	rdata.OptionData = make([]byte, rdLen-4)
	copy(rdata.OptionData, buffer[offset+4:rdEnd])
	return rdEnd, nil
}
