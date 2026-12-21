// Copyright (c) 2024-2026 Zuyao Xu (TochusC), AOSP Lab, Nankai University.
// Licensed under the MIT License; see LICENSE in the repository root.

// dns.go defines the main message structure for the DNS protocol.
// DNS message structure is defined in RFC 1034 / RFC 1035.
// The top-level structure is DNSMessage, which contains DNSHeader, DNSQuestionSection, ResponseSection, etc.

package xdns

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// DNS message structure defined in RFC 1034 / RFC 1035
// +---------------------+
// |        Header       | // DNS message header: query ID, flags, counts for each section
// +---------------------+
// |       Question      | // DNS message question section: domain name and query type
// +---------------------+
// |        Answer       | // DNS message answer section: results of the query
// +---------------------+
// |      Authority      | // DNS message authority section: authoritative name servers
// +---------------------+
// |      Additional     | // DNS message additional section: extra information
// +---------------------+

// DNSMessage represents the DNS protocol message structure.
type DNSMessage struct {
	Header     DNSHeader          // DNS header
	Question   DNSQuestionSection // DNS question section
	Answer     DNSResponseSection // DNS answer section
	Authority  DNSResponseSection // DNS authority section
	Additional DNSResponseSection // DNS additional section
}

// DNS header encoding format
//  0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//  |                      ID                       |
//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//  |QR|   Opcode  |AA|TC|RD|RA|   Z    |   RCODE   |
//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//  |                    QDCOUNT                    |
//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//  |                    ANCOUNT                    |
//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//  |                    NSCOUNT                    |
//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//  |                    ARCOUNT                    |
//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+

// DNSHeader represents the header part of a DNS packet.
type DNSHeader struct {
	ID     uint16    // Query ID
	QR     bool      // 0: Query, 1: Response
	OpCode DNSOpCode // Operation code

	AA bool  // Authoritative Answer flag
	TC bool  // Truncated flag
	RD bool  // Recursion Desired flag
	RA bool  // Recursion Available flag
	Z  uint8 // Reserved field

	RCode   DNSResponseCode // Response code
	QDCount uint16          // Number of entries in question section
	ANCount uint16          // Number of resource records in answer section
	NSCount uint16          // Number of resource records in authority section
	ARCount uint16          // Number of resource records in additional section
}

// DNS question encoding format
//  0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//  |                                               |
//  /                                               /
//  /                      NAME                     /
//  |                                               |
//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//  |                      TYPE                     |
//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//  |                     CLASS                     |
//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+

// DNSQuestionSection represents the question section of a DNS message
type DNSQuestionSection []DNSQuestion

// DNSQuestion represents a DNS query question record
type DNSQuestion struct {
	Name  string
	Type  DNSType
	Class DNSClass
}

// DNS resource record encoding format
//  0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//  |                                               |
//  /                                               /
//  /                      NAME                     /
//  |                                               |
//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//  |                      TYPE                     |
//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//  |                     CLASS                     |
//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//  |                      TTL                      |
//  |                                               |
//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//  |                   RDLENGTH                    |
//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--|
//  /                     RDATA                     /
//  /                                               /
//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+

// DNSResponseSection represents the resource record section of a DNS response
type DNSResponseSection []DNSResourceRecord

// DNSResourceRecord represents a DNS resource record.
// If RDLen is set to 0, it will be encoded according to the actual size of RData.
type DNSResourceRecord struct {
	Name  string
	Type  DNSType
	Class DNSClass
	TTL   uint32
	RDLen uint16
	RData DNSRRRDATA
}

// DNSMessage related method definitions

// Size returns the exact (actual) size of the DNSMessage.
// Incorrect field values do not affect the calculation.
func (dnsMessage *DNSMessage) Size() int {
	size := dnsMessage.Header.Size()
	for _, question := range dnsMessage.Question {
		size += question.Size()
	}
	for _, answer := range dnsMessage.Answer {
		size += answer.Size()
	}
	for _, authority := range dnsMessage.Authority {
		size += authority.Size()
	}
	for _, additional := range dnsMessage.Additional {
		size += additional.Size()
	}
	return size
}

func (dnsMessage *DNSMessage) String() string {
	return fmt.Sprint(
		"### DNS Message ###\n",
		dnsMessage.Header.String(), "\n",
		"### DNS Question Section ###\n",
		dnsMessage.Question.String(),
		"### DNS Answer Section ###\n",
		dnsMessage.Answer.String(),
		"### DNS Authority Section ###\n",
		dnsMessage.Authority.String(),
		"### DNS Additional Section ###\n",
		dnsMessage.Additional.String(),
		"### DNS Message End ###",
	)
}

// Equal checks if two DNS messages are equal.
func (dnsMessage *DNSMessage) Equal(other *DNSMessage) bool {
	if dnsMessage.Header != other.Header {
		return false
	}
	if len(dnsMessage.Question) != len(other.Question) {
		return false
	}
	for i, question := range dnsMessage.Question {
		if question != other.Question[i] {
			return false
		}
	}
	if len(dnsMessage.Answer) != len(other.Answer) {
		return false
	}
	for i, answer := range dnsMessage.Answer {
		if answer != other.Answer[i] {
			return false
		}
	}
	if len(dnsMessage.Authority) != len(other.Authority) {
		return false
	}
	for i, authority := range dnsMessage.Authority {
		if authority != other.Authority[i] {
			return false
		}
	}
	if len(dnsMessage.Additional) != len(other.Additional) {
		return false
	}
	for i, additional := range dnsMessage.Additional {
		if additional != other.Additional[i] {
			return false
		}
	}
	return true
}

// Encode encodes the DNSMessage into a byte slice.
func (dnsMessage *DNSMessage) Encode() []byte {
	bytesArray := make([]byte, dnsMessage.Size())
	// Encode header
	offset, err := dnsMessage.Header.EncodeToBuffer(bytesArray)
	if err != nil {
		panic(fmt.Sprintln("method DNSMessage Encode error(Header):\n", err))
	}

	// Encode question section
	increment, err := dnsMessage.Question.EncodeToBuffer(bytesArray[offset:])
	offset += increment
	if err != nil {
		panic(fmt.Sprintln("method DNSMessage Encode error(Question Section):\n", err))
	}
	// Encode answer section
	increment, err = dnsMessage.Answer.EncodeToBuffer(bytesArray[offset:])
	offset += increment
	if err != nil {
		panic(fmt.Sprintln("method DNSMessage Encode error(Answer Section):\n", err))
	}

	// Encode authority section
	increment, err = dnsMessage.Authority.EncodeToBuffer(bytesArray[offset:])
	offset += increment
	if err != nil {
		panic(fmt.Sprintln("method DNSMessage Encode error(Authority Section):\n", err))
	}

	// Encode additional section
	increment, err = dnsMessage.Additional.EncodeToBuffer(bytesArray[offset:])
	offset += increment
	if err != nil {
		panic(fmt.Sprintln("method DNSMessage Encode error(Additional Section):\n", err))
	}

	// Encoding complete
	return bytesArray
}

// EncodeToBuffer encodes the DNSMessage into the provided buffer.
// Returns the number of bytes written and error info.
// If an error occurs, returns -1 and the error.
func (dnsMessage *DNSMessage) EncodeToBuffer(buffer []byte) (int, error) {
	// Encode header
	offset, err := dnsMessage.Header.EncodeToBuffer(buffer)
	if err != nil {
		return -1, errors.New("method DNSMessage EncodeToBuffer error: encode Header failed.\n" + err.Error())
	}

	// Encode question section
	for _, question := range dnsMessage.Question {
		increment, err := question.EncodeToBuffer(buffer[offset:])
		offset += increment
		if err != nil {
			return -1, errors.New("method DNSMessage EncodeToBuffer failed: encode Question failed.\n" + err.Error())
		}
	}

	// Encode answer section
	for _, answer := range dnsMessage.Answer {
		increment, err := answer.EncodeToBuffer(buffer[offset:])
		offset += increment
		if err != nil {
			return -1, errors.New("method DNSMessage EncodeToBuffer failed: encode Answer failed.\n" + err.Error())
		}
	}

	// Encode authority section
	for _, authority := range dnsMessage.Authority {
		increment, err := authority.EncodeToBuffer(buffer[offset:])
		offset += increment
		if err != nil {
			return -1, errors.New("method DNSMessage EncodeToBuffer error: encode Authority failed.\n" + err.Error())
		}
	}

	// Encode additional section
	for _, additional := range dnsMessage.Additional {
		increment, err := additional.EncodeToBuffer(buffer[offset:])
		offset += increment
		if err != nil {
			return -1, errors.New("method DNSMessage EncodeToBuffer failed: encode Additonal failed.\n" + err.Error())
		}
	}

	// Encoding complete
	return offset, nil
}

func (dnsMessage *DNSMessage) DecodeFromBuffer(buffer []byte, offset int) (int, error) {
	// Decode header
	offset, err := dnsMessage.Header.DecodeFromBuffer(buffer, offset)
	if err != nil {
		return -1, err
	}

	// Initialize DNSMessage sections according to header fields
	dnsMessage.Question = make(DNSQuestionSection, dnsMessage.Header.QDCount)
	dnsMessage.Answer = make(DNSResponseSection, dnsMessage.Header.ANCount)
	dnsMessage.Authority = make(DNSResponseSection, dnsMessage.Header.NSCount)
	dnsMessage.Additional = make(DNSResponseSection, dnsMessage.Header.ARCount)

	// Decode question section
	for i := 0; i < int(dnsMessage.Header.QDCount); i++ {
		offset, err = dnsMessage.Question[i].DecodeFromBuffer(buffer, offset)
		if err != nil {
			return -1, fmt.Errorf("method DNS Decode error: decode Question#%d, Offset:%d, failed:\n%s", i, offset, err)
		}
	}

	// Decode answer section
	for i := 0; i < int(dnsMessage.Header.ANCount); i++ {
		offset, err = dnsMessage.Answer[i].DecodeFromBuffer(buffer, offset)
		if err != nil {
			return -1, fmt.Errorf("method DNS Decode error: decode Answer#%d, Offset:%d, failed:\n%s", i, offset, err)
		}
	}

	// Decode authority section
	for i := 0; i < int(dnsMessage.Header.NSCount); i++ {
		offset, err = dnsMessage.Authority[i].DecodeFromBuffer(buffer, offset)
		if err != nil {
			return -1, fmt.Errorf("method DNS Decode error: decode Authority#%d, Offset:%d, failed:\n%s", i, offset, err)
		}
	}

	// Decode additional section
	for i := 0; i < int(dnsMessage.Header.ARCount); i++ {
		offset, err = dnsMessage.Additional[i].DecodeFromBuffer(buffer, offset)
		if err != nil {
			return -1, fmt.Errorf("method DNS Decode error: decode Additional#%d, Offset:%d, failed:\n%s", i, offset, err)
		}
	}

	// Decoding complete
	return offset, nil
}

// DNSHeader related method definitions

// Size returns the size of the DNS message header.
// Header size is fixed at 12 bytes.
func (dns *DNSHeader) Size() int {
	return 12
}

// String returns a human-readable string representation of the DNS message header.
func (dns *DNSHeader) String() string {
	return fmt.Sprint(
		"### DNS Header ###\n",
		"ID: ", dns.ID, "\n",
		"QR: ", dns.QR, "\n",
		"OpCode: ", dns.OpCode, "\n",
		"AA: ", dns.AA, "\n",
		"TC: ", dns.TC, "\n",
		"RD: ", dns.RD, "\n",
		"RA: ", dns.RA, "\n",
		"Z: ", dns.Z, "\n",
		"RCode: ", dns.RCode, "\n",
		"QDCount: ", dns.QDCount, "\n",
		"ANCount: ", dns.ANCount, "\n",
		"NSCount: ", dns.NSCount, "\n",
		"ARCount: ", dns.ARCount,
	)
}

// Encode encodes the DNS message header into a byte slice.
func (dns *DNSHeader) Encode() []byte {
	buffer := make([]byte, 12)
	binary.BigEndian.PutUint16(buffer, dns.ID)
	flags := uint16(0)
	if dns.QR {
		flags |= 1 << 15
	}
	flags |= uint16(dns.OpCode) << 11
	if dns.AA {
		flags |= 1 << 10
	}
	if dns.TC {
		flags |= 1 << 9
	}
	if dns.RD {
		flags |= 1 << 8
	}
	if dns.RA {
		flags |= 1 << 7
	}
	flags |= uint16(dns.RCode) & 0x0f
	binary.BigEndian.PutUint16(buffer[2:], flags)
	binary.BigEndian.PutUint16(buffer[4:], dns.QDCount)
	binary.BigEndian.PutUint16(buffer[6:], dns.ANCount)
	binary.BigEndian.PutUint16(buffer[8:], dns.NSCount)
	binary.BigEndian.PutUint16(buffer[10:], dns.ARCount)
	return buffer
}

// EncodeToBuffer encodes the DNS message header into the provided buffer.
// Returns the number of bytes written and error info.
// If an error occurs, returns -1 and the error.
func (dns *DNSHeader) EncodeToBuffer(buffer []byte) (int, error) {
	if len(buffer) < 12 {
		return -1, fmt.Errorf("buffer length %d is less than DNSHeader size 12", len(buffer))
	}
	binary.BigEndian.PutUint16(buffer, dns.ID)
	flags := uint16(0)
	if dns.QR {
		flags |= 1 << 15
	}
	flags |= uint16(dns.OpCode) << 11
	if dns.AA {
		flags |= 1 << 10
	}
	if dns.TC {
		flags |= 1 << 9
	}
	if dns.RD {
		flags |= 1 << 8
	}
	if dns.RA {
		flags |= 1 << 7
	}
	if dns.Z > 0 {
		flags |= uint16(dns.Z&0x07) << 4
	}
	flags |= uint16(dns.RCode) & 0x0f
	binary.BigEndian.PutUint16(buffer[2:], flags)
	binary.BigEndian.PutUint16(buffer[4:], dns.QDCount)
	binary.BigEndian.PutUint16(buffer[6:], dns.ANCount)
	binary.BigEndian.PutUint16(buffer[8:], dns.NSCount)
	binary.BigEndian.PutUint16(buffer[10:], dns.ARCount)
	return 12, nil
}

// DecodeFromBuffer decodes the DNS message header from the buffer.
// Takes buffer and offset as parameters.
// Returns the new offset and error info.
// If an error occurs, returns -1 and the error.
func (dnsHeader *DNSHeader) DecodeFromBuffer(buffer []byte, offset int) (int, error) {
	// 检查缓冲区长度
	if len(buffer) < offset+12 {
		return -1, fmt.Errorf("method DNSHeader DecodeFromBuffer failed: buffer length %d is less than DNSHeader size 12", len(buffer))
	}
	// 开始解码
	dnsHeader.ID = binary.BigEndian.Uint16(buffer[offset:])
	flags := binary.BigEndian.Uint16(buffer[offset+2:])
	dnsHeader.QR = flags>>15 == 1
	dnsHeader.OpCode = DNSOpCode((flags >> 11) & 0x0f)
	dnsHeader.AA = flags>>10&1 == 1
	dnsHeader.TC = flags>>9&1 == 1
	dnsHeader.RD = flags>>8&1 == 1
	dnsHeader.RA = flags>>7&1 == 1
	dnsHeader.Z = uint8((flags >> 4) & 0x07)
	dnsHeader.RCode = DNSResponseCode(flags & 0x0f)
	dnsHeader.QDCount = binary.BigEndian.Uint16(buffer[offset+4:])
	dnsHeader.ANCount = binary.BigEndian.Uint16(buffer[offset+6:])
	dnsHeader.NSCount = binary.BigEndian.Uint16(buffer[offset+8:])
	dnsHeader.ARCount = binary.BigEndian.Uint16(buffer[offset+10:])

	return offset + 12, nil
}

// DNSQuestion related method definitions

// Size returns the size of the DNS question section.
func (dnsQuestion *DNSQuestion) Size() int {
	return GetDomainNameWireLen(&dnsQuestion.Name) + 4
}

// String returns a human-readable string representation of the DNS question section.
func (dnsQuestion *DNSQuestion) String() string {
	return fmt.Sprint(
		"### DNS Question ###\n",
		"Name: ", dnsQuestion.Name, "\n",
		"Type: ", dnsQuestion.Type, "\n",
		"Class: ", dnsQuestion.Class,
	)
}

// Size returns the size of the DNS question section.
func (section DNSQuestionSection) Size() int {
	size := 0
	for _, question := range section {
		size += question.Size()
	}
	return size
}

// String returns a human-readable string representation of the DNS question section.
func (section DNSQuestionSection) String() string {
	var result string
	for _, question := range section {
		result += question.String() + "\n"
	}
	return result
}

// Equal checks if two DNS question sections are equal.
func (section DNSQuestionSection) Equal(other DNSQuestionSection) bool {
	if len(section) != len(other) {
		return false
	}
	for i, question := range section {
		if question != other[i] {
			return false
		}
	}
	return true
}

// Encode encodes the DNS question section into a byte slice.
func (section DNSQuestionSection) Encode() []byte {
	bytesArray := make([]byte, section.Size())
	offset := 0
	for qid, question := range section {
		increment, err := question.EncodeToBuffer(bytesArray[offset:])
		offset += increment
		if err != nil {
			panic(fmt.Sprintf("method DNSQuestionSection Encode failed: encode Question#%d failed:\n%s", qid, err))
		}
	}
	return bytesArray
}

// EncodeToBuffer encodes the DNS question section into the provided buffer.
// Returns the number of bytes written and error info.
// If an error occurs, returns -1 and the error.
func (section DNSQuestionSection) EncodeToBuffer(buffer []byte) (int, error) {
	offset := 0
	for qid, question := range section {
		increment, err := question.EncodeToBuffer(buffer[offset:])
		offset += increment
		if err != nil {
			return -1, fmt.Errorf("method DNSQuestionSection EncodeToBuffer failed: encode Question#%d failed:\n%s", qid, err)
		}
	}
	return offset, nil
}

// DecodeFromBuffer decodes the DNS question section from the buffer.
// Takes buffer and offset as parameters.
// Returns the new offset and error info.
// If an error occurs, returns -1 and the error.
func (dnsQuestion *DNSQuestion) DecodeFromBuffer(buffer []byte, offset int) (int, error) {
	var err error
	// 解码域名
	dnsQuestion.Name, offset, err = DecodeDomainNameFromBuffer(buffer, offset)
	if err != nil {
		return -1, fmt.Errorf("method DNSQuestion DecodeFromBuffer failed: decode Name failed.\n%s", err)
	}
	// 解码类型
	dnsQuestion.Type = DNSType(binary.BigEndian.Uint16(buffer[offset:]))
	// 解码类
	dnsQuestion.Class = DNSClass(binary.BigEndian.Uint16(buffer[offset+2:]))
	return offset + 4, nil
}

// Encode encodes the DNS question section into a byte slice.
func (dnsQuestion *DNSQuestion) Encode() []byte {
	buffer := make([]byte, dnsQuestion.Size())
	offset, err := EncodeDomainNameToBuffer(&dnsQuestion.Name, buffer)
	if err != nil {
		panic(fmt.Sprintf("method DNSQuestion Encode failed: encode Question name failed\n%s\n", err))
	}
	binary.BigEndian.PutUint16(buffer[offset:], uint16(dnsQuestion.Type))
	binary.BigEndian.PutUint16(buffer[offset+2:], uint16(dnsQuestion.Class))
	return buffer
}

// EncodeToBuffer encodes the DNS question section into the provided buffer.
// Returns the number of bytes written and error info.
// If an error occurs, returns -1 and the error.
func (dnsQuestion *DNSQuestion) EncodeToBuffer(buffer []byte) (int, error) {
	dqSize := dnsQuestion.Size()
	if len(buffer) < dqSize {
		return -1, fmt.Errorf("EncodeToBuffer failed: buffer length %d is less than DNSQuestion size %d", len(buffer), dqSize)
	}
	_, err := EncodeDomainNameToBuffer(&dnsQuestion.Name, buffer)
	if err != nil {
		return -1, err
	}
	binary.BigEndian.PutUint16(buffer[dqSize-4:], uint16(dnsQuestion.Type))
	binary.BigEndian.PutUint16(buffer[dqSize-2:], uint16(dnsQuestion.Class))
	return dqSize, nil
}

// Size returns the size of the DNS response section.
func (responseSection DNSResponseSection) Size() int {
	size := 0
	for _, record := range responseSection {
		size += record.Size()
	}
	return size
}

// String returns a human-readable string representation of the DNS response section.
func (responseSection DNSResponseSection) String() string {
	var result string
	for _, record := range responseSection {
		result += fmt.Sprintln(record.String())
	}
	return result
}

// Equal checks if two DNS response sections are equal.
func (responseSection DNSResponseSection) Equal(other DNSResponseSection) bool {
	if len(responseSection) != len(other) {
		return false
	}
	for i, record := range responseSection {
		if record != other[i] {
			return false
		}
	}
	return true
}

// Encode encodes the DNS response section into a byte slice.
func (responseSection DNSResponseSection) Encode() []byte {
	bytesArray := make([]byte, responseSection.Size())
	offset := 0
	for _, record := range responseSection {
		increment, err := record.EncodeToBuffer(bytesArray[offset:])
		offset += increment
		if err != nil {
			panic(fmt.Sprintf("method DNSResponseSection Encode failed: encode Record failed:\n%s\n", err))
		}
	}
	return bytesArray
}

// EncodeToBuffer encodes the DNS response section into the provided buffer.
// Returns the number of bytes written and error info.
// If an error occurs, returns -1 and the error.
func (responseSection DNSResponseSection) EncodeToBuffer(buffer []byte) (int, error) {
	offset := 0
	for _, record := range responseSection {
		increment, err := record.EncodeToBuffer(buffer[offset:])
		offset += increment
		if err != nil {
			return -1, err
		}
	}
	return offset, nil
}

// DecodeFromBuffer decodes the DNS response section from the buffer.
// Takes buffer and offset as parameters.
// Returns the new offset and error info.
// If an error occurs, returns -1 and the error.
func (responseSection DNSResponseSection) DecodeFromBuffer(buffer []byte, offset int) (int, error) {
	var err error
	for i := 0; i < len(responseSection); i++ {
		responseSection = append(responseSection, DNSResourceRecord{})
		offset, err = responseSection[i].DecodeFromBuffer(buffer, offset)
		if err != nil {
			return -1, err
		}
	}
	return offset, nil
}

// Size returns the exact size of the DNS resource record.
// RDLength field can be set to an incorrect value by the user.
func (rr *DNSResourceRecord) Size() int {
	return GetDomainNameWireLen(&rr.Name) + 10 + rr.RData.Size()
}

// String returns a human-readable string representation of the DNS resource record.
func (rr *DNSResourceRecord) String() string {
	return fmt.Sprint(
		"### DNS Resource Record ###\n",
		"Name:", rr.Name, "\n",
		"Type:", rr.Type, "\n",
		"Class:", rr.Class, "\n",
		"TTL:", rr.TTL, "\n",
		"RDLen:", rr.RDLen, "\n",
		"RData:\n", rr.RData.String(),
	)
}

// Encode encodes the DNS resource record into a byte slice.
func (rr *DNSResourceRecord) Encode() []byte {
	byteArray := make([]byte, rr.Size())
	offset, err := EncodeDomainNameToBuffer(&rr.Name, byteArray)
	if err != nil {
		panic(fmt.Sprintf("method DNSResourceRecord Encode failed: encode Name failed\n%s\n", err))
	}
	binary.BigEndian.PutUint16(byteArray[offset:], uint16(rr.Type))
	binary.BigEndian.PutUint16(byteArray[offset+2:], uint16(rr.Class))
	binary.BigEndian.PutUint32(byteArray[offset+4:], rr.TTL)
	rdLen, err := rr.RData.EncodeToBuffer(byteArray[offset+10:])
	if err != nil {
		panic(fmt.Sprintf("method DNSResourceRecord Encode failed: encode RDATA failed\n%s\n", err))
	}
	if rr.RDLen == 0 {
		binary.BigEndian.PutUint16(byteArray[offset+8:], uint16(rdLen))
	} else {
		binary.BigEndian.PutUint16(byteArray[offset+8:], rr.RDLen)
	}
	return byteArray
}

// EncodeToBuffer encodes the DNS resource record into the provided buffer.
// Takes buffer and offset as parameters.
// Returns the number of bytes written and error info.
// If an error occurs, returns -1 and the error.
func (rr *DNSResourceRecord) EncodeToBuffer(buffer []byte) (int, error) {
	offset, err := EncodeDomainNameToBuffer(&rr.Name, buffer)
	if err != nil {
		return -1, err
	}
	binary.BigEndian.PutUint16(buffer[offset:], uint16(rr.Type))
	binary.BigEndian.PutUint16(buffer[offset+2:], uint16(rr.Class))
	binary.BigEndian.PutUint32(buffer[offset+4:], rr.TTL)
	rdLen, err := rr.RData.EncodeToBuffer(buffer[offset+10:])
	if rr.RDLen == 0 {
		binary.BigEndian.PutUint16(buffer[offset+8:], uint16(rdLen))
	} else {
		binary.BigEndian.PutUint16(buffer[offset+8:], rr.RDLen)
	}

	if err != nil {
		err = errors.New("DNSResourceRecord EncodeToBuffer error:\n" + err.Error())
		return -1, err
	}
	return offset + 10 + rdLen, err
}

// DecodeFromBuffer decodes the DNS resource record from the buffer.
// Takes buffer and offset as parameters.
// Returns the new offset and error info.
// If an error occurs, returns -1 and the error.
func (rr *DNSResourceRecord) DecodeFromBuffer(buffer []byte, offset int) (int, error) {
	var err error
	// 解码域名
	name, offset, err := DecodeDomainNameFromBuffer(buffer, offset)
	if err != nil {
		return -1, err
	}
	rr.Name = name
	// 解码类型
	rr.Type = DNSType(binary.BigEndian.Uint16(buffer[offset:]))
	// 解码类
	rr.Class = DNSClass(binary.BigEndian.Uint16(buffer[offset+2:]))
	// 解码TTL
	rr.TTL = binary.BigEndian.Uint32(buffer[offset+4:])
	// 解码RDLen
	rr.RDLen = binary.BigEndian.Uint16(buffer[offset+8:])
	// 根据类型初始化 RData
	rr.RData = DNSRRRDATAFactory(rr.Type)
	// 解码RData
	offset, err = rr.RData.DecodeFromBuffer(buffer, offset+10, int(rr.RDLen))
	if err != nil {
		return -1, err
	}
	return offset, nil
}
