// standard.go defines some standard functions used by DNS.
// Currently includes encoding/decoding functions for <domain-name> and <character-string>.
// For details on <domain-name> and <character-string>, see RFC 1035 Section 3.3 Standard RRs.
//
// # <domain-name>
//
// Encoding <domain-name> accepts both absolute and relative domain names.
// Absolute domain names end with '.', relative domain names do not.
// Relative domain names are treated as absolute for encoding.
//
// Decoding <domain-name> always returns a relative domain name.
// If the domain is the root, returns ".".
//
// [RFC 1035] defines DNS domain names as a series of labels separated by '.'.
// Absolute domain names end with '.', relative domain names do not.
// Encoding format: each label's length + label content + 0x00.
//
// DNS domain names may use compression, i.e., pointers to other locations in the DNS message.
// Pointers are two bytes, high two bits are 11, low 14 bits are the offset:
// 0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// | 1 1 |                 OFFSET                  |
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// Three forms in DNS message:
//   - Label sequence ending with 0x00
//   - A pointer
//   - Label sequence ending with a pointer
// See RFC 1035 4.1.4 Message compression for details.
//
// # <character-string>
//
// [RFC 1035] defines DNS strings as a sequence of characters.
// Encoding format: string length (1 byte) + string content.
// Length 0 means empty string, max length is 255.

package xdns

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// GetDomainNameWireLen returns the encoded length of a domain name.
// Accepts both absolute and relative domain names; all are calculated as absolute.
func GetDomainNameWireLen(name *string) int {
	nameLength := len(*name)
	if (*name)[nameLength-1] == '.' {
		// Root domain
		if nameLength == 1 {
			return 1
		}
		return nameLength + 1
	}
	return nameLength + 2
}

// GetUpperDomainName returns the parent domain of the given domain name.
// If the input is the root domain (TLD), returns itself.
func GetUpperDomainName(name string) string {
	if name[0] == '.' {
		return name
	}
	if !strings.Contains(name, ".") {
		return "."
	}
	return name[strings.Index(name, ".")+1:]
}

// SplitDomainName splits a domain name string and returns a slice of labels.
// If the domain is the root, returns an empty slice.
func SplitDomainName(name string) []string {
	if name[0] == '.' {
		return []string{}
	}
	return strings.Split(name, ".")
}

// EncodeDomainName encodes a domain name string and returns the encoded byte slice.
// Accepts both absolute and relative domain names; output always ends with '.' (0x00).
func EncodeDomainName(name *string) []byte {
	encodedLen := GetDomainNameWireLen(name)
	byteArray := make([]byte, encodedLen)

	// Root domain, return 0x00
	if encodedLen == 1 {
		byteArray[0] = 0x00
		return byteArray
	}

	labelLength := 0
	for index := range *name {
		if (*name)[index] == '.' {
			byteArray[index-labelLength] = byte(labelLength)
			copy(byteArray[index-labelLength+1:], (*name)[index-labelLength:index])
			labelLength = 0
		} else {
			labelLength++
		}
	}
	if labelLength != 0 {
		byteArray[encodedLen-labelLength-2] = byte(labelLength)
		copy(byteArray[encodedLen-labelLength-1:], (*name)[len(*name)-labelLength:])
	}
	return byteArray
}

// EncodeDomainNameToBuffer encodes a domain name into the provided buffer.
// Returns encoded length and error info. If error, returns -1 and error.
func EncodeDomainNameToBuffer(name *string, buffer []byte) (int, error) {
	encodedLen := GetDomainNameWireLen(name)
	if len(buffer) < encodedLen {
		return -1, fmt.Errorf(
			"EncodeDomainNameToBuffer Error: buffer is too small, require %d byte size, but got %d",
			encodedLen, len(buffer))
	}

	if encodedLen == 1 {
		buffer[0] = 0x00
		return 1, nil
	}

	labelLength := 0
	for index := range *name {
		if (*name)[index] == '.' {
			buffer[index-labelLength] = byte(labelLength)
			copy(buffer[index-labelLength+1:], (*name)[index-labelLength:index])
			labelLength = 0
		} else {
			labelLength++
		}
	}
	if labelLength != 0 {
		buffer[encodedLen-labelLength-2] = byte(labelLength)
		copy(buffer[encodedLen-labelLength-1:], (*name)[len(*name)-labelLength:])
	}
	return encodedLen, nil
}

const (
	NamePointerFlag = 0xC0
)

// DecodeDomainName decodes a domain name from a byte slice and returns the decoded name.
// Returns a relative domain name (does not end with '.'). If root, returns ".".
func DecodeDomainName(data []byte) string {
	var name string
	nameLength := 0
	for ; data[nameLength] != 0x00; nameLength++ {
		labelLength := int(data[nameLength])
		name += string(data[nameLength+1:nameLength+1+labelLength]) + "."
		nameLength += labelLength
	}
	// 去掉最后的'.'
	if nameLength != 0 {
		return name[:len(name)-1]
	} else {
		return "."
	}
}

// DecodeDomainNameFromBuffer decodes a domain name from a DNS message buffer at the given offset.
// Returns decoded name, new offset, and error info. If error, returns empty string, -1, and error.
func DecodeDomainNameFromBuffer(data []byte, offset int) (string, int, error) {
	name := make([]byte, 0, 32)
	nameLength := 0
	dataLength := len(data)

	if dataLength < offset+1 {
		return "", -1, fmt.Errorf(
			"function DecodeDomainNameFromBuffer error:\nbuffer is too small, require %d byte size, but got %d",
			offset+1, dataLength)
	}

	for ; data[offset+nameLength] != 0x00; nameLength++ {
		labelLength := int(data[offset+nameLength])
		if labelLength >= 0xC0 {
			// Pointer to another location
			pointer := int(data[offset+nameLength])<<8 + int(data[offset+nameLength+1])
			pointer &= 0x3FFF
			decodedName, _, err := DecodeDomainNameFromBuffer(data, pointer)
			if err != nil {
				return "", -1, err
			}
			name = append(name, []byte(decodedName)...)
			return string(name), offset + nameLength + 2, nil
		}

		if dataLength < offset+nameLength+labelLength+1 {
			return "", -1, fmt.Errorf(
				"function DecodeDomainNameFromBuffer failed:\nbuffer is too small, require %d byte size, but got %d",
				offset+nameLength+1+labelLength, dataLength)
		}

		name = append(name, data[offset+nameLength+1:offset+nameLength+1+labelLength]...)
		name = append(name, '.')
		nameLength += labelLength
	}
	// 去掉最后的'.'
	if nameLength != 0 {
		name = name[:len(name)-1]
	} else {
		return ".", offset + 1, nil
	}
	return string(name), offset + nameLength + 1, nil
}

// CountDomainNameLabels returns the number of labels in a domain name.
func CountDomainNameLabels(name *string) int {
	labelNum := 0
	nameLen := len(*name)
	if (*name)[nameLen-1] == '.' {
		nameLen--
	}
	for i := 0; i < nameLen; i++ {
		if (*name)[i] == '.' {
			labelNum++
		}
	}
	return labelNum + 1
}

// GetCharacterStrWireLen returns the encoded length of a DNS character string.
func GetCharacterStrWireLen(cStr *string) int {
	strLen := len(*cStr)
	if strLen == 0 {
		return 1
	}

	frags := (strLen + 254) / 255
	return strLen + frags
}

// EncodeCharacterStr encodes a string and returns the encoded byte slice.
func EncodeCharacterStr(cStr *string) []byte {
	strLen := len(*cStr)
	if strLen == 0 {
		return []byte{0x00}
	}

	encodedLen := GetCharacterStrWireLen(cStr)
	byteArray := make([]byte, encodedLen)

	rawTvlr := 0
	enTvlr := 0
	for rawTvlr+255 < strLen {
		byteArray[enTvlr] = 255
		copy(byteArray[enTvlr+1:], (*cStr)[rawTvlr:rawTvlr+255])
		rawTvlr += 255
		enTvlr += 256
	}
	if rawTvlr < strLen {
		byteArray[enTvlr] = byte(strLen - rawTvlr)
		copy(byteArray[enTvlr+1:], (*cStr)[rawTvlr:])
	}
	return byteArray
}

// EncodeCharacterStrToBuffer encodes a string into the provided buffer.
// Returns encoded length and error info.
func EncodeCharacterStrToBuffer(cStr *string, buffer []byte) (int, error) {
	encodedLen := GetCharacterStrWireLen(cStr)
	if len(buffer) < encodedLen {
		return -1, fmt.Errorf(
			"function EncodeCharacterStrToBuffer error: buffer is too small, require %d byte size, but got %d",
			encodedLen, len(buffer))
	}

	strLen := len(*cStr)
	if strLen == 0 {
		buffer[0] = 0x00
		return 1, nil
	}

	rawTvlr := 0
	enTvlr := 0
	for rawTvlr+255 < strLen {
		buffer[enTvlr] = 255
		copy(buffer[enTvlr+1:], (*cStr)[rawTvlr:rawTvlr+255])
		rawTvlr += 255
		enTvlr += 256
	}
	if rawTvlr < strLen {
		buffer[enTvlr] = byte(strLen - rawTvlr)
		copy(buffer[enTvlr+1:], (*cStr)[rawTvlr:])
	}
	return encodedLen, nil
}

// DecodeCharacterStr decodes a DNS character string from a byte slice and returns the decoded string.
func DecodeCharacterStr(data []byte) string {
	dLen := len(data)
	if dLen == 1 {
		return ""
	}

	rstBytes := make([]byte, dLen)

	rawTvlr := 0
	deTvlr := 0
	for rawTvlr < dLen {
		strLen := int(data[rawTvlr])
		copy(rstBytes[deTvlr:], data[rawTvlr+1:rawTvlr+strLen+1])
		rawTvlr += strLen + 1
		deTvlr += strLen
	}
	return string(rstBytes[:deTvlr])
}

func CanonicalizeDomainName(name *string) string {
	if (*name)[0] == '.' {
		return "."
	}
	return strings.ToLower(*name)
}

type ByCanonicalOrder []DNSResourceRecord

func (rrSet ByCanonicalOrder) Len() int {
	return len(rrSet)
}
func (rrSet ByCanonicalOrder) Swap(i, j int) {
	rrSet[i], rrSet[j] = rrSet[j], rrSet[i]
}
func (rrSet ByCanonicalOrder) Less(i, j int) bool {
	rdataBytesI := rrSet[i].RData.Encode()
	rdataBytesJ := rrSet[j].RData.Encode()
	return string(rdataBytesI) < string(rdataBytesJ)
}

func CanonicalSortRRSet(rrSet []DNSResourceRecord) {
	rrSetLen := len(rrSet)
	if rrSetLen == 0 {
		return
	}
	rrSet = ByCanonicalOrder(rrSet)
}

// CompressDNSMessage compresses a DNS message.
func CompressDNSMessage(msg []byte) ([]byte, error) {
	cMsg := make([]byte, 0, len(msg))
	// 从头部字段提取信息
	nQD := binary.BigEndian.Uint16(msg[4:6])
	nAN := binary.BigEndian.Uint16(msg[6:8])
	nNS := binary.BigEndian.Uint16(msg[8:10])
	nAR := binary.BigEndian.Uint16(msg[10:12])

	cMsg = append(cMsg, msg[:12]...)
	cOffset, mOffset := 12, 12

	nameMap := make(map[string]int)

	cFunc := func() error {
		name, nOffset, err := DecodeDomainNameFromBuffer(msg, mOffset)
		nLen := nOffset - mOffset
		if err != nil {
			return fmt.Errorf("DNSMessageCompression error: %s", err)
		}
		name = CanonicalizeDomainName(&name)
		if _, ok := nameMap[name]; !ok {
			nameMap[name] = cOffset
			cMsg = append(cMsg, msg[mOffset:mOffset+nLen]...)
			cOffset += nLen
			mOffset += nLen
		} else {
			ptr := 0xC000 | nameMap[name]
			cMsg = append(cMsg, byte(ptr>>8), byte(ptr&0xFF))
			cOffset += 2
			mOffset += nLen
		}
		return nil
	}

	// 处理查询部分
	for i := 0; i < int(nQD); i++ {
		// 压缩域名
		cFunc()
		// 处理其他字段
		cMsg = append(cMsg, msg[mOffset:mOffset+4]...)

		cOffset += 4
		mOffset += 4
	}
	// 处理其他部分
	for i := 0; i < int(nAN)+int(nNS)+int(nAR); i++ {
		err := cFunc()
		if err != nil {
			return cMsg, err
		}
		// 处理其他字段
		rdlen := binary.BigEndian.Uint16(msg[mOffset+8 : mOffset+10])
		cMsg = append(cMsg, msg[mOffset:mOffset+10+int(rdlen)]...)
		cOffset += 10 + int(rdlen)
		mOffset += 10 + int(rdlen)
	}

	return cMsg, nil
}
