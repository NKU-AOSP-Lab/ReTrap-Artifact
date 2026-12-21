// Utility functions and structs that may be useful.
// You can use or refer to these functions and structs to implement custom Responser interfaces.
package utils

import (
	"fmt"
	"retrap/xdns"
)

// ParseQuery parses DNS query data.
// Parameters:
//   - query []byte: raw DNS query data
//
// Returns:
//   - xdns.DNSMessage: parsed DNS query message
//   - error: error info
func ParseQuery(query []byte) (xdns.DNSMessage, error) {
	qry := xdns.DNSMessage{}
	_, err := qry.DecodeFromBuffer(query, 0)
	if err != nil {
		return xdns.DNSMessage{}, fmt.Errorf("Error decoding query: %v", err)
	}
	return qry, nil
}

// InitResponse initializes a DNS response message based on the query.
func InitResponse(qry xdns.DNSMessage) xdns.DNSMessage {
	return xdns.DNSMessage{
		Header: xdns.DNSHeader{
			ID:      qry.Header.ID,
			QR:      true, // Set as response
			OpCode:  qry.Header.OpCode,
			AA:      true,  // Authoritative answer
			TC:      false, // Not truncated
			RD:      false, // No recursion desired
			RA:      false, // Recursion not available
			Z:       0,
			RCode:   xdns.DNSResponseCodeNoErr,
			QDCount: qry.Header.QDCount,
			ANCount: 0,
			NSCount: 0,
			ARCount: 0,
		},
		Question:   qry.Question,
		Answer:     []xdns.DNSResourceRecord{},
		Authority:  []xdns.DNSResourceRecord{},
		Additional: []xdns.DNSResourceRecord{},
	}
}

// FixCount updates the count fields in the DNS response message.
func FixCount(resp *xdns.DNSMessage) {
	resp.Header.ANCount = uint16(len(resp.Answer))
	resp.Header.NSCount = uint16(len(resp.Authority))
	resp.Header.ARCount = uint16(len(resp.Additional))
}
