// Package traps provides DNS trap functionality for generating synthetic DNS responses.
package main

import (
	"fmt"
	"math/rand"
	"retrap/xdns"
	"strings"
)

// The owner name is lowercased before the RRset is signed. xdns signs the
// owner name as it is stored, and a resolver that randomizes the case of its
// query names (Knot Resolver does) would otherwise be verifying a signature
// over a name in the wrong case.

// RRSetTrap populates the DNS response with a large number of TXT records to simulate a large RRset.
// This is used to simulate large RRsets for testing DNS resolver behavior.
func RRSetTrap(response *xdns.DNSMessage, numRecords int, sizeRecord int) {

	// Add numRecords TXT records to the response.
	if numRecords > 0 && sizeRecord > 0 {
		for i := 0; i < numRecords; i++ {
			txtRecord := xdns.DNSResourceRecord{
				Name:  strings.ToLower(response.Question[0].Name), // Use the same name as the question
				Type:  xdns.DNSRRTypeTXT,
				Class: xdns.DNSClassIN,
				TTL:   3600,
				RDLen: 0, // Will be set by the DNS message encoder
				RData: &xdns.DNSRDATATXT{
					TXT: getRandomString(sizeRecord),
				},
			}
			response.Answer = append(response.Answer, txtRecord)
		}
	} else if numRecords > 0 {
		for i := 0; i < numRecords; i++ {
			txtRecord := xdns.DNSResourceRecord{
				Name:  strings.ToLower(response.Question[0].Name), // Use the same name as the question
				Type:  xdns.DNSRRTypeTXT,
				Class: xdns.DNSClassIN,
				TTL:   3600,
				RDLen: 0, // Will be set by the DNS message encoder
				RData: &xdns.DNSRDATATXT{
					TXT: fmt.Sprint(i),
				},
			}
			response.Answer = append(response.Answer, txtRecord)
		}
	} else if sizeRecord > 0 {
		// Add one large TXT record to the response.
		largeTxtRecord := xdns.DNSResourceRecord{
			Name:  strings.ToLower(response.Question[0].Name), // Use the same name as the question
			Type:  xdns.DNSRRTypeTXT,
			Class: xdns.DNSClassIN,
			TTL:   3600,
			RDLen: 0, // Will be set by the DNS message encoder
			RData: &xdns.DNSRDATATXT{
				TXT: getRandomString(sizeRecord),
			},
		}
		response.Answer = append(response.Answer, largeTxtRecord)
	}
}

// getRandomString returns a random alphanumeric string of the given size.
func getRandomString(size int) string {
	charset := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	charsetLen := len(charset)
	result := make([]byte, size)
	for i := range result {
		// Select a random character from the charset for each position.
		result[i] = charset[rand.Intn(charsetLen)]
	}
	return string(result)
}
