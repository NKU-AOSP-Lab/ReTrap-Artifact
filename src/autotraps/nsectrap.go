// Package traps provides DNS trap functionality for testing and experimentation.
package main

import (
	"fmt"
	"strings"

	"retrap/xdns"
	"retrap/xperi"
)

// NSECTrap populates the DNS response with a chain of synthetic NSEC records for testing purposes.
// It generates numNSEC NSEC records with sequentially numbered domain names, plus a final record pointing to a fixed name.
//
// Parameters:
//
//	response: pointer to the DNSMessage to modify
//	numNSEC: number of NSEC records to generate in the chain
func NSECTrap(response *xdns.DNSMessage, numNSEC int, invalidSigNum int) {
	// Extract the query name from the DNS question section
	qName := strings.ToLower(response.Question[0].Name)
	// Get the parent (upper) domain name
	upperDomain := xdns.GetUpperDomainName(qName)

	soa := xdns.DNSResourceRecord{
		Name:  upperDomain,
		Type:  xdns.DNSRRTypeSOA,
		Class: xdns.DNSClassIN,
		TTL:   3600,
		RDLen: 0,
		RData: &xdns.DNSRDATASOA{
			MName:   "ns1." + upperDomain,
			RName:   "admin." + upperDomain,
			Serial:  1,
			Refresh: 7200,
			Retry:   3600,
			Expire:  1209600,
			Minimum: 3600,
		},
	}
	// Add the SOA record to the Authority section
	response.Authority = append(response.Authority, soa)

	iNSEC := xdns.DNSResourceRecord{
		Name:  upperDomain,
		Type:  xdns.DNSRRTypeNSEC,
		Class: xdns.DNSClassIN,
		TTL:   3600,
		RDLen: 0,
		RData: &xdns.DNSRDATANSEC{
			NextDomainName: fmt.Sprintf("010.%s", upperDomain),
			TypeBitMaps:    []xdns.DNSType{xdns.DNSRRTypeA, xdns.DNSRRTypeDNSKEY, xdns.DNSRRTypeDS},
		},
	}
	// Append the initial NSEC record to the Authority section
	response.Authority = append(response.Authority, iNSEC)

	// Generate a chain of NSEC records with sequentially numbered names
	for i := 1; i < numNSEC-1; i++ {
		// Create NSEC RDATA with the next domain name in the sequence
		rdata := xdns.DNSRDATANSEC{
			NextDomainName: fmt.Sprintf("0%d.", 10+i) + upperDomain,
			TypeBitMaps:    []xdns.DNSType{xdns.DNSRRTypeA}, // Only type A is set in the bitmap
		}
		rr := xdns.DNSResourceRecord{
			Name:  fmt.Sprintf("0%d.", 10+i-1) + upperDomain, // Current domain name
			Type:  xdns.DNSRRTypeNSEC,
			Class: xdns.DNSClassIN,
			TTL:   3600,
			RDLen: 0,
			RData: &rdata,
		}
		// Append the generated NSEC record to the Authority section
		response.Authority = append(response.Authority, rr)
	}

	// Add a final NSEC record pointing to a fixed name ("zzz.")
	lRDATA := xdns.DNSRDATANSEC{
		NextDomainName: "zzz." + upperDomain,
		TypeBitMaps:    []xdns.DNSType{xdns.DNSRRTypeA},
	}
	lNSEC := xdns.DNSResourceRecord{
		Name:  fmt.Sprintf("0%d.", 10+numNSEC) + upperDomain,
		Type:  xdns.DNSRRTypeNSEC,
		Class: xdns.DNSClassIN,
		TTL:   3600,
		RDLen: 0,
		RData: &lRDATA,
	}
	// Append the final NSEC record to the Authority section
	response.Authority = append(response.Authority, lNSEC)

	sigSet := []xdns.DNSResourceRecord{}
	for _, rr := range response.Authority {
		for i := 0; i < invalidSigNum; i++ {
			wRRsig := xperi.GenerateRandomRRRRSIG(
				[]xdns.DNSResourceRecord{rr},
				primeKey.Algorithm,
				uint32(StartTime.UTC().Unix()+3600),
				uint32(StartTime.UTC().Unix()-3600),
				keyTag-1,
				upperDomain,
			)
			sigSet = append(sigSet, wRRsig)
		}

		rrsig := xperi.GenerateRRRRSIG(
			[]xdns.DNSResourceRecord{rr},
			primeKey.Algorithm,
			int(StartTime.UTC().Unix()+3600),
			int(StartTime.UTC().Unix()-3600),
			int(keyTag-1),
			upperDomain,
			primeKey.PrivateKey,
		)
		sigSet = append(sigSet, rrsig)
	}
	response.Authority = append(response.Authority, sigSet...)

	response.Header.RCode = xdns.DNSResponseCodeNXDomain
}
