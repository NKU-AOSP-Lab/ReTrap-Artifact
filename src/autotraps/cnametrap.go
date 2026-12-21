// Package traps provides DNS trap functionality for testing and experimentation.
package main

import (
	"fmt"
	"net"
	"regexp"
	"retrap/xdns"
	"strconv"
	"strings"
)

// CNAMETrap responds with a CNAME chain of the specified length, ending with an A record.
//
// Parameters:
//
//	response: pointer to the DNSMessage to modify
//	lengthChain: desired length of the CNAME chain
//
// The function inspects the query name to determine the current CNAME chain length.
// If the chain is not yet at the desired length, it appends a new CNAME record pointing to the next name in the chain.
// When the chain reaches the specified length, it appends an A record as the final answer.
func CNAMETrap(response *xdns.DNSMessage, lengthChain int) {
	// Extract the query name and split into labels
	qName := strings.ToLower(response.Question[0].Name)
	qLabels := strings.Split(qName, ".")

	// Determine the current CNAME chain length from the first label
	cLength := 0
	cnamePattern := `cname(\d+)(.*)`
	re := regexp.MustCompile(cnamePattern)
	rawQname := qName

	matches := re.FindStringSubmatch(qLabels[0])
	if len(matches) == 3 {
		cLength, _ = strconv.Atoi(matches[1])
		rawQname = fmt.Sprintf("%s.%s", matches[2], strings.Join(qLabels[1:], "."))
	}

	if cLength < lengthChain {
		// Not yet at the desired chain length: add another CNAME
		cLength += 1

		// Construct the next CNAME target name
		nName := fmt.Sprintf("cname%d%s", cLength, rawQname)

		rr := xdns.DNSResourceRecord{
			Name:  qName,
			Type:  xdns.DNSRRTypeCNAME,
			Class: xdns.DNSClassIN,
			TTL:   86400,
			RDLen: 0,
			RData: &xdns.DNSRDATACNAME{CNAME: nName},
		}

		// Append the generated CNAME record to the response
		response.Answer = append(response.Answer, rr)
	} else {
		// Chain is complete: add a final A record
		rra := xdns.DNSResourceRecord{
			Name:  qName,
			Type:  xdns.DNSRRTypeA,
			Class: xdns.DNSClassIN,
			TTL:   86400,
			RDLen: 0,
			RData: &xdns.DNSRDATAA{Address: net.IPv4(10, 8, 8, 4)},
		}
		// Append the generated A record to the response
		response.Answer = append(response.Answer, rra)
	}
}
