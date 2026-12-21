package main

import (
	"net"
	"retrap/xdns"
	"retrap/xperi"
	"strings"
)

// BogusTrap is a self-test: it answers with an A record whose RRSIG was made
// by a key that is not in the zone's DNSKEY RRset. A resolver with DNSSEC
// validation enabled must answer SERVFAIL; one without validation returns the
// record. The artifact uses it to check that validation is really switched on
// before any measurement is taken.
//
// BogusTrap answers with an A record signed by a freshly generated key that is
// not published in the zone, while keeping the advertised KeyTag of the zone's
// ZSK. Validation must fail.
func BogusTrap(response *xdns.DNSMessage, serverIP net.IP) {
	qName := strings.ToLower(response.Question[0].Name)
	upperDomain := xdns.GetUpperDomainName(qName)
	qClass := response.Question[0].Class

	rra := xdns.DNSResourceRecord{
		Name:  qName,
		Type:  xdns.DNSRRTypeA,
		Class: qClass,
		TTL:   3600,
		RDLen: 0,
		RData: &xdns.DNSRDATAA{Address: serverIP},
	}
	response.Answer = []xdns.DNSResourceRecord{rra}

	_, bogusPrivKey := xperi.GenerateRRDNSKEY(
		qName,
		xdns.DNSSECAlgorithmECDSAP384SHA384,
		xdns.DNSKEYFlagZoneKey,
	)

	rrsig := xperi.GenerateRRRRSIG(
		response.Answer,
		xdns.DNSSECAlgorithmECDSAP384SHA384,
		int(StartTime.UTC().Unix()+86400),
		int(StartTime.UTC().Unix()-3600),
		int(keyTag-1),
		upperDomain,
		bogusPrivKey,
	)
	response.Answer = append(response.Answer, rrsig)
}
