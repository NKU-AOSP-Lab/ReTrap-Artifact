package main

import (
	"fmt"
	"net"
	"retrap/xdns"
	"retrap/xperi"
	"strings"
)

// ReferralTrap generates a DNS referral response with multiple NS records and corresponding A records.
// If the queried name is a second-level domain (e.g., example.com), it returns numNS NS records in the Authority section
// and matching A records for each NS in the Additional section. Otherwise, it responds with a single A record in the Answer section.
// nthAddress returns the address that is n positions after base in its last
// octet. Every name server of a referral has its own address, so that the
// resolver has to try each of them in turn: the first numNS-1 name servers
// answer wrongly (wrongNSBase and the addresses after it), the last one
// answers correctly (rightNSIP).
func nthAddress(base net.IP, n int) net.IP {
	addr := make(net.IP, len(base))
	copy(addr, base)
	addr[len(addr)-1] += byte(n)
	return addr
}

func ReferralTrap(response *xdns.DNSMessage, role string, hostedDomain []string, numNS int, rightNSIP net.IP, wrongNSBase net.IP, collidedKSKNum int, collidedZSKNum int, collidedDSNum int, invalidSigNum int, isKeyTrue bool) {
	qName := strings.ToLower(response.Question[0].Name)
	qLabels := strings.Split(qName, ".")
	qType := response.Question[0].Type
	switch role {
	case "parent":
		upperDomain := xdns.GetUpperDomainName(qName)
		currentDomain := upperDomain
		delegatedDomain := qName
		contains := func(slice []string, item string) bool {
			for _, s := range slice {
				if s == item {
					return true
				}
			}
			return false
		}
		if contains(hostedDomain, upperDomain) && len(qLabels) > 2 {
			delegatedDomain = fmt.Sprintf("%s.%s", qLabels[len(qLabels)-2], qLabels[len(qLabels)-1])
		} else if qType == xdns.DNSRRTypeDS && len(qLabels) <= 3 {
			BasicTrap(response, rightNSIP, collidedKSKNum, collidedZSKNum, collidedDSNum, invalidSigNum, isKeyTrue)
			break
		}

		// Generate DS for the delegated domain
		ds := xperi.GenerateRRDS(
			delegatedDomain,
			xdns.DNSRDATADNSKEY{
				Flags:     xdns.DNSKEYFlagSecureEntryPoint,
				Protocol:  xdns.DNSKEYProtocolValue,
				Algorithm: primeKey.Algorithm,
				PublicKey: primeKey.PublicKey,
			},
			xdns.DNSSECDigestTypeSHA256,
		)
		dsSig := xperi.GenerateRRRRSIG(
			[]xdns.DNSResourceRecord{ds},
			primeKey.Algorithm,
			int(StartTime.UTC().Unix()+3600),
			int(StartTime.UTC().Unix()-3600),
			int(keyTag-1),
			currentDomain,
			primeKey.PrivateKey,
		)
		response.Authority = append(response.Authority, ds, dsSig)

		// Add numNS-1 NS records and corresponding A records
		for i := 1; i < numNS; i++ {
			nsname := fmt.Sprintf("ns%d.%s", i, delegatedDomain)

			// Create NS record for ns{i}.qName
			rr := xdns.DNSResourceRecord{
				Name:  qName,
				Type:  xdns.DNSRRTypeNS,
				Class: xdns.DNSClassIN,
				TTL:   86400,
				RDLen: 0, // Will be set by encoder
				RData: &xdns.DNSRDATANS{NSDNAME: nsname},
			}

			response.Authority = append(response.Authority, rr)

			// Create A record for ns{i}.qName
			rra := xdns.DNSResourceRecord{
				Name:  nsname,
				Type:  xdns.DNSRRTypeA,
				Class: xdns.DNSClassIN,
				TTL:   86400,
				RDLen: 4, // IPv4 address length
				RData: &xdns.DNSRDATAA{Address: nthAddress(wrongNSBase, i-1)},
			}
			response.Additional = append(response.Additional, rra)
		}

		nsname := fmt.Sprintf("ns%d.%s", numNS, qName)
		if !strings.HasPrefix(qName, "ns") {
			nsname = fmt.Sprintf("ns%d.%s", numNS, xdns.GetUpperDomainName(qName))
		}

		// Create NS record for ns{i}.qName
		rr := xdns.DNSResourceRecord{
			Name:  qName,
			Type:  xdns.DNSRRTypeNS,
			Class: xdns.DNSClassIN,
			TTL:   86400,
			RDLen: 0, // Will be set by encoder
			RData: &xdns.DNSRDATANS{NSDNAME: nsname},
		}

		response.Authority = append(response.Authority, rr)

		// Create A record for ns{i}.qName
		rra := xdns.DNSResourceRecord{
			Name:  nsname,
			Type:  xdns.DNSRRTypeA,
			Class: xdns.DNSClassIN,
			TTL:   86400,
			RDLen: 4, // IPv4 address length
			RData: &xdns.DNSRDATAA{Address: rightNSIP},
		}
		response.Additional = append(response.Additional, rra)

		// Mark the response as not authoritative
		response.Header.AA = false
	case "goodns":
		BasicTrap(response, rightNSIP, collidedKSKNum, collidedZSKNum, collidedDSNum, invalidSigNum, isKeyTrue)
	case "badns":
		if qType == xdns.DNSRRTypeDNSKEY {
			BasicTrap(response, wrongNSBase, collidedKSKNum, collidedZSKNum, collidedDSNum, invalidSigNum, isKeyTrue)
			break
		}
		WrongTrap(response, rightNSIP, collidedKSKNum, collidedZSKNum, collidedDSNum, invalidSigNum, isKeyTrue)
	}
}
