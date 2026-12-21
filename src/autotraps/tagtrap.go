package main

import (
	"fmt"
	"math/rand"
	"net"
	"retrap/xdns"
	"retrap/xperi"
	"sort"
	"strings"
	"time"
)

// TagTrap populates the DNS response with synthetic DNSSEC records for testing tag collisions and randomness.
// Depending on the query type, it generates DNSKEY, DS, or RRSIG records with random or tagged values.
//
// Parameters:
//
//	response: pointer to the DNSMessage to modify
//	numDNSKEY: number of DNSKEY records to generate (if qType is DNSKEY)
//	numDS: number of DS records to generate (if qType is DS)
//	numRRSIG: number of RRSIG records to generate (for other types)
func TagTrap(response *xdns.DNSMessage, serverIP net.IP, numDNSKEY, numDS, numRRSIG int, collidedKSKNum int, collidedZSKNum int, collidedDSNum int, invalidSigNum int, isKeyTrue bool) {
	// Extract the query name and type from the DNS question section
	qName := strings.ToLower(response.Question[0].Name)
	upperDomain := xdns.GetUpperDomainName(qName)
	qClass := response.Question[0].Class
	// Generate a base DNSKEY record for use in synthetic responses
	qType := response.Question[0].Type

	switch qType {
	case xdns.DNSRRTypeA:
		rra := xdns.DNSResourceRecord{
			Name:  qName,
			Type:  xdns.DNSRRTypeA,
			Class: qClass,
			TTL:   3600,
			RDLen: 0,
			RData: &xdns.DNSRDATAA{Address: serverIP},
		}
		response.Answer = append(response.Answer, rra)
	case xdns.DNSRRTypeNS:
		rrns := xdns.DNSResourceRecord{
			Name:  qName,
			Type:  xdns.DNSRRTypeNS,
			Class: qClass,
			TTL:   3600,
			RDLen: 0,
			RData: &xdns.DNSRDATANS{NSDNAME: fmt.Sprintf("ns1.%s", qName)},
		}
		// Glue A record
		rra := xdns.DNSResourceRecord{
			Name:  fmt.Sprintf("ns1.%s", qName),
			Type:  xdns.DNSRRTypeA,
			Class: qClass,
			TTL:   3600,
			RDLen: 0,
			RData: &xdns.DNSRDATAA{Address: serverIP},
		}
		response.Authority = []xdns.DNSResourceRecord{rrns}
		response.Additional = []xdns.DNSResourceRecord{rra}
	case xdns.DNSRRTypeDNSKEY:
		keySet := []xdns.DNSResourceRecord{}
		if isKeyTrue {
			for i := collidedZSKNum; i >= 0; i-- {
				zsk := xdns.DNSResourceRecord{
					Name:  qName,
					Type:  xdns.DNSRRTypeDNSKEY,
					Class: qClass,
					TTL:   3600,
					RDLen: 0,
					RData: &xdns.DNSRDATADNSKEY{
						Flags:     xdns.DNSKEYFlagZoneKey,
						Protocol:  xdns.DNSKEYProtocolValue,
						Algorithm: keylist[i%len(keylist)].Algorithm,
						PublicKey: keylist[i%len(keylist)].PublicKey,
					},
				}
				keySet = append(keySet, zsk)
			}
			for i := collidedKSKNum; i >= 0; i-- {
				ksk := xdns.DNSResourceRecord{
					Name:  qName,
					Type:  xdns.DNSRRTypeDNSKEY,
					Class: qClass,
					TTL:   3600,
					RDLen: 0,
					RData: &xdns.DNSRDATADNSKEY{
						Flags:     xdns.DNSKEYFlagSecureEntryPoint,
						Protocol:  xdns.DNSKEYProtocolValue,
						Algorithm: keylist[i%len(keylist)].Algorithm,
						PublicKey: keylist[i%len(keylist)].PublicKey,
					},
				}
				keySet = append(keySet, ksk)
			}
		} else {
			zsk := xdns.DNSResourceRecord{
				Name:  qName,
				Type:  xdns.DNSRRTypeDNSKEY,
				Class: qClass,
				TTL:   3600,
				RDLen: 0,
				RData: &xdns.DNSRDATADNSKEY{
					Flags:     xdns.DNSKEYFlagZoneKey,
					Protocol:  xdns.DNSKEYProtocolValue,
					Algorithm: keylist[0].Algorithm,
					PublicKey: keylist[0].PublicKey,
				},
			}

			for i := 0; i < collidedZSKNum; i++ {
				wRdata := xperi.GenerateCollidedDNSKEY(*zsk.RData.(*xdns.DNSRDATADNSKEY), i+1)
				wZsk := xdns.DNSResourceRecord{
					Name:  qName,
					Type:  xdns.DNSRRTypeDNSKEY,
					Class: qClass,
					TTL:   3600,
					RDLen: 0,
					RData: &wRdata,
				}
				keySet = append(keySet, wZsk)
			}
			ksk := xdns.DNSResourceRecord{
				Name:  qName,
				Type:  xdns.DNSRRTypeDNSKEY,
				Class: qClass,
				TTL:   3600,
				RDLen: 0,
				RData: &xdns.DNSRDATADNSKEY{
					Flags:     xdns.DNSKEYFlagSecureEntryPoint,
					Protocol:  xdns.DNSKEYProtocolValue,
					Algorithm: primeKey.Algorithm,
					PublicKey: primeKey.PublicKey,
				},
			}
			for i := 0; i < collidedKSKNum; i++ {
				wRdata := xperi.GenerateCollidedDNSKEY(*ksk.RData.(*xdns.DNSRDATADNSKEY), i+1)
				wksk := xdns.DNSResourceRecord{
					Name:  qName,
					Type:  xdns.DNSRRTypeDNSKEY,
					Class: qClass,
					TTL:   3600,
					RDLen: 0,
					RData: &wRdata,
				}
				keySet = append(keySet, wksk)
			}

			keySet = append(keySet, zsk)
			keySet = append(keySet, ksk)

		}
		response.Answer = append(response.Answer, keySet...)
		// Generate numDNSKEY DNSKEY records, each with a unique tag
		for i := 1; i <= numDNSKEY-collidedZSKNum-collidedKSKNum; i++ {
			// Create a DNSKEY with a specific tag value
			randomKey, _ := xperi.GenerateRRDNSKEY(
				qName,
				xdns.DNSSECAlgorithmECDSAP384SHA384,
				xdns.DNSKEYFlagZoneKey,
			)
			// Append the generated DNSKEY record to the response
			response.Answer = append(response.Answer, randomKey)
		}
	case xdns.DNSRRTypeDS:
		ds := xperi.GenerateRRDS(
			qName,
			xdns.DNSRDATADNSKEY{
				Flags:     xdns.DNSKEYFlagSecureEntryPoint,
				Protocol:  xdns.DNSKEYProtocolValue,
				Algorithm: primeKey.Algorithm,
				PublicKey: primeKey.PublicKey,
			},
			xdns.DNSSECDigestTypeSHA256,
		)
		dsByte := ds.RData.(*xdns.DNSRDATADS).Digest
		for i := 0; i < collidedDSNum; i++ {
			wDS := xperi.GenerateRandomRRDS(
				qName,
				int(keyTag),
				primeKey.Algorithm,
				xdns.DNSSECDigestTypeSHA256,
			)
			wdsByte := wDS.RData.(*xdns.DNSRDATADS).Digest
			for string(wdsByte) >= string(dsByte) {
				wDS = xperi.GenerateRandomRRDS(
					qName,
					int(keyTag),
					primeKey.Algorithm,
					xdns.DNSSECDigestTypeSHA256,
				)
				wdsByte = wDS.RData.(*xdns.DNSRDATADS).Digest
			}

			response.Answer = append(response.Answer, wDS)
		}
		response.Answer = append(response.Answer, ds)

		// Generate numDS DS records with random key tags
		for i := 1; i <= numDS-collidedDSNum; i++ {
			randomDS := xperi.GenerateRandomRRDS(qName,
				rand.Intn(65535), // Random key tag
				xdns.DNSSECAlgorithmECDSAP384SHA384,
				xdns.DNSSECDigestTypeSHA384,
			)
			// Append the generated DS record to the response
			response.Answer = append(response.Answer, randomDS)
		}
	}

	signer := upperDomain
	usedTag := keyTag - 1
	usedKey := keylist[0]
	if len(response.Answer) > 0 {
		if response.Answer[0].Type == xdns.DNSRRTypeDNSKEY {
			signer = response.Answer[0].Name
			usedTag = keyTag
			usedKey = primeKey
		}

		rrset := append([]xdns.DNSResourceRecord{}, response.Answer...)
		sort.Sort(xdns.ByCanonicalOrder(rrset))
		sigSet := []xdns.DNSResourceRecord{}

		for i := 0; i < invalidSigNum; i++ {
			wRRsig := xperi.GenerateRandomRRRRSIG(
				rrset,
				primeKey.Algorithm,
				uint32(StartTime.UTC().Unix()+3600),
				uint32(StartTime.UTC().Unix()-3600),
				usedTag,
				signer,
			)
			sigSet = append(sigSet, wRRsig)
		}

		for i := 1; i <= numRRSIG; i++ {
			randomRRSIG := xperi.GenerateRandomRRRRSIG(
				rrset,
				xdns.DNSSECAlgorithmECDSAP384SHA384,
				uint32(time.Now().UTC().Unix()+3600), // Signature expiration
				uint32(time.Now().UTC().Unix()),      // Signature inception
				uint16(rand.Intn(65535)),             // Random key tag
				signer,
			)
			// Append the generated RRSIG record to the response
			sigSet = append(sigSet, randomRRSIG)
		}

		rrsig := xperi.GenerateRRRRSIG(
			rrset,
			primeKey.Algorithm,
			int(StartTime.UTC().Unix()+3600),
			int(StartTime.UTC().Unix()-3600),
			int(usedTag),
			signer,
			usedKey.PrivateKey,
		)
		sigSet = append(sigSet, rrsig)

		response.Answer = append(response.Answer, sigSet...)
	}

}
