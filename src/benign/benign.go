package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"retrap/xdns"
	"retrap/xperi"
	"retrap/xserver"
	"retrap/xserver/utils"
)

// The benign authority serves the two zones the benign client queries:
//
//	nodnssec  unsigned. Every A query is answered with the server's address.
//	benign    signed with the zone's ECDSA P-384 KSK and ZSK (keys/). Every A
//	          query is answered with the server's address and an RRSIG; the
//	          DNSKEY RRset is served at the apex.
//
// The client queries w.<index>-<run>retrap.<zone>. Every name under a zone is
// answered, so each query is a cache miss unless the same name was queried
// before: the cached scenario warms the cache with a first run of the same
// names.

const (
	unsignedZone = "nodnssec"
	signedZone   = "benign"
	answerTTL    = 86400
	// Signatures are valid for 30 days from the start of the server, so that
	// a long session never runs into an expired signature.
	signatureValidity = 30 * 86400
)

// zoneKey is one key pair of the signed zone.
type zoneKey struct {
	algorithm  xdns.DNSSECAlgorithm
	publicKey  []byte
	privateKey []byte
	tag        uint16
}

func loadZoneKey(dir string, flags xdns.DNSKEYFlag) zoneKey {
	privateKey, err := os.ReadFile(filepath.Join(dir, "private_key"))
	if err != nil {
		log.Fatalf("read %s/private_key: %v", dir, err)
	}
	publicKey, err := os.ReadFile(filepath.Join(dir, "public_key"))
	if err != nil {
		log.Fatalf("read %s/public_key: %v", dir, err)
	}
	k := zoneKey{
		algorithm:  xdns.DNSSECAlgorithmECDSAP384SHA384,
		publicKey:  publicKey,
		privateKey: privateKey,
	}
	k.tag = xperi.CalculateKeyTag(xdns.DNSRDATADNSKEY{
		Flags:     flags,
		Protocol:  xdns.DNSKEYProtocolValue,
		Algorithm: k.algorithm,
		PublicKey: k.publicKey,
	})
	return k
}

// BenignResponser answers the two zones.
type BenignResponser struct {
	ResponseIP net.IP
	StartTime  time.Time
	KSK        zoneKey
	ZSK        zoneKey
}

func newBenignResponser(ip net.IP, keyDirectory string) *BenignResponser {
	b := &BenignResponser{
		ResponseIP: ip,
		StartTime:  StartTime,
		KSK:        loadZoneKey(filepath.Join(keyDirectory, "ksk"), xdns.DNSKEYFlagSecureEntryPoint),
		ZSK:        loadZoneKey(filepath.Join(keyDirectory, "zsk"), xdns.DNSKEYFlagZoneKey),
	}
	log.Printf("Benign authority on %s: zones %s (unsigned) and %s (signed, KSK tag %d, ZSK tag %d)",
		ip, unsignedZone, signedZone, b.KSK.tag, b.ZSK.tag)
	return b
}

// sign returns the RRSIG of one RRset of the signed zone.
func (b *BenignResponser) sign(rrset []xdns.DNSResourceRecord, key zoneKey) xdns.DNSResourceRecord {
	sorted := append([]xdns.DNSResourceRecord{}, rrset...)
	sort.Sort(xdns.ByCanonicalOrder(sorted))
	return xperi.GenerateRRRRSIG(sorted, key.algorithm,
		int(b.StartTime.UTC().Unix()+signatureValidity),
		int(b.StartTime.UTC().Unix()-3600),
		int(key.tag), signedZone, key.privateKey)
}

func (b *BenignResponser) addressRecord(name string, class xdns.DNSClass) xdns.DNSResourceRecord {
	return xdns.DNSResourceRecord{
		Name:  name,
		Type:  xdns.DNSRRTypeA,
		Class: class,
		TTL:   answerTTL,
		RData: &xdns.DNSRDATAA{Address: b.ResponseIP},
	}
}

// apexNS returns the NS RRset of a zone (signed for the signed zone) and the
// glue record of its name server. A resolver that minimises query names asks
// for it before the first query below the zone.
func (b *BenignResponser) apexNS(class xdns.DNSClass, signed bool) (answer, additional []xdns.DNSResourceRecord) {
	zone := unsignedZone
	if signed {
		zone = signedZone
	}
	nsName := "ns1." + zone
	ns := xdns.DNSResourceRecord{
		Name:  zone,
		Type:  xdns.DNSRRTypeNS,
		Class: class,
		TTL:   answerTTL,
		RData: &xdns.DNSRDATANS{NSDNAME: nsName},
	}
	if signed {
		answer = []xdns.DNSResourceRecord{ns, b.sign([]xdns.DNSResourceRecord{ns}, b.ZSK)}
	} else {
		answer = []xdns.DNSResourceRecord{ns}
	}
	additional = []xdns.DNSResourceRecord{b.addressRecord(nsName, class)}
	return answer, additional
}

func (b *BenignResponser) Response(connInfo xserver.ConnectionInfo) ([]byte, error) {
	qry, err := utils.ParseQuery(connInfo.Packet)
	if err != nil {
		return nil, fmt.Errorf("parse query: %w", err)
	}

	response := utils.InitResponse(qry)

	qType := qry.Question[0].Type
	qClass := qry.Question[0].Class
	qName := strings.ToLower(qry.Question[0].Name)
	labels := strings.Split(qName, ".")
	zone := labels[len(labels)-1]

	switch zone {
	case unsignedZone:
		switch {
		case qType == xdns.DNSRRTypeA:
			response.Answer = []xdns.DNSResourceRecord{b.addressRecord(qName, qClass)}
		case qType == xdns.DNSRRTypeNS && qName == unsignedZone:
			response.Answer, response.Additional = b.apexNS(qClass, false)
		default:
			response.Header.RCode = xdns.DNSResponseCodeNXDomain
		}

	case signedZone:
		switch {
		case qType == xdns.DNSRRTypeA:
			a := b.addressRecord(qName, qClass)
			response.Answer = []xdns.DNSResourceRecord{a, b.sign([]xdns.DNSResourceRecord{a}, b.ZSK)}
		case qType == xdns.DNSRRTypeNS && qName == signedZone:
			response.Answer, response.Additional = b.apexNS(qClass, true)
		case qType == xdns.DNSRRTypeDNSKEY && qName == signedZone:
			keys := []xdns.DNSResourceRecord{
				{
					Name:  signedZone,
					Type:  xdns.DNSRRTypeDNSKEY,
					Class: qClass,
					TTL:   answerTTL,
					RData: &xdns.DNSRDATADNSKEY{
						Flags:     xdns.DNSKEYFlagSecureEntryPoint,
						Protocol:  xdns.DNSKEYProtocolValue,
						Algorithm: b.KSK.algorithm,
						PublicKey: b.KSK.publicKey,
					},
				},
				{
					Name:  signedZone,
					Type:  xdns.DNSRRTypeDNSKEY,
					Class: qClass,
					TTL:   answerTTL,
					RData: &xdns.DNSRDATADNSKEY{
						Flags:     xdns.DNSKEYFlagZoneKey,
						Protocol:  xdns.DNSKEYProtocolValue,
						Algorithm: b.ZSK.algorithm,
						PublicKey: b.ZSK.publicKey,
					},
				},
			}
			sort.Sort(xdns.ByCanonicalOrder(keys))
			response.Answer = append(keys, b.sign(keys, b.KSK))
		default:
			response.Header.RCode = xdns.DNSResponseCodeNXDomain
		}

	default:
		response.Header.RCode = xdns.DNSResponseCodeRefused
	}

	utils.FixCount(&response)
	return encodeResponse(&response, connInfo), nil
}
