package main

import (
	"encoding/base64"
	"fmt"
	"log"
	"net"
	"os"
	"path"
	"retrap/xdns"
	"retrap/xperi"
	"retrap/xserver"
	"retrap/xserver/utils"
	"sort"
	"strconv"
	"strings"
)

// The root role serves a minimal signed root zone. It exists for resolvers
// that reach the testbed's zones through a root zone: Technitium always starts
// validation from the root trust anchors and cannot be configured with a
// trust anchor below the root, and Knot Resolver is configured with root
// hints and a root trust anchor as in the authors' environment. The root zone
// delegates the testbed's zones with their DS records.
//
// The zone is signed with its own ECDSA P-384 KSK and ZSK (keys_root/), not
// with the real root keys. A resolver using this role must therefore be
// pointed at it with root hints and must have the DS record of this root KSK
// as its root trust anchor (see containers/resolver/technitium/root-anchors.xml).
//
// Zone content, in canonical order:
//
//	.                    NS a.root-servers.net, DNSKEY, SOA
//	benign               NS ns1.benign, DS <benign KSK>
//	ns1.benign           A <benign authority>
//	nodnssec             NS ns1.nodnssec         (no DS: insecure delegation)
//	ns1.nodnssec         A <benign authority>
//	test                 NS ns1.test, DS <test KSK>
//	ns1.test             A <malicious authority>
//	trap                 NS ns1.trap, DS <test KSK>
//	ns1.trap             A <malicious authority>
//	txt                  NS ns1.txt              (no DS: insecure delegation)
//	ns1.txt              A <malicious authority>
//	a.root-servers.net   A <this server>
//
// Names that do not exist get NXDOMAIN with the SOA and the NSEC chain.

const (
	rootServerName = "a.root-servers.net"
	rootZoneName   = "."
)

// DNSKEY holds a DNSSEC key pair and algorithm.
type DNSKEY struct {
	PrivateKey []byte
	PublicKey  []byte
	Algorithm  xdns.DNSSECAlgorithm
}

// Root zone keys, loaded by loadRootKeys.
var (
	rootKSK    DNSKEY
	rootZSK    DNSKEY
	rootKSKTag uint16
	rootZSKTag uint16
)

// Public keys of the KSKs of the two signed zones the root zone delegates.
// Only the public part is needed: the root zone publishes their DS records.
var (
	benignKSK DNSKEY
	testKSK   DNSKEY
)

// Addresses of the delegated zones' name servers.
var (
	rootTestNSIP   = net.IPv4(10, 10, 1, 4)
	rootBenignNSIP = net.IPv4(10, 10, 4, 2)
)

// rootDelegation is one zone delegated from the root zone.
type rootDelegation struct {
	zone string
	nsIP net.IP
	ksk  *DNSKEY // nil: insecure delegation, no DS record
}

// rootDelegations is built by initRootDelegations once the keys are loaded.
var rootDelegations []rootDelegation

func initRootDelegations() {
	rootDelegations = []rootDelegation{
		{zone: "benign", nsIP: rootBenignNSIP, ksk: &benignKSK},
		{zone: "nodnssec", nsIP: rootBenignNSIP, ksk: nil},
		{zone: "test", nsIP: rootTestNSIP, ksk: &testKSK},
		{zone: "trap", nsIP: rootTestNSIP, ksk: &testKSK},
		{zone: "txt", nsIP: rootTestNSIP, ksk: nil},
	}
}

// RootResponser answers queries of the root zone.
type RootResponser struct {
	ServerIP net.IP
}

func newRootResponser(ip net.IP, rootKeyDirectory, benignKeyDirectory, testKeyFile, testNSIP, benignNSIP string) *RootResponser {
	loadRootKeys(rootKeyDirectory)
	loadBenignKSK(benignKeyDirectory)
	loadTestKSK(testKeyFile)
	if parsed := net.ParseIP(testNSIP); parsed != nil {
		rootTestNSIP = parsed
	}
	if parsed := net.ParseIP(benignNSIP); parsed != nil {
		rootBenignNSIP = parsed
	}
	initRootDelegations()
	log.Printf("Root zone on %s: KSK tag %d, ZSK tag %d; test/txt NS %s, benign/nodnssec NS %s",
		ip, rootKSKTag, rootZSKTag, rootTestNSIP, rootBenignNSIP)
	return &RootResponser{ServerIP: ip}
}

func (r *RootResponser) Response(connInfo xserver.ConnectionInfo) ([]byte, error) {
	qry, err := utils.ParseQuery(connInfo.Packet)
	if err != nil {
		return nil, fmt.Errorf("parse query: %w", err)
	}

	response := utils.InitResponse(qry)
	rootAnswer(&response, r.ServerIP)
	utils.FixCount(&response)
	return encodeResponse(&response, connInfo), nil
}

func keyTagOf(key DNSKEY, flags xdns.DNSKEYFlag) uint16 {
	return xperi.CalculateKeyTag(xdns.DNSRDATADNSKEY{
		Flags:     flags,
		Protocol:  xdns.DNSKEYProtocolValue,
		Algorithm: key.Algorithm,
		PublicKey: key.PublicKey,
	})
}

func kskRData(key DNSKEY) xdns.DNSRDATADNSKEY {
	return xdns.DNSRDATADNSKEY{
		Flags:     xdns.DNSKEYFlagSecureEntryPoint,
		Protocol:  xdns.DNSKEYProtocolValue,
		Algorithm: key.Algorithm,
		PublicKey: key.PublicKey,
	}
}

// loadRootKeys reads keys_root/ksk and keys_root/zsk.
func loadRootKeys(dir string) {
	read := func(name string) DNSKEY {
		priv, err := os.ReadFile(path.Join(dir, name, "private_key"))
		if err != nil {
			panic(err)
		}
		pub, err := os.ReadFile(path.Join(dir, name, "public_key"))
		if err != nil {
			panic(err)
		}
		return DNSKEY{PrivateKey: priv, PublicKey: pub, Algorithm: xdns.DNSSECAlgorithmECDSAP384SHA384}
	}
	rootKSK = read("ksk")
	rootZSK = read("zsk")
	rootKSKTag = keyTagOf(rootKSK, xdns.DNSKEYFlagSecureEntryPoint)
	rootZSKTag = keyTagOf(rootZSK, xdns.DNSKEYFlagZoneKey)
}

// loadBenignKSK reads the public key of the `benign` zone's KSK.
func loadBenignKSK(dir string) {
	pub, err := os.ReadFile(path.Join(dir, "ksk", "public_key"))
	if err != nil {
		panic(err)
	}
	benignKSK = DNSKEY{PublicKey: pub, Algorithm: xdns.DNSSECAlgorithmECDSAP384SHA384}
}

// loadTestKSK reads the public key of the `test` zone's KSK from its trust
// anchor file (`test. IN DNSKEY <flags> <protocol> <algorithm> <base64>`).
func loadTestKSK(file string) {
	data, err := os.ReadFile(file)
	if err != nil {
		panic(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 7 || fields[0] != "test." || fields[1] != "IN" || fields[2] != "DNSKEY" {
			continue
		}
		algorithm, err := strconv.Atoi(fields[5])
		if err != nil {
			panic(fmt.Sprintf("invalid algorithm in %s: %s", file, fields[5]))
		}
		pub, err := base64.StdEncoding.DecodeString(strings.Join(fields[6:], ""))
		if err != nil {
			panic(fmt.Sprintf("invalid public key in %s: %s", file, err))
		}
		testKSK = DNSKEY{PublicKey: pub, Algorithm: xdns.DNSSECAlgorithm(algorithm)}
		return
	}
	panic("no test. DNSKEY record in " + file)
}

func rootRR(name string, rrType xdns.DNSType, rdata xdns.DNSRRRDATA) xdns.DNSResourceRecord {
	return xdns.DNSResourceRecord{
		Name:  name,
		Type:  rrType,
		Class: xdns.DNSClassIN,
		TTL:   3600,
		RDLen: 0,
		RData: rdata,
	}
}

// rootSign signs one RRset of the root zone with the given key.
//
// This is xperi.GenerateRRRRSIG with one correction: the RRSIG labels field
// must be 0 for RRsets owned by the root, and xdns.CountDomainNameLabels
// counts the root as one label. Strict validators (Technitium among them)
// reject a root RRSIG whose labels field is 1.
func rootSign(rrset []xdns.DNSResourceRecord, key DNSKEY, tag uint16) xdns.DNSResourceRecord {
	sorted := append([]xdns.DNSResourceRecord{}, rrset...)
	sort.Sort(xdns.ByCanonicalOrder(sorted))

	owner := sorted[0].Name
	labels := uint8(xdns.CountDomainNameLabels(&owner))
	if owner == rootZoneName {
		labels = 0
	}

	rrsig := xdns.DNSRDATARRSIG{
		TypeCovered: sorted[0].Type,
		Algorithm:   key.Algorithm,
		Labels:      labels,
		OriginalTTL: sorted[0].TTL,
		Expiration:  uint32(StartTime.UTC().Unix() + 86400),
		Inception:   uint32(StartTime.UTC().Unix() - 3600),
		KeyTag:      tag,
		SignerName:  rootZoneName,
		Signature:   []byte{},
	}

	// signature = sign(RRSIG_RDATA | RR(1) | RR(2) | ...)
	plainLen := rrsig.Size()
	for _, rr := range sorted {
		plainLen += rr.Size()
	}
	plainText := make([]byte, plainLen)
	offset, err := rrsig.EncodeToBuffer(plainText)
	if err != nil {
		panic(fmt.Sprintf("failed to encode RRSIG RDATA: %s", err))
	}
	for _, rr := range sorted {
		increment, err := rr.EncodeToBuffer(plainText[offset:])
		if err != nil {
			panic(fmt.Sprintf("failed to encode RR: %s", err))
		}
		offset += increment
	}
	if offset != plainLen {
		panic("failed to encode RRset for signing: unexpected offset")
	}

	signature, err := xperi.DNSSECAlgorithmerFactory(key.Algorithm).Sign(plainText, key.PrivateKey)
	if err != nil {
		panic(fmt.Sprintf("failed to sign RRSIG: %s", err))
	}
	rrsig.Signature = signature

	return xdns.DNSResourceRecord{
		Name:  owner,
		Type:  xdns.DNSRRTypeRRSIG,
		Class: xdns.DNSClassIN,
		TTL:   3600,
		RDLen: uint16(rrsig.Size()),
		RData: &rrsig,
	}
}

func rootSOA() xdns.DNSResourceRecord {
	return rootRR(rootZoneName, xdns.DNSRRTypeSOA, &xdns.DNSRDATASOA{
		MName:   rootServerName,
		RName:   "hostmaster." + rootServerName,
		Serial:  1,
		Refresh: 7200,
		Retry:   3600,
		Expire:  1209600,
		Minimum: 3600,
	})
}

// canonicalNameLess orders two domain names as RFC 4034 section 6.1 does:
// label by label from the right; a name that is a suffix of another sorts
// first.
func canonicalNameLess(a, b string) bool {
	labels := func(name string) []string {
		if name == rootZoneName {
			return nil
		}
		return strings.Split(name, ".")
	}
	la, lb := labels(a), labels(b)
	for i, j := len(la)-1, len(lb)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if la[i] != lb[j] {
			return la[i] < lb[j]
		}
	}
	return len(la) < len(lb)
}

// rootNSECChain returns the NSEC records of the root zone in canonical order,
// each with its RRSIG. Together they cover every name that does not exist.
func rootNSECChain() []xdns.DNSResourceRecord {
	// Type bit maps in ascending type order.
	types := map[string][]xdns.DNSType{
		rootZoneName:   {xdns.DNSRRTypeNS, xdns.DNSRRTypeSOA, xdns.DNSRRTypeRRSIG, xdns.DNSRRTypeNSEC, xdns.DNSRRTypeDNSKEY},
		rootServerName: {xdns.DNSRRTypeA, xdns.DNSRRTypeRRSIG, xdns.DNSRRTypeNSEC},
	}
	names := []string{rootZoneName, rootServerName}
	for _, d := range rootDelegations {
		apex := []xdns.DNSType{xdns.DNSRRTypeNS}
		if d.ksk != nil {
			apex = append(apex, xdns.DNSRRTypeDS)
		}
		types[d.zone] = append(apex, xdns.DNSRRTypeRRSIG, xdns.DNSRRTypeNSEC)
		types["ns1."+d.zone] = []xdns.DNSType{xdns.DNSRRTypeA, xdns.DNSRRTypeRRSIG, xdns.DNSRRTypeNSEC}
		names = append(names, d.zone, "ns1."+d.zone)
	}
	sort.Slice(names, func(i, j int) bool { return canonicalNameLess(names[i], names[j]) })

	out := []xdns.DNSResourceRecord{}
	for i, name := range names {
		next := names[(i+1)%len(names)]
		nsec := rootRR(name, xdns.DNSRRTypeNSEC, &xdns.DNSRDATANSEC{
			NextDomainName: next,
			TypeBitMaps:    types[name],
		})
		out = append(out, nsec, rootSign([]xdns.DNSResourceRecord{nsec}, rootZSK, rootZSKTag))
	}
	return out
}

// rootNODATA returns the authority section for a name that exists but has no
// record of the requested type: SOA and the NSEC record of that name.
func rootNODATA(name string) []xdns.DNSResourceRecord {
	soa := rootSOA()
	out := []xdns.DNSResourceRecord{soa, rootSign([]xdns.DNSResourceRecord{soa}, rootZSK, rootZSKTag)}
	chain := rootNSECChain()
	for i := 0; i+1 < len(chain); i += 2 {
		if chain[i].Name == name {
			out = append(out, chain[i], chain[i+1])
			break
		}
	}
	return out
}

// rootNXDOMAIN returns the authority section for a name that does not exist.
func rootNXDOMAIN() []xdns.DNSResourceRecord {
	soa := rootSOA()
	out := []xdns.DNSResourceRecord{soa, rootSign([]xdns.DNSResourceRecord{soa}, rootZSK, rootZSKTag)}
	return append(out, rootNSECChain()...)
}

// rootAnswer fills the response for one query of the root zone.
func rootAnswer(response *xdns.DNSMessage, serverIP net.IP) {
	qName := strings.ToLower(response.Question[0].Name)
	qType := xdns.DNSType(response.Question[0].Type)
	if qName == "root" {
		qName = rootZoneName
	}

	rootNS := rootRR(rootZoneName, xdns.DNSRRTypeNS, &xdns.DNSRDATANS{NSDNAME: rootServerName})
	rootNSA := rootRR(rootServerName, xdns.DNSRRTypeA, &xdns.DNSRDATAA{Address: serverIP})

	switch qName {
	case rootZoneName:
		response.Header.AA = true
		switch qType {
		case xdns.DNSRRTypeDNSKEY:
			keys := []xdns.DNSResourceRecord{
				rootRR(rootZoneName, xdns.DNSRRTypeDNSKEY, &xdns.DNSRDATADNSKEY{
					Flags:     xdns.DNSKEYFlagSecureEntryPoint,
					Protocol:  xdns.DNSKEYProtocolValue,
					Algorithm: rootKSK.Algorithm,
					PublicKey: rootKSK.PublicKey,
				}),
				rootRR(rootZoneName, xdns.DNSRRTypeDNSKEY, &xdns.DNSRDATADNSKEY{
					Flags:     xdns.DNSKEYFlagZoneKey,
					Protocol:  xdns.DNSKEYProtocolValue,
					Algorithm: rootZSK.Algorithm,
					PublicKey: rootZSK.PublicKey,
				}),
			}
			response.Answer = append(keys, rootSign(keys, rootKSK, rootKSKTag))
		case xdns.DNSRRTypeNS:
			response.Answer = append([]xdns.DNSResourceRecord{rootNS}, rootSign([]xdns.DNSResourceRecord{rootNS}, rootZSK, rootZSKTag))
			response.Additional = []xdns.DNSResourceRecord{rootNSA}
		case xdns.DNSRRTypeSOA:
			soa := rootSOA()
			response.Answer = append([]xdns.DNSResourceRecord{soa}, rootSign([]xdns.DNSResourceRecord{soa}, rootZSK, rootZSKTag))
		default:
			response.Authority = rootNODATA(rootZoneName)
		}
		return

	case rootServerName:
		response.Header.AA = true
		if qType == xdns.DNSRRTypeA {
			response.Answer = append([]xdns.DNSResourceRecord{rootNSA}, rootSign([]xdns.DNSResourceRecord{rootNSA}, rootZSK, rootZSKTag))
		} else {
			response.Authority = rootNODATA(rootServerName)
		}
		return
	}

	for _, d := range rootDelegations {
		nsName := "ns1." + d.zone

		if qName == nsName {
			response.Header.AA = true
			if qType == xdns.DNSRRTypeA {
				rr := rootRR(qName, xdns.DNSRRTypeA, &xdns.DNSRDATAA{Address: d.nsIP})
				response.Answer = append([]xdns.DNSResourceRecord{rr}, rootSign([]xdns.DNSResourceRecord{rr}, rootZSK, rootZSKTag))
			} else {
				response.Authority = rootNODATA(qName)
			}
			return
		}

		if qName == d.zone {
			if qType == xdns.DNSRRTypeDS {
				// The parent is authoritative for the DS record.
				response.Header.AA = true
				if d.ksk != nil {
					ds := xperi.GenerateRRDS(qName, kskRData(*d.ksk), xdns.DNSSECDigestTypeSHA256)
					response.Answer = append([]xdns.DNSResourceRecord{ds}, rootSign([]xdns.DNSResourceRecord{ds}, rootZSK, rootZSKTag))
				} else {
					response.Authority = rootNODATA(qName)
				}
				return
			}

			// Referral: NS record (and the DS record for a signed zone), with glue.
			response.Header.AA = false
			nsRR := rootRR(qName, xdns.DNSRRTypeNS, &xdns.DNSRDATANS{NSDNAME: nsName})
			response.Authority = append([]xdns.DNSResourceRecord{nsRR}, rootSign([]xdns.DNSResourceRecord{nsRR}, rootZSK, rootZSKTag))
			if d.ksk != nil {
				ds := xperi.GenerateRRDS(qName, kskRData(*d.ksk), xdns.DNSSECDigestTypeSHA256)
				response.Authority = append(response.Authority, ds, rootSign([]xdns.DNSResourceRecord{ds}, rootZSK, rootZSKTag))
			}
			response.Additional = []xdns.DNSResourceRecord{
				rootRR(nsName, xdns.DNSRRTypeA, &xdns.DNSRDATAA{Address: d.nsIP}),
			}
			return
		}
	}

	response.Header.AA = true
	response.Header.RCode = xdns.DNSResponseCodeNXDomain
	response.Authority = rootNXDOMAIN()
}
