// Package main implements a DNS server with DNSSEC and various DNS trap mechanisms for testing and research.
//
// This server is designed for DNS security research, supporting DNSSEC signing, trap-based responses for specific TLDs,
// and flexible key management for testing collision and invalid signature scenarios.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path"
	"regexp"
	"retrap/xdns"
	"retrap/xperi"
	"retrap/xserver"
	"retrap/xserver/utils"
	"sort"
	"strings"
	"time"
)

var StartTime time.Time = time.Now()

var (
	trapRe         = regexp.MustCompile(`^ksk(\d+)zsk(\d+)ds(\d+)sig(\d+)tk(1|0)$`)
	rrsettrapRe    = regexp.MustCompile(`^n(\d+)s(\d+)$`)
	nsecTrapRe     = regexp.MustCompile(`^nsec(\d+)$`)
	tagtrapRe      = regexp.MustCompile(`^k(\d+)d(\d+)r(\d+)$`)
	cnameTrapRe    = regexp.MustCompile(`^cname(\d+)$`)
	referralTrapRe = regexp.MustCompile(`^ns(\d+)$`)
	// delegationTrapRe = regexp.MustCompile(`^w.*$`)
)

// ReTrapResponser implements the DNS response logic, including DNSSEC and trap mechanisms.
// It is responsible for handling all incoming DNS queries, applying trap logic, and signing responses as needed.
type ReTrapResponser struct {
	IsTCPEnabled    bool
	ServerIP        net.IP
	HostedDomain    []string
	KeyDirectory    string
	ServerRole      string
	ReplyDelay      time.Duration
	ResponserLogger *log.Logger
	StartTime       time.Time
	// // DNSSEC related data
	// DNSSECMap sync.Map
}

// List of loaded DNSKEYs (populated at startup)
var keylist []DNSKEY

type ByCanonicalOrder []DNSKEY

func (rrSet ByCanonicalOrder) Len() int {
	return len(rrSet)
}
func (rrSet ByCanonicalOrder) Swap(i, j int) {
	rrSet[i], rrSet[j] = rrSet[j], rrSet[i]
}
func (rrSet ByCanonicalOrder) Less(i, j int) bool {
	rdataBytesI := rrSet[i].PublicKey
	rdataBytesJ := rrSet[j].PublicKey
	return string(rdataBytesI) < string(rdataBytesJ)
}

// Trust anchor and default DNSKEY for DNSSEC validation
var primeKey DNSKEY
var keyTag uint16

// loadKey loads all DNSSEC keys from the given directory.
// It expects each subdirectory to contain a private_key and public_key file.
// Returns the number of keys loaded.
func loadKey(dir string) int {
	keys, err := os.ReadDir(dir)
	if err != nil {
		panic(err)
	}

	knum := 0
	for _, key := range keys {
		priv := path.Join(dir, key.Name(), "private_key")
		pub := path.Join(dir, key.Name(), "public_key")
		privKey, err := os.ReadFile(priv)
		if err != nil {
			panic(err)
		}
		pubKey, err := os.ReadFile(pub)
		if err != nil {
			panic(err)
		}
		keylist = append(keylist, DNSKEY{
			PrivateKey: privKey,
			PublicKey:  pubKey,
			Algorithm:  xdns.DNSSECAlgorithmECDSAP384SHA384,
		})
		knum++
	}

	sort.Sort(sort.Reverse(ByCanonicalOrder(keylist)))

	primeKey = keylist[0]

	keyTag = xperi.CalculateKeyTag(xdns.DNSRDATADNSKEY{
		Flags:     xdns.DNSKEYFlagSecureEntryPoint,
		Protocol:  xdns.DNSKEYProtocolValue,
		Algorithm: primeKey.Algorithm,
		PublicKey: primeKey.PublicKey,
	})

	return knum
}

// main initializes the DNSSEC keys, sets up the DNS server, and starts listening for queries.
// It loads all keys and starts the DNS server loop.
func main() {
	// Define command-line flags
	enableTCPFlag := flag.Bool("enable-tcp", true, "Enable TCP fallback for large responses")
	serverIPFlag := flag.String("server-ip", "10.10.1.4", "Server IP address")
	hostedDomainFlag := flag.String("hosted-domain", "test,trap,txt", "Hosted domains (comma-separated)")
	keyDirectoryFlag := flag.String("key-directory", "/usr/local/retrap/autotraps/keys", "Directory containing DNSSEC keys")
	serverRoleFlag := flag.String("role", "parent", "Server role: parent/badns/goodns")
	replyDelayFlag := flag.Duration("reply-delay", 0, "role goodns: wait this long before answering a query")

	flag.Parse()

	// Set variables from flags
	enableTCP := *enableTCPFlag
	serverIP := net.ParseIP(*serverIPFlag)
	hostedDomain := strings.Split(*hostedDomainFlag, ",")
	keyDirectory := *keyDirectoryFlag
	serverRole := *serverRoleFlag
	// Load all DNSSEC keys from the key directory
	knum := loadKey(keyDirectory)
	log.Printf("Loaded %d collided keys\n", knum)

	// Server configuration: listens on 10.10.1.4 (hardcoded for testbed use)
	var conf = xserver.DNSServerConfig{
		IsTCPEnabled: enableTCP,
		IP:           serverIP,
	}

	// Initialize the responder, which handles all DNS queries
	ReTrapResponser := &ReTrapResponser{
		IsTCPEnabled:    enableTCP,
		ServerIP:        serverIP,
		HostedDomain:    hostedDomain,
		KeyDirectory:    keyDirectory,
		ServerRole:      serverRole,
		ReplyDelay:      *replyDelayFlag,
		ResponserLogger: log.New(os.Stdout, "ReTrapResponser: ", log.LstdFlags),
	}

	// Create and start the DNS server
	var server = xserver.NewDNSServer(conf)
	server.Responer = ReTrapResponser
	server.Start()
}

// Response handles a single DNS query, applies trap logic, and returns the encoded DNS response.
// It also ensures DNSSEC chain of trust and signs the response if needed.
func (r *ReTrapResponser) Response(connInfo xserver.ConnectionInfo) ([]byte, error) {
	// Parse query information (extracts DNS question from packet)
	qry, err := utils.ParseQuery(connInfo.Packet)
	if err != nil {
		return []byte{}, err
	}

	// Initialize response message (creates a DNS response skeleton)
	response := utils.InitResponse(qry)

	// Normalize query name to lowercase (0x20 encoding for DNSSEC robustness)
	qName := strings.ToLower(qry.Question[0].Name)
	qType := qry.Question[0].Type
	qClass := qry.Question[0].Class
	r.ResponserLogger.Printf("Recive DNS Query from %s,Protocol: %s, Name: %s, Type: %s, Class: %s\n",
		connInfo.Address.String(), connInfo.Protocol, qName, qType, qClass)
	if os.Getenv("RETRAP_DEBUG_QUERY") != "" {
		r.ResponserLogger.Printf("Raw query (%d bytes): % x\n", len(connInfo.Packet), connInfo.Packet)
	}

	if qName == "." {
		qName = "root"
	}

	qLabels := strings.Split(qName, ".")
	upperDomain := xdns.GetUpperDomainName(qName)

	if len(qLabels) == 2 && strings.HasPrefix(qLabels[0], "_ta") {
		// Serve the trust anchor DNSKEY
		return []byte{}, errors.New("Not implemented")
	}

	// r.ResponserLogger.Printf("QLabels: %v, Len: %d\n", qLabels, len(qLabels))

	// Trap logic:   <random_id>.<attack_vector>-<dnssec_vector>-<trap_type>.<tld: test>
	sld := ""
	if len(qLabels) >= 2 {
		sld = qLabels[len(qLabels)-2]
	}

	vectors := strings.Split(sld, "-")
	if len(vectors) >= 3 {
		attack_vector := vectors[len(vectors)-3]
		dnssec_vector := vectors[len(vectors)-2]
		trap_type := vectors[len(vectors)-1]

		r.ResponserLogger.Printf("Trap Type: %s, Attack Vector: %s, DNSSEC Vector: %s\n",
			trap_type, attack_vector, dnssec_vector)

		collidedKSKNum := 0
		collidedZSKNum := 0
		collidedDSNum := 0
		invalidSigNum := 0
		isKeyTrue := false

		if trapRe.MatchString(dnssec_vector) == true {
			fmt.Sscanf(dnssec_vector, "ksk%dzsk%dds%dsig%dtk%t", &collidedKSKNum, &collidedZSKNum, &collidedDSNum, &invalidSigNum, &isKeyTrue)
		}

		r.ResponserLogger.Printf("DNSSEC Vector: CollidedKSKNum: %d, CollidedZSKNum: %d, CollidedDSNum: %d, InvalidSigNum: %d, IsKeyTrue: %t\n", collidedKSKNum, collidedZSKNum, collidedDSNum, invalidSigNum, isKeyTrue)

		switch trap_type {
		case "rrsettrap":
			if strings.HasPrefix(qLabels[0], attack_vector) {
				BasicTrap(&response, r.ServerIP, collidedKSKNum, collidedZSKNum, collidedDSNum, invalidSigNum, isKeyTrue)
				break
			} else if qType == xdns.DNSRRTypeTXT {

				rrsetTrapNumRecords := 0
				rrsetTrapSizeRecord := 0
				if rrsettrapRe.MatchString(attack_vector) == true {
					fmt.Sscanf(attack_vector, "n%ds%d", &rrsetTrapNumRecords, &rrsetTrapSizeRecord)
				}
				RRSetTrap(&response, rrsetTrapNumRecords, rrsetTrapSizeRecord)

				sort.Sort(xdns.ByCanonicalOrder(response.Answer))
			}
			BasicTrap(&response, r.ServerIP, collidedKSKNum, collidedZSKNum, collidedDSNum, invalidSigNum, isKeyTrue)
		case "tagtrap":
			tagTrapNumDNSKEY := 0
			tagTrapNumDS := 0
			tagTrapNumRRSIG := 0
			if tagtrapRe.MatchString(attack_vector) == true {
				fmt.Sscanf(attack_vector, "k%dd%dr%d", &tagTrapNumDNSKEY, &tagTrapNumDS, &tagTrapNumRRSIG)
			}
			TagTrap(&response, r.ServerIP, tagTrapNumDNSKEY, tagTrapNumDS, tagTrapNumRRSIG, collidedKSKNum, collidedZSKNum, collidedDSNum, invalidSigNum, isKeyTrue)
		case "nsectrap":
			if strings.HasPrefix(qLabels[0], attack_vector) || qType != xdns.DNSRRTypeA {
				BasicTrap(&response, r.ServerIP, collidedKSKNum, collidedZSKNum, collidedDSNum, invalidSigNum, isKeyTrue)
				break
			}
			nsecTrapNumRecords := 0
			if nsecTrapRe.MatchString(attack_vector) {
				fmt.Sscanf(attack_vector, "nsec%d", &nsecTrapNumRecords)
			}
			NSECTrap(&response, nsecTrapNumRecords, invalidSigNum)
		case "cnametrap":
			if len(qLabels) == 2 {
				BasicTrap(&response, r.ServerIP, collidedKSKNum, collidedZSKNum, collidedDSNum, invalidSigNum, isKeyTrue)
				break
			}

			cnameTrapChainLength := 0
			if cnameTrapRe.MatchString(attack_vector) {
				fmt.Sscanf(attack_vector, "cname%d", &cnameTrapChainLength)
			}

			CNAMETrap(&response, cnameTrapChainLength)

			sigSet := []xdns.DNSResourceRecord{}

			rrsig := xperi.GenerateRRRRSIG(
				response.Answer,
				primeKey.Algorithm,
				int(StartTime.UTC().Unix()+86400),
				int(StartTime.UTC().Unix()-3600),
				int(keyTag-1),
				upperDomain,
				primeKey.PrivateKey,
			)
			sigRdata := rrsig.RData.(*xdns.DNSRDATARRSIG)

			for i := 0; i < invalidSigNum; i++ {
				wsigdata := xperi.GenerateCollidedRRSIG(*sigRdata, i+1)
				wRRsig := xdns.DNSResourceRecord{
					Name:  rrsig.Name,
					Type:  rrsig.Type,
					Class: rrsig.Class,
					TTL:   rrsig.TTL,
					RDLen: rrsig.RDLen,
					RData: &wsigdata,
				}
				sigSet = append(sigSet, wRRsig)
			}
			sigSet = append(sigSet, rrsig)

			response.Answer = append(response.Answer, sigSet...)
		case "referraltrap":
			referralTrapNumNS := 0
			if referralTrapRe.MatchString(attack_vector) == true {
				fmt.Sscanf(attack_vector, "ns%d", &referralTrapNumNS)
			}
			// The name servers of the referral: numNS-1 wrong ones at
			// 10.10.3.100 and the addresses after it, and one correct
			// one at 10.10.3.2 (see scripts/common.sh, start_referral_servers).
			ReferralTrap(&response, r.ServerRole, r.HostedDomain, referralTrapNumNS, net.IPv4(10, 10, 3, 2), net.IPv4(10, 10, 3, 100), collidedKSKNum, collidedZSKNum, collidedDSNum, invalidSigNum, isKeyTrue)
		case "bogus":
			// Self-test: valid key material for the zone, bogus signature on the A record.
			if strings.HasPrefix(qLabels[0], attack_vector) {
				BasicTrap(&response, r.ServerIP, collidedKSKNum, collidedZSKNum, collidedDSNum, invalidSigNum, isKeyTrue)
				break
			}
			BogusTrap(&response, r.ServerIP)
		default:
			BasicTrap(&response, r.ServerIP, collidedKSKNum, collidedZSKNum, collidedDSNum, invalidSigNum, isKeyTrue)
		}
	} else {
		NormalResponse(&response, r.ServerIP)
	}

	// Fix section counters (sets correct counts in DNS header)
	utils.FixCount(&response)

	// Encode the response to wire format (DNS message bytes)
	bytes := response.Encode()

	// If the response is too large for UDP, return a truncated message (sets TC bit).
	// The section counts have to be updated as well: they still hold the counts
	// of the full response, and a message that announces records it does not
	// carry is malformed. Strict resolvers (Knot Resolver) drop such a message
	// instead of retrying over TCP.
	if r.IsTCPEnabled && len(bytes) > 1200 && connInfo.Protocol == "udp" {
		truncatedResponse(&response)
		utils.FixCount(&response)
		bytes = response.Encode()
	}

	// The correct name server of a referral answers late on purpose: the
	// resolver keeps the query open while it tries the other name servers.
	if r.ServerRole == "goodns" && r.ReplyDelay > 0 {
		time.Sleep(r.ReplyDelay)
	}

	return bytes, nil
}

// truncatedResponse sets the TC (truncated) bit and clears all sections for oversized UDP responses.
func truncatedResponse(response *xdns.DNSMessage) {
	response.Header.TC = true
	response.Answer = []xdns.DNSResourceRecord{}
	response.Authority = []xdns.DNSResourceRecord{}
	response.Additional = []xdns.DNSResourceRecord{}
}

// NormalResponse generates a standard DNS response (A or NS record) for the given query.
// Used for non-trap queries or as a fallback.
func NormalResponse(response *xdns.DNSMessage, serverIP net.IP) {
	qName := strings.ToLower(response.Question[0].Name)
	if qName == "." {
		qName = "root"
	}
	upperDomain := xdns.GetUpperDomainName(qName)
	qClass := response.Question[0].Class

	switch response.Question[0].Type {
	case xdns.DNSRRTypeA:
		rra := xdns.DNSResourceRecord{
			Name:  qName,
			Type:  xdns.DNSRRTypeA,
			Class: qClass,
			TTL:   3600,
			RDLen: 0,
			RData: &xdns.DNSRDATAA{Address: serverIP},
		}
		response.Answer = []xdns.DNSResourceRecord{rra}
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
		response.Answer = []xdns.DNSResourceRecord{zsk, ksk}
	case xdns.DNSRRTypeDS:
		response.Answer = []xdns.DNSResourceRecord{
			xperi.GenerateRRDS(
				qName,
				xdns.DNSRDATADNSKEY{
					Flags:     xdns.DNSKEYFlagSecureEntryPoint,
					Protocol:  xdns.DNSKEYProtocolValue,
					Algorithm: primeKey.Algorithm,
					PublicKey: primeKey.PublicKey,
				},
				xdns.DNSSECDigestTypeSHA256,
			),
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

		rrsig := xperi.GenerateRRRRSIG(
			response.Answer,
			usedKey.Algorithm,
			int(StartTime.UTC().Unix()+86400),
			int(StartTime.UTC().Unix()-3600),
			int(usedTag),
			signer,
			usedKey.PrivateKey,
		)
		response.Answer = append(response.Answer, rrsig)
	}
}

// DNSKEY holds a DNSSEC key pair and algorithm.
// Used for signing and key management.
type DNSKEY struct {
	PrivateKey []byte
	PublicKey  []byte
	Algorithm  xdns.DNSSECAlgorithm
}

// BasicTrap
func BasicTrap(response *xdns.DNSMessage, serverIP net.IP, collidedKSKNum int, collidedZSKNum int, collidedDSNum int, invalidSigNum int, isKeyTrue bool) {
	qName := strings.ToLower(response.Question[0].Name)
	upperDomain := xdns.GetUpperDomainName(qName)
	qClass := response.Question[0].Class

	switch response.Question[0].Type {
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

		rrsig := xperi.GenerateRRRRSIG(
			rrset,
			primeKey.Algorithm,
			int(StartTime.UTC().Unix()+86400),
			int(StartTime.UTC().Unix()-3600),
			int(usedTag),
			signer,
			usedKey.PrivateKey,
		)

		sigRdata := rrsig.RData.(*xdns.DNSRDATARRSIG)

		for i := 0; i < invalidSigNum; i++ {
			wsigdata := xperi.GenerateCollidedRRSIG(*sigRdata, i+1)
			wRRsig := xdns.DNSResourceRecord{
				Name:  rrsig.Name,
				Type:  rrsig.Type,
				Class: rrsig.Class,
				TTL:   rrsig.TTL,
				RDLen: rrsig.RDLen,
				RData: &wsigdata,
			}
			sigSet = append(sigSet, wRRsig)
		}

		sigSet = append(sigSet, rrsig)

		response.Answer = append(response.Answer, sigSet...)
	}
}

// WrongTrap
func WrongTrap(response *xdns.DNSMessage, serverIP net.IP, collidedKSKNum int, collidedZSKNum int, collidedDSNum int, invalidSigNum int, isKeyTrue bool) {
	qName := strings.ToLower(response.Question[0].Name)
	upperDomain := xdns.GetUpperDomainName(qName)
	qClass := response.Question[0].Class

	switch response.Question[0].Type {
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
	}

	signer := upperDomain
	usedTag := keyTag - 1
	if len(response.Answer) > 0 {
		if response.Answer[0].Type == xdns.DNSRRTypeDNSKEY {
			signer = response.Answer[0].Name
			usedTag = keyTag
		}

		rrset := append([]xdns.DNSResourceRecord{}, response.Answer...)
		sort.Sort(xdns.ByCanonicalOrder(rrset))
		sigSet := []xdns.DNSResourceRecord{}

		for i := 0; i < invalidSigNum+1; i++ {
			wRRsig := xperi.GenerateRandomRRRRSIG(
				response.Answer,
				primeKey.Algorithm,
				uint32(StartTime.UTC().Unix()+3600),
				uint32(StartTime.UTC().Unix()-3600),
				usedTag,
				signer,
			)
			sigSet = append(sigSet, wRRsig)
		}

		response.Answer = append(response.Answer, sigSet...)
	}
}
