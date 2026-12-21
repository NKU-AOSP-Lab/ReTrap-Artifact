// Command benign is the testbed's own authority: the benign authority that the
// client queries, and the signed root zone that gives a resolver which cannot
// be configured with a trust anchor below the root (Technitium) a trust path
// to the testbed's zones.
//
//	-role benign (default)  the two zones the benign client queries:
//	                        `nodnssec` (unsigned) and `benign` (signed)
//	-role root              the signed root zone that delegates `test`, `txt`,
//	                        `benign` and `nodnssec` (see root.go)
package main

import (
	"flag"
	"log"
	"net"
	"time"

	"retrap/xdns"
	"retrap/xserver"
	"retrap/xserver/utils"
)

// StartTime is the inception time of the signatures this server issues.
var StartTime = time.Now()

// encodeResponse encodes a response and truncates it (TC bit, empty sections)
// when it does not fit into a UDP datagram. The section counts have to be
// updated as well: a message that announces records it does not carry is
// malformed, and strict resolvers drop it instead of retrying over TCP.
func encodeResponse(response *xdns.DNSMessage, connInfo xserver.ConnectionInfo) []byte {
	bytes := response.Encode()
	if len(bytes) > 1200 && connInfo.Protocol == "udp" {
		response.Header.TC = true
		response.Answer = []xdns.DNSResourceRecord{}
		response.Authority = []xdns.DNSResourceRecord{}
		response.Additional = []xdns.DNSResourceRecord{}
		utils.FixCount(response)
		bytes = response.Encode()
	}
	return bytes
}

func main() {
	role := flag.String("role", "benign", "what to serve: benign (the benign authority) or root (the signed root zone)")
	ip := flag.String("ip", "10.10.4.2", "IP address to listen on and to answer A queries with")
	port := flag.Int("port", 53, "port to listen on")
	keyDirectory := flag.String("key-directory", "/usr/local/retrap/benign/keys",
		"role benign: directory with the ksk and zsk of the signed `benign` zone")
	rootKeyDirectory := flag.String("root-key-directory", "/usr/local/retrap/benign/keys_root",
		"role root: directory with the ksk and zsk of the root zone")
	benignKeyDirectory := flag.String("benign-key-directory", "/usr/local/retrap/benign/keys",
		"role root: directory with the ksk of the `benign` zone")
	testKey := flag.String("test-key", "/usr/local/retrap/trust-anchor/test.key",
		"role root: file with the DNSKEY record of the `test` zone's KSK")
	testNSIP := flag.String("test-ns-ip", "10.10.1.4", "role root: address of the name server of `test` and `txt`")
	benignNSIP := flag.String("benign-ns-ip", "10.10.4.2", "role root: address of the name server of `benign` and `nodnssec`")
	flag.Parse()

	serverIP := net.ParseIP(*ip)
	if serverIP == nil {
		log.Fatalf("invalid IP address: %s", *ip)
	}

	var responser xserver.Responser
	switch *role {
	case "benign":
		responser = newBenignResponser(serverIP, *keyDirectory)
	case "root":
		responser = newRootResponser(serverIP, *rootKeyDirectory, *benignKeyDirectory, *testKey, *testNSIP, *benignNSIP)
	default:
		log.Fatalf("unknown role %q (benign, root)", *role)
	}

	server := xserver.NewDNSServer(xserver.DNSServerConfig{
		IP:           serverIP,
		Port:         *port,
		IsTCPEnabled: true,
	})
	server.Responer = responser
	server.Start()
}
