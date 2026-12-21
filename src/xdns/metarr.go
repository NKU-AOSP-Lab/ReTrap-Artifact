package xdns

import (
	"encoding/binary"
	"fmt"
)

// DNSRROPT is a DNS Resource Record OPT
// See RFC 6891
//
//	+------------+--------------+------------------------------+
//	| Field Name | Field Type   | Description                  |
//	+------------+--------------+------------------------------+
//	| NAME       | domain name  | MUST be 0 (root domain)      |
//	| TYPE       | u_int16_t    | OPT (41)                     |
//	| CLASS      | u_int16_t    | requestor’s UDP payload size |
//	| TTL        | u_int32_t    | extended RCODE and flags     |
//	| RDLEN      | u_int16_t    | length of all RDATA          |
//	| RDATA      | octet stream | {attribute,value} pairs      |
//	+------------+--------------+------------------------------+
type DNSRROPT struct {
	Name    string
	Type    DNSType
	UDPSize uint32
	TTL     DNSRROPTTTL
	RDLen   uint16
	Option  *DNSRDATAOPT
}

func (opt DNSRROPT) ToRR() DNSResourceRecord {
	return DNSResourceRecord{
		Name:  opt.Name,
		Type:  opt.Type,
		Class: DNSClass(opt.UDPSize),
		TTL:   opt.TTL.ToTTL(),
		RDLen: opt.RDLen,
		RData: opt.Option,
	}
}

func (opt *DNSRROPT) String() string {
	ttl := opt.TTL.ToTTL()
	ercode := int(ttl >> 24)
	version := int(ttl >> 16 & 0xff)
	do := (ttl>>15)&1 == 1
	z := int(ttl & 0x7fff)

	return fmt.Sprint(
		"### Pseudo Resource Record OPT ###\n",
		"UDP Payload Size:", opt.UDPSize, "\n",
		"Extended RCODE:", ercode, "\n",
		"Version:", version, "\n",
		"DO:", do, "\n",
		"Z: ", z, "\n",
		"RData:\n", opt.Option.String(),
	)
}

// SetDNSRROPTTTL sets the TTL of the OPT RR
// The TTL is encoded as follows:
// (MSB)                            +1 (LSB)
// +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
// |         EXTENDED-RCODE        |            VERSION            |
// +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
// | DO|                           Z                               |
// +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
type DNSRROPTTTL struct {
	ExtendedRCODE uint8
	Version       uint8
	DO            bool
	Z             uint16
}

func (opt *DNSRROPTTTL) ToTTL() uint32 {
	var ttl [4]byte
	ttl[0] = opt.ExtendedRCODE
	ttl[1] = opt.Version
	binary.BigEndian.PutUint16(ttl[2:], opt.Z)
	if opt.DO {
		ttl[2] |= 0x80
	}
	return binary.BigEndian.Uint32(ttl[:])
}

func (opt *DNSRROPTTTL) String() string {
	return fmt.Sprintf("ExtendedRCODE: %d, Version: %d, DO: %t, Z: %d", opt.ExtendedRCODE, opt.Version, opt.DO, opt.Z)
}
