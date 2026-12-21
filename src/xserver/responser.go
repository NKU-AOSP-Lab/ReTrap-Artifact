// responser.go defines the Responser interface and several example implementations.
// You can customize the Responser interface to generate DNS response messages as needed.

package xserver

import (
	"net"

	"retrap/xdns"
	"retrap/xserver/utils"
)

// Responser is a DNS responder interface.
// Structs implementing this interface will generate DNS response messages based on DNS query information.
type Responser interface {
	// Response generates a DNS response message based on DNS query information.
	// Parameter:
	//   - connInfo ConnectionInfo: DNS query information
	// Returns:
	//   - []byte: DNS response message
	//   - error: error information
	Response(ConnectionInfo) ([]byte, error)
}

// DullResponser is a simple responder implementation.
// It responds with an A record for the queried name, pointing to the server's IP address.
// You can implement a more complex responder if needed.
type DullResponser struct {
	ResponseIP net.IP
}

// Response generates a DNS response message based on DNS query information.
// DullResponser responds with an A record for the queried name, pointing to the server's IP address.
func (d *DullResponser) Response(connInfo ConnectionInfo) ([]byte, error) {
	// Parse the query information
	qry, err := utils.ParseQuery(connInfo.Packet)
	if err != nil {
		return []byte{}, err
	}

	// Initialize the response message
	response := utils.InitResponse(qry)

	response.Answer = []xdns.DNSResourceRecord{
		{
			Name:  qry.Question[0].Name,
			Type:  xdns.DNSRRTypeA,
			Class: qry.Question[0].Class,
			TTL:   86400,
			RDLen: 0,
			RData: &xdns.DNSRDATAA{Address: d.ResponseIP},
		},
	}
	// Fix the count fields in the response
	utils.FixCount(&response)

	// Encode and return the response
	return response.Encode(), nil
}
