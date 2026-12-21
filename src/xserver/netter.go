package xserver

import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
)

// NetterConfig stores configuration for the network listener.
type NetterConfig struct {
	Port      int       // Port to listen on
	LogWriter io.Writer // Writer for logging (e.g., os.Stdout)
}

// Netter is a packet listener: receives, parses, sends packets, and maintains connection state.
type Netter struct {
	NetterPort   int         // Port to listen on
	NetterLogger *log.Logger // Logger for network operations
}

// NewNetter creates a new Netter instance with the given configuration.
func NewNetter(nConf NetterConfig) *Netter {
	netterLogger := log.New(nConf.LogWriter, "Netter: ", log.LstdFlags)

	return &Netter{
		NetterPort:   nConf.Port,
		NetterLogger: netterLogger,
	}
}

// Sniff listens on the specified port and returns a channel of connection information.
func (n *Netter) Sniff() chan ConnectionInfo {
	connChan := make(chan ConnectionInfo, 4096)

	// Listen for UDP packets
	pktConn, err := net.ListenPacket("udp", fmt.Sprintf(":%d", n.NetterPort))
	if err != nil {
		n.NetterLogger.Panicf("Error listening on udp port: %v", err)
	}
	conn := pktConn.(*net.UDPConn)
	conn.SetReadBuffer(104857600)
	conn.SetWriteBuffer(104857600)
	if err != nil {
		n.NetterLogger.Panicf("Error listening on udp port: %v", err)
	}
	go n.handlePktConn(pktConn, connChan)

	// Listen for TCP connections
	lstr, err := net.Listen("tcp", fmt.Sprintf(":%d", n.NetterPort))
	if err != nil {
		n.NetterLogger.Panicf("Error listening on tcp port: %v", err)
	}
	go n.handleListener(lstr, connChan)

	return connChan
}

// handleListener handles incoming TCP connections and sends connection info to the channel.
// Parameters:
//   - lstr: net.Listener, TCP listener
//   - connChan: chan ConnectionInfo, connection info channel
func (n *Netter) handleListener(lstr net.Listener, connChan chan ConnectionInfo) {
	for {
		conn, err := lstr.Accept()
		if err != nil {
			n.NetterLogger.Printf("Error accepting tcp connection: %v", err)
		} else {
			go n.handleStreamConn(conn, connChan)
		}
	}
}

// handlePktConn listens for UDP packets and sends connection info to the channel.
// Parameters:
//   - pktConn: net.PacketConn, UDP packet connection
//   - connChan: chan ConnectionInfo, connection info channel
func (n *Netter) handlePktConn(pktConn net.PacketConn, connChan chan ConnectionInfo) {
	// Buffer pool for UDP packets
	bufList := make(chan []byte, 10000)
	for i := 0; i < 10000; i++ {
		bufList <- make([]byte, 65535)
	}

	for {
		// Get buffer from pool
		buf := <-bufList

		// Read data into buffer
		sz, addr, err := pktConn.ReadFrom(buf)
		if err != nil {
			n.NetterLogger.Printf("Error reading udp packet: %v", err)
			bufList <- buf
			continue
		}

		// Copy packet data
		pkt := make([]byte, sz)
		copy(pkt, buf[:sz])

		// Return buffer to pool
		bufList <- buf

		// Send connection info to channel
		connChan <- ConnectionInfo{
			Protocol:   ProtocolUDP,
			Address:    addr,
			PacketConn: pktConn,
			Packet:     pkt,
		}
	}
}

// handleStreamConn handles TCP stream connections, reads data, and sends connection info to the channel.
// Parameters:
//   - conn: net.Conn, TCP connection
//   - connChan: chan ConnectionInfo, connection info channel
func (n *Netter) handleStreamConn(conn net.Conn, connChan chan ConnectionInfo) {
	// Read the 2-byte length prefix
	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, lenBuf); err != nil {
		if err != io.EOF {
			n.NetterLogger.Printf("Error reading tcp header: %v", err)
		}
		conn.Close()
		return
	}

	msgSz := int(binary.BigEndian.Uint16(lenBuf))

	// Read the message body
	pkt := make([]byte, msgSz)
	if _, err := io.ReadFull(conn, pkt); err != nil {
		n.NetterLogger.Printf("Error reading tcp body: %v", err)
		conn.Close()
		return
	}

	connChan <- ConnectionInfo{
		Protocol:   ProtocolTCP,
		Address:    conn.RemoteAddr(),
		StreamConn: conn,
		Packet:     pkt,
	}
}

// ConnectionInfo stores information about a network connection.
// Fields:
//   - Protocol: network protocol (UDP/TCP)
//   - Address: remote address
//   - StreamConn: TCP connection
//   - PacketConn: UDP connection
//   - Packet: packet data
type ConnectionInfo struct {
	Protocol Protocol // Network protocol
	Address  net.Addr // Remote address

	StreamConn net.Conn       // TCP connection
	PacketConn net.PacketConn // UDP connection

	Packet []byte // Packet data
}

// Protocol represents the network protocol type.
type Protocol string

const (
	ProtocolUDP Protocol = "udp"
	ProtocolTCP Protocol = "tcp"
)

// String returns the string representation of the Protocol.
func (p *Protocol) String() string {
	if *p == ProtocolUDP {
		return "UDP"
	}
	if *p == ProtocolTCP {
		return "TCP"
	}
	return "Unknown"
}

// Send sends a packet using the provided connection info and data.
// Parameters:
//   - connInfo: ConnectionInfo, connection information
//   - data: []byte, packet data
func (n *Netter) Send(connInfo ConnectionInfo, data []byte) {
	if connInfo.Protocol == ProtocolUDP {
		_, err := connInfo.PacketConn.WriteTo(data, connInfo.Address)
		if err != nil {
			n.NetterLogger.Printf("Error writing udp packet: %v", err)
		}
	} else if connInfo.Protocol == ProtocolTCP {
		pktSize := len(data)
		if pktSize > 0xffff {
			pktSize = 0xffff
			n.NetterLogger.Printf("Warning: TCP packet size exceeds 0xffff, truncating to 0xffff")
		}

		lenByte := make([]byte, 2)
		binary.BigEndian.PutUint16(lenByte, uint16(pktSize))

		connInfo.StreamConn.Write(append(lenByte, data...))
		connInfo.StreamConn.Close()
	}

	n.NetterLogger.Printf("Packet sent to %s, size: %d", connInfo.Address, len(data))
}
