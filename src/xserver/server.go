// server.go defines the top-level wrapper for the xdns server.
// xdns server is a simple and flexible DNS server.
// It can listen on specified network interfaces and ports, receive DNS requests, and send responses.

package xserver

import (
	"io"
	"log"
	"net"
	"os"
)

// DNSServer represents the xdns server.
// It contains:
//   - ServerConfig: DNS server configuration
//   - Netter: packet sniffer and sender
//   - Cacher: response cache
//   - Responer: DNS response generator
type DNSServer struct {
	ServerConfig DNSServerConfig
	// Logger for xdns server
	Logger *log.Logger

	Netter   Netter
	Cacher   Cacher
	Responer Responser
}

func NewDNSServer(serverConf DNSServerConfig) *DNSServer {
	// Set default log writer if not provided
	if serverConf.LogWriter == nil {
		serverConf.LogWriter = os.Stdout
	}
	// Set default port to 53 if not specified or invalid
	if serverConf.Port <= 0 {
		serverConf.Port = 53
	}
	if serverConf.IP == nil {
		panic("DNS server IP must be set")
	}
	logger := log.New(serverConf.LogWriter, "xdns: ", log.LstdFlags)

	netter := NewNetter(NetterConfig{
		Port:      serverConf.Port,
		LogWriter: serverConf.LogWriter,
	})

	cacher := NewCacher(CacherConfig{
		CacheLocation: serverConf.CacheLocation,
		LogWriter:     serverConf.LogWriter,
	})

	return &DNSServer{
		ServerConfig: serverConf,
		Logger:       logger,
		Netter:       *netter,
		Cacher:       *cacher,
		Responer: &DullResponser{
			ResponseIP: serverConf.IP,
		},
	}
}

func (s *DNSServer) HandleConnection(connInfo ConnectionInfo) {
	// Try to fetch response from cache
	if s.ServerConfig.IsCacheEnabled {
		cache, err := s.Cacher.FetchCache(connInfo)
		if err == nil {
			s.Netter.Send(connInfo, cache)
			return
		}
	}
	// Generate response
	resp, err := s.Responer.Response(connInfo)
	if err != nil {
		s.Logger.Printf("Error generating response: %v", err)
		return
	}
	s.Netter.Send(connInfo, resp)
	// Cache the response if enabled
	if s.ServerConfig.IsCacheEnabled {
		s.Cacher.CacheResponse(resp)
	}
}

// Start launches the xdns server
func (s *DNSServer) Start() {
	s.Logger.Printf("xdns server started!")
	connChan := s.Netter.Sniff()
	for connInfo := range connChan {
		go s.HandleConnection(connInfo)
	}
}

// DNSServerConfig holds DNS server configuration
type DNSServerConfig struct {
	// IP address to bind
	IP net.IP
	// Port to listen on
	Port int
	// Log output writer
	LogWriter io.Writer
	// Enable response caching
	IsTCPEnabled   bool
	IsCacheEnabled bool
	// Cache storage location
	CacheLocation string
}
