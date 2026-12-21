package xserver

import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"

	"retrap/xdns"
)

// Cacher handles caching DNS responses to disk and retrieving them.
type Cacher struct {
	CacheLocation string      // Directory where cache files are stored
	CacherLogger  *log.Logger // Logger for cache operations
}

// CacherConfig holds configuration for the Cacher.
type CacherConfig struct {
	CacheLocation string    // Directory for cache storage
	LogWriter     io.Writer // Writer for logging (e.g., os.Stdout)
}

// NewCacher creates a new Cacher instance with the given configuration.
func NewCacher(conf CacherConfig) *Cacher {
	cacherLogger := log.New(conf.LogWriter, "Cacher: ", log.LstdFlags)

	return &Cacher{
		CacheLocation: conf.CacheLocation,
		CacherLogger:  cacherLogger,
	}
}

// CacheResponse saves the DNS response data to disk using a unique identifier.
func (c *Cacher) CacheResponse(data []byte) error {
	ident, err := IdentifyMessage(data)
	if err != nil {
		c.CacherLogger.Printf("Error identifying response: %v", err)
		return err
	}

	path := filepath.Join(c.CacheLocation, ident)

	// If the cache directory does not exist, create it
	if _, err := os.Stat(c.CacheLocation); os.IsNotExist(err) {
		err := os.MkdirAll(c.CacheLocation, 0755)
		if err != nil {
			c.CacherLogger.Printf("Error creating cache directory %s: %v", c.CacheLocation, err)
			return err
		}
	}

	// Create the cache file
	file, err := os.Create(path)
	if err != nil {
		c.CacherLogger.Printf("Error creating cache file %s: %v", ident, err)
		return err
	}

	// Write response data to the cache file
	_, err = file.Write(data)
	if err != nil {
		c.CacherLogger.Printf("Error writing cache file %s: %v", ident, err)
		return err
	}

	file.Close()
	c.CacherLogger.Printf("Cache saved %s\n", ident)

	return nil
}

// FetchCache retrieves cached DNS response data for a given connection info.
// It also updates the transaction ID and question section to match the incoming packet.
func (c *Cacher) FetchCache(connInfo ConnectionInfo) ([]byte, error) {

	ident, err := IdentifyMessage(connInfo.Packet)
	if err != nil {
		c.CacherLogger.Printf("Error identifying response: %v", err)
		return []byte{}, err
	}

	path := filepath.Join(c.CacheLocation, ident)

	// Try to open the cache file
	file, err := os.Open(path)
	if err != nil {
		c.CacherLogger.Printf("Cache miss %s\n", ident)
		return []byte{}, err
	}
	defer file.Close()

	cache := make([]byte, 65535)
	rd, err := file.Read(cache)
	if err != nil {
		c.CacherLogger.Printf("Error reading cache file %s: %v", ident, err)
		return []byte{}, err
	}

	c.CacherLogger.Printf("Cache hit %s\n", ident)

	// Update cache content: set transaction ID and question section from incoming packet
	cache[0] = connInfo.Packet[0] // Transaction ID byte 1
	cache[1] = connInfo.Packet[1] // Transaction ID byte 2
	for i := 0; ; i++ {
		cache[12+i] = connInfo.Packet[12+i] // Question section

		if cache[12+i] > xdns.NamePointerFlag {
			cache[13+i] = connInfo.Packet[13+i]
			break
		}
		if cache[12+i] == 0x00 {
			break
		}
	}

	return cache[:rd], nil
}

// IdentifyMessage generates a unique identifier for a DNS message
// based on its question name, type, and class.
func IdentifyMessage(data []byte) (string, error) {
	// Parse DNS request
	qName, offset, err := xdns.DecodeDomainNameFromBuffer(data, 12)
	if err != nil {
		return "", err
	}
	qType := xdns.DNSType(binary.BigEndian.Uint16(data[offset : offset+2]))
	qClass := xdns.DNSClass(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
	return fmt.Sprintf("%s-%s-%s", qName, qType.String(), qClass.String()), nil
}
