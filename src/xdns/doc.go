/*
Package xdns provides DNS message encoding and decoding using Go's built-in implementation. It allows flexible construction and parsing of DNS messages for experimental and research purposes.

[DNSMessage] represents the structure of a DNS protocol message:

	type DNSMessage struct {
	    // DNS message header
	    Header DNSHeader
	    // Sections of the DNS message
	    Question   DNSQuestionSection   // Questions section
	    Answer     DNSResponseSection   // Answers section
	    Authority  DNSResponseSection   // Authority section
	    Additional DNSResponseSection   // Additional section
	}

Most structs in the xdns package implement the following methods:
  - func (s *struct) DecodeFromBuffer(buffer []byte, offset int) (int, error)
  - func (s *struct) Encode() []byte
  - func (s *struct) EncodeToBuffer(buffer []byte) (int, error)
  - func (s *struct) Size() int
  - func (s *struct) String() string
  - [some structs] func (s *struct) Equal(other *struct) bool

These methods make DNS message encoding and decoding convenient.

The xdns package does not enforce strict DNS message formats and supports encoding/decoding of unknown resource record types, enabling arbitrary DNS message construction and parsing for research and testing.
*/
package xdns
