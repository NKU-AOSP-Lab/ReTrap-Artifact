// The xperi package implements experimental functions.
//
// # dnssec.go provides a set of DNSSEC-related experimental helper functions:
//   - ParseKeyBase64: Parses a Base64-encoded DNSKEY into bytes.
//   - CalculateKeyTag: Calculates the Key Tag for a DNSKEY.
//   - GenerateDNSKEY: Generates DNSKEY RDATA from parameters.
//   - GenerateRRSIG: Signs an RRSET and generates RRSIG RDATA.
//   - GenerateDS: Generates DS RDATA from DNSKEY parameters.
//   - GenRandomRRSIG: Generates a random RRSIG RDATA.
//   - GenWrongKeyWithTag: Generates an incorrect DNSKEY RDATA with a specified KeyTag.
//   - GenKeyWithTag: [This function is very time-consuming] Generates a DNSKEY with a specified KeyTag.
package xperi
