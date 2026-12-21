// dnssec.go provides experimental DNSSEC-related functions that may be useful.

package xperi

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"math/big"
	mrand "math/rand"

	"retrap/xdns"
)

// ParseKeyBase64 decodes a Base64-encoded key into a byte slice
func ParseKeyBase64(keyb64 string) []byte {
	keyBytes, err := base64.StdEncoding.DecodeString(keyb64)
	if err != nil {
		panic(fmt.Sprintf("failed to decode base64 key: %s", err))
	}
	return keyBytes
}

// CalculateKeyTag computes the Key Tag for a DNSKEY
//   - Input: DNSKEY RDATA
//   - Output: Key Tag
//
// Key Tag is a 16-bit unsigned integer used to quickly identify a DNSKEY
func CalculateKeyTag(key xdns.DNSRDATADNSKEY) uint16 {
	rdata := key.Encode()
	var ac uint32
	for i := 0; i < len(rdata); i++ {
		if i&1 == 1 {
			ac += uint32(rdata[i])
		} else {
			ac += uint32(rdata[i]) << 8
		}
	}
	ac += ac >> 16 & 0xFFFF
	return uint16(ac & 0xFFFF)
}

// GenerateRDATADNSKEY generates the DNSKEY RDATA for a public key and returns the private key bytes
// Parameters:
//   - algo: DNSSEC algorithm
//   - flag: DNSKEY flag
//
// Returns:
//   - Public key DNSKEY RDATA
//   - Private key bytes
func GenerateRDATADNSKEY(algo xdns.DNSSECAlgorithm, flag xdns.DNSKEYFlag) (xdns.DNSRDATADNSKEY, []byte) {
	algorithmer := DNSSECAlgorithmerFactory(algo)
	privKey, pubKey := algorithmer.GenerateKey()
	return xdns.DNSRDATADNSKEY{
		Flags:     flag,
		Protocol:  3,
		Algorithm: algo,
		PublicKey: pubKey,
	}, privKey
}

// GenerateRRDNSKEY generates a DNSKEY RR and returns the private key bytes
// Parameters:
//   - algo: DNSSEC algorithm
//   - flag: DNSKEY flag
//
// Returns:
//   - DNSKEY RR
//   - Private key bytes
func GenerateRRDNSKEY(
	zName string, algo xdns.DNSSECAlgorithm, flag xdns.DNSKEYFlag) (xdns.DNSResourceRecord, []byte) {
	rdata, privKey := GenerateRDATADNSKEY(algo, flag)
	rr := xdns.DNSResourceRecord{
		Name:  zName,
		Type:  xdns.DNSRRTypeDNSKEY,
		Class: xdns.DNSClassIN,
		TTL:   3600,
		RDLen: uint16(rdata.Size()),
		RData: &rdata,
	}
	return rr, privKey
}

// GenerateRDATARRSIG generates RRSIG RDATA based on the provided parameters.
// This function does not canonicalize or sort the RRSET, so the caller must ensure the RRSET is canonical for correct RRSIG generation.
// Parameters:
//   - rrSet: RR set to sign
//   - algo: Signing algorithm
//   - expiration: Signature expiration time
//   - inception: Signature inception time
//   - keyTag: Key Tag of the signing public key
//   - signerName: Name of the signer
//   - privKey: Private key bytes for signing
//
// Returns:
//   - RRSIG RDATA
//
// signature = sign(RRSIG_RDATA | RR(1) | RR(2) | ...)
func GenerateRDATARRSIG(rrSet []xdns.DNSResourceRecord, algo xdns.DNSSECAlgorithm,
	expiration, inception int, keyTag int,
	signerName string, privKey []byte) xdns.DNSRDATARRSIG {

	// signature = sign(RRSIG_RDATA | RR(1) | RR(2) | ...)
	// RRSIG_RDATA
	rrsig := xdns.DNSRDATARRSIG{
		TypeCovered: rrSet[0].Type,
		Algorithm:   algo,
		Labels:      uint8(xdns.CountDomainNameLabels(&rrSet[0].Name)),
		OriginalTTL: rrSet[0].TTL,
		Expiration:  uint32(expiration),
		Inception:   uint32(inception),
		KeyTag:      uint16(keyTag),
		SignerName:  signerName,
		Signature:   []byte{},
	}

	plainLen := rrsig.Size()
	for _, rr := range rrSet {
		plainLen += rr.Size()
	}
	plainText := make([]byte, plainLen)
	offset, err := rrsig.EncodeToBuffer(plainText)
	if err != nil {
		panic(fmt.Sprintf("failed to encode RRSIG RDATA: %s", err))
	}
	// TODO: Canonicalize the RRSET. Currently, the caller must ensure the RRSET is canonical.
	// RR = owner | type | class | TTL | RDATA length | RDATA
	for _, rr := range rrSet {
		increment, err := rr.EncodeToBuffer(plainText[offset:])
		if err != nil {
			panic(fmt.Sprintf("failed to encode RR: %s", err))
		}
		offset += increment
	}

	if offset != plainLen {
		panic("failed to encode RRSIG RDATA: unexpected offset")
	}

	// Uses interface and factory pattern for algorithm selection
	var signature []byte
	algorithmer := DNSSECAlgorithmerFactory(algo)
	signature, err = algorithmer.Sign(plainText, privKey)
	if err != nil {
		panic(fmt.Sprintf("failed to sign RRSIG: %s", err))
	}

	rrsig.Signature = signature

	return rrsig
}

// GenerateRRRRSIG generates an RRSIG RR based on the provided parameters
// Parameters:
//   - rrSet: RR set to sign
//   - algo: Signing algorithm
//   - expiration: Signature expiration time
//   - inception: Signature inception time
//   - keyTag: Key Tag of the signing public key
//   - signerName: Name of the signer
//   - privKey: Private key bytes for signing
//
// Returns:
//   - RRSIG RR
func GenerateRRRRSIG(rrSet []xdns.DNSResourceRecord, algo xdns.DNSSECAlgorithm,
	expiration, inception int, keyTag int,
	signerName string, privKey []byte) xdns.DNSResourceRecord {
	rdata := GenerateRDATARRSIG(rrSet, algo, expiration, inception, keyTag, signerName, privKey)
	rr := xdns.DNSResourceRecord{
		Name:  rrSet[0].Name,
		Type:  xdns.DNSRRTypeRRSIG,
		Class: xdns.DNSClassIN,
		TTL:   3600,
		RDLen: uint16(rdata.Size()),
		RData: &rdata,
	}
	return rr
}

// GenerateRDATADS generates DS RDATA for a DNSKEY
// Parameters:
//   - oName: Owner name of the DNSKEY
//   - kRDATA: DNSKEY RDATA
//   - dType: Digest algorithm type
//
// Returns:
//   - DS RDATA
//
// digest = digest_algorithm( DNSKEY owner name | DNSKEY RDATA)
func GenerateRDATADS(oName string, kRDATA xdns.DNSRDATADNSKEY, dType xdns.DNSSECDigestType) xdns.DNSRDATADS {
	// 1. 计算 DNSKEY 的 Key Tag
	keyTag := CalculateKeyTag(kRDATA)

	// 2. 构建明文
	pText := make([]byte, xdns.GetDomainNameWireLen(&oName)+kRDATA.Size())
	offset, err := xdns.EncodeDomainNameToBuffer(&oName, pText)
	if err != nil {
		panic(fmt.Sprintf("failed to write domain name: %s", err))
	}
	_, err = kRDATA.EncodeToBuffer(pText[offset:])
	if err != nil {
		panic(fmt.Sprintf("failed to encode DNSKEY RDATA: %s", err))
	}

	var digest []byte
	// 3. 计算摘要
	switch dType {
	case xdns.DNSSECDigestTypeSHA1:
		nDigest := sha1.Sum(pText)
		digest = nDigest[:]
	case xdns.DNSSECDigestTypeSHA256:
		nDigest := sha256.Sum256(pText)
		digest = nDigest[:]
	case xdns.DNSSECDigestTypeSHA384:
		nDigest := sha512.Sum384(pText)
		digest = nDigest[:]

	default:
		panic(fmt.Sprintf("unsupported digest type: %d", dType))
	}

	// 4. 构建 DS RDATA
	return xdns.DNSRDATADS{
		KeyTag:     keyTag,
		Algorithm:  kRDATA.Algorithm,
		DigestType: dType,
		Digest:     digest[:],
	}
}

// GenerateRRDS generates a DS RR for a DNSKEY
// Parameters:
//   - oName: Owner name of the DNSKEY
//   - kRDATA: DNSKEY RDATA
//   - dType: Digest algorithm type
//
// Returns:
//   - DS RR
func GenerateRRDS(zone string, kRDATA xdns.DNSRDATADNSKEY, dType xdns.DNSSECDigestType) xdns.DNSResourceRecord {
	rdata := GenerateRDATADS(zone, kRDATA, dType)
	rr := xdns.DNSResourceRecord{
		Name:  zone,
		Type:  xdns.DNSRRTypeDS,
		Class: xdns.DNSClassIN,
		TTL:   3600,
		RDLen: uint16(rdata.Size()),
		RData: &rdata,
	}
	return rr
}

// GenerateCollidedDNSKEY generates a DNSKEY RDATA with a specified KeyTag that passes validation but is incorrect
// Parameters:
//   - rdata: Original DNSKEY RDATA
//
// Returns:
//   - Collided DNSKEY RDATA
func GenerateCollidedRRSIG(rdata xdns.DNSRDATARRSIG, offset int) xdns.DNSRDATARRSIG {
	sigLen := len(rdata.Signature)
	sigByte := make([]byte, sigLen)
	copy(sigByte, rdata.Signature)
	randomIndexMinus := mrand.Intn(sigLen-1) + 1
	randomOffset := uint8(offset)
	sigByte[randomIndexMinus] = sigByte[randomIndexMinus] - randomOffset
	if sigByte[randomIndexMinus] > 255-randomOffset {
		sigByte[randomIndexMinus-1] = sigByte[randomIndexMinus-1] - 1
	}
	pSig := xdns.DNSRDATARRSIG{
		TypeCovered: rdata.TypeCovered,
		Algorithm:   rdata.Algorithm,
		Labels:      rdata.Labels,
		OriginalTTL: rdata.OriginalTTL,
		Expiration:  rdata.Expiration,
		Inception:   rdata.Inception,
		KeyTag:      rdata.KeyTag,
		SignerName:  rdata.SignerName,
		Signature:   sigByte,
	}
	return pSig
}

func GenerateCollidedDNSKEY(rdata xdns.DNSRDATADNSKEY, offset int) xdns.DNSRDATADNSKEY {

	keyLen := len(rdata.PublicKey)

	keyByte := make([]byte, keyLen)
	copy(keyByte, rdata.PublicKey)

	randomIndexPlus := mrand.Intn(keyLen/2) + 1
	randomIndexMinus := mrand.Intn(keyLen/2) + 1

	for randomIndexPlus <= randomIndexMinus {
		randomIndexMinus = mrand.Intn(keyLen/2) + 1
		randomIndexPlus = mrand.Intn(keyLen/2) + 1
	}

	randomOffset := uint8(offset)

	keyByte[randomIndexPlus*2-1] = keyByte[randomIndexPlus*2-1] + randomOffset
	if keyByte[randomIndexPlus*2-1] < randomOffset {
		keyByte[randomIndexPlus*2-2] = keyByte[randomIndexPlus*2-2] + 1
	}

	keyByte[randomIndexMinus*2-1] = keyByte[randomIndexMinus*2-1] - randomOffset
	if keyByte[randomIndexMinus*2-1] > 255-randomOffset {
		keyByte[randomIndexMinus*2-2] = keyByte[randomIndexMinus*2-2] - 1
	}

	pKey := xdns.DNSRDATADNSKEY{
		Flags:     rdata.Flags,
		Protocol:  rdata.Protocol,
		Algorithm: rdata.Algorithm,
		PublicKey: keyByte,
	}

	return pKey
}

// GenerateDNSKEYWithTag generates a DNSKEY RDATA with a specified KeyTag
// Parameters:
//   - rdata: Original DNSKEY RDATA
//   - i: Offset value
//
// Returns:
//   - DNSKEY RDATA with specified KeyTag
func GenerateDNSKEYWithTag(rdata xdns.DNSRDATADNSKEY, i int) xdns.DNSRDATADNSKEY {
	kbLen := len(rdata.PublicKey)
	kb := make([]byte, kbLen)
	copy(kb, rdata.PublicKey)
	randomIndex := mrand.Intn(kbLen/2) + 1

	lowOff := uint8(i % 256)
	highOff := uint8(i / 256)

	for kb[randomIndex*2-2] < highOff {
		randomIndex = mrand.Intn(kbLen/2) + 1
	}
	kb[randomIndex*2-2] = kb[randomIndex*2-2] - highOff

	kb[randomIndex*2-1] = kb[randomIndex*2-1] - lowOff
	if kb[randomIndex*2-1] > 255-lowOff {
		kb[randomIndex*2-2] = kb[randomIndex*2-2] - 1
	}

	return xdns.DNSRDATADNSKEY{
		Flags:     rdata.Flags,
		Protocol:  rdata.Protocol,
		Algorithm: rdata.Algorithm,
		PublicKey: kb,
	}
}

// RandomCharSet is a set of random characters for string generation
var RandomCharSet = []byte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")

// GenerateRandomString generates a random string of the specified length
func GenerateRandomString(length int) string {
	str := make([]byte, length)
	_, err := rand.Read(str)
	if err != nil {
		panic(fmt.Sprintf("failed to generate random string: %s", err))
	}
	for i := 0; i < length; i++ {
		str[i] = RandomCharSet[int(str[i])%62]
	}
	return string(str)
}

func padToSize(data []byte, size int) []byte {
	if len(data) >= size {
		return data
	}
	padded := make([]byte, size)
	copy(padded[size-len(data):], data)
	return padded
}

// GenerateRandomRDATARRSIG generates a random (and invalid) RRSIG RDATA
// Parameters:
//   - rrSet: RR set to sign
//   - algo: Signing algorithm
//   - expiration: Signature expiration time
//   - inception: Signature inception time
//   - keyTag: Key Tag of the signing public key
//   - signerName: Name of the signer
//
// Returns:
//   - Random RRSIG RDATA
func GenerateRandomRDATARRSIG(rrSet []xdns.DNSResourceRecord, algo xdns.DNSSECAlgorithm,
	expiration, inception uint32, keyTag uint16, signerName string) xdns.DNSRDATARRSIG {

	var sigLen int
	switch algo {
	case xdns.DNSSECAlgorithmRSASHA1:
		sigLen = 128
	case xdns.DNSSECAlgorithmRSASHA256:
		sigLen = 256
	case xdns.DNSSECAlgorithmRSASHA512:
		sigLen = 512
	case xdns.DNSSECAlgorithmECDSAP256SHA256:
		sigLen = 64
	case xdns.DNSSECAlgorithmECDSAP384SHA384:
		sigLen = 96
	case xdns.DNSSECAlgorithmED25519:
		sigLen = 64
	default:
		panic(fmt.Sprintf("unsupported algorithm: %d", algo))
	}

	sig := make([]byte, sigLen)
	_, err := rand.Read(sig)
	if err != nil {
		panic(fmt.Sprintf("function GenerateRandomRRSIG() failed:\n%s", err))
	}

	return xdns.DNSRDATARRSIG{
		TypeCovered: rrSet[0].Type,
		Algorithm:   algo,
		Labels:      uint8(xdns.CountDomainNameLabels(&rrSet[0].Name)),
		OriginalTTL: 3600,
		Expiration:  expiration,
		Inception:   inception,
		KeyTag:      keyTag,
		SignerName:  signerName,
		Signature:   sig,
	}
}

// GenerateRandomRRRRSIG generates a random (and invalid) RRSIG RR
// Parameters:
//   - rrSet: RR set to sign
//   - algo: Signing algorithm
//   - expiration: Signature expiration time
//   - inception: Signature inception time
//   - keyTag: Key Tag of the signing public key
//   - signerName: Name of the signer
//
// Returns:
//   - Random RRSIG RR
func GenerateRandomRRRRSIG(rrSet []xdns.DNSResourceRecord, algo xdns.DNSSECAlgorithm,
	expiration, inception uint32, keyTag uint16, signerName string) xdns.DNSResourceRecord {
	rdata := GenerateRandomRDATARRSIG(rrSet, algo, expiration, inception, keyTag, signerName)
	rr := xdns.DNSResourceRecord{
		Name:  rrSet[0].Name,
		Type:  xdns.DNSRRTypeRRSIG,
		Class: xdns.DNSClassIN,
		TTL:   3600,
		RDLen: uint16(rdata.Size()),
		RData: &rdata,
	}
	return rr
}

// GenerateRandomRDATADS generates a random (and invalid) DS RDATA
// Parameters:
//   - oName: Owner name of the DNSKEY
//   - keytag: Key Tag of the DNSKEY
//   - algo: Digest algorithm type
//   - dType: Digest algorithm type
//
// Returns:
//   - Random DS RDATA
func GenerateRandomRDATADS(oName string, keytag int, algo xdns.DNSSECAlgorithm, dType xdns.DNSSECDigestType) xdns.DNSRDATADS {

	var digestLen int
	switch dType {
	case xdns.DNSSECDigestTypeSHA1:
		digestLen = 20
	case xdns.DNSSECDigestTypeSHA256:
		digestLen = 32
	case xdns.DNSSECDigestTypeSHA384:
		digestLen = 48
	default:
		panic(fmt.Sprintf("unsupported digest type: %d", dType))
	}

	digest := make([]byte, digestLen)
	_, err := rand.Read(digest)
	if err != nil {
		panic(fmt.Sprintf("function GenerateRandomRDATADS() failed:\n%s", err))
	}

	// 4. 构建 DS RDATA
	return xdns.DNSRDATADS{
		KeyTag:     uint16(keytag),
		Algorithm:  algo,
		DigestType: dType,
		Digest:     digest[:],
	}
}

// GenerateRandomRRDS generates a random (and invalid) DS RR
// Parameters:
//   - oName: Owner name of the DNSKEY
//   - keytag: Key Tag of the DNSKEY
//   - algo: Digest algorithm type
//   - dType: Digest algorithm type
//
// Returns:
//   - Random DS RR
func GenerateRandomRRDS(oName string, keytag int, algo xdns.DNSSECAlgorithm, dType xdns.DNSSECDigestType) xdns.DNSResourceRecord {
	rdata := GenerateRandomRDATADS(oName, keytag, algo, dType)
	rr := xdns.DNSResourceRecord{
		Name:  oName,
		Type:  xdns.DNSRRTypeDS,
		Class: xdns.DNSClassIN,
		TTL:   3600,
		RDLen: uint16(rdata.Size()),
		RData: &rdata,
	}
	return rr
}

// DNSSECAlgorithmer is the interface for DNSSEC algorithms
type DNSSECAlgorithmer interface {
	// Sign signs data using the private key
	Sign(data, privKey []byte) ([]byte, error)
	// GenerateKey generates a key pair
	GenerateKey() ([]byte, []byte)
}

// DNSSECAlgorithmerFactory returns a DNSSECAlgorithmer for the given algorithm
// ECDSA series algorithms may fail to generate keys occasionally; the reason is unclear
func DNSSECAlgorithmerFactory(algo xdns.DNSSECAlgorithm) DNSSECAlgorithmer {
	switch algo {
	case xdns.DNSSECAlgorithmRSASHA1:
		return RSASHA1{}
	case xdns.DNSSECAlgorithmRSASHA256:
		return RSASHA256{}
	case xdns.DNSSECAlgorithmRSASHA512:
		return RSASHA512{}
	case xdns.DNSSECAlgorithmECDSAP256SHA256:
		return ECDSAP256SHA256{}
	case xdns.DNSSECAlgorithmECDSAP384SHA384:
		return ECDSAP384SHA384{}
	case xdns.DNSSECAlgorithmED25519:
		return ED25519{}
	default:
		panic(fmt.Sprintf("unsupported algorithm: %d", algo))
	}
}

type RSASHA1 struct{}

func (RSASHA1) Sign(data, privKey []byte) ([]byte, error) {
	// 计算明文摘要
	digest := sha1.Sum(data)

	// 重建 RSA 私钥
	pKey, err := x509.ParsePKCS1PrivateKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %s", err)
	}

	// 签名
	signature, err := rsa.SignPKCS1v15(nil, pKey, crypto.SHA256, digest[:])
	if err != nil {
		return nil, fmt.Errorf("failed to sign: %s", err)
	}

	return signature, nil
}

func (RSASHA1) GenerateKey() ([]byte, []byte) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(fmt.Sprintf("failed to generate RSA key: %s", err))
	}

	privKeyBytes := x509.MarshalPKCS1PrivateKey(privKey)
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		panic(fmt.Sprintf("failed to marshal public key: %s", err))
	}

	return privKeyBytes, pubKeyBytes
}

type RSASHA256 struct{}

func (RSASHA256) Sign(data, privKey []byte) ([]byte, error) {
	copied_data := make([]byte, len(data))
	copy(copied_data, data)
	copied_key := make([]byte, len(privKey))
	copy(copied_key, privKey)

	// 计算明文摘要
	digest := sha256.Sum256(copied_data)

	// 重建 RSA 私钥
	pKey, err := x509.ParsePKCS1PrivateKey(copied_key)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %s", err)
	}

	// 签名
	signature, err := rsa.SignPKCS1v15(nil, pKey, crypto.SHA256, digest[:])
	if err != nil {
		return nil, fmt.Errorf("failed to sign: %s", err)
	}

	return signature, nil
}

func (RSASHA256) GenerateKey() ([]byte, []byte) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(fmt.Sprintf("failed to generate RSA key: %s", err))
	}

	privKeyBytes := x509.MarshalPKCS1PrivateKey(privKey)
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		panic(fmt.Sprintf("failed to marshal public key: %s", err))
	}

	return privKeyBytes, pubKeyBytes
}

type RSASHA512 struct{}

func (RSASHA512) Sign(data, privKey []byte) ([]byte, error) {
	// 计算明文摘要
	digest := sha512.Sum512(data)

	// 重建 RSA 私钥
	pKey, err := x509.ParsePKCS1PrivateKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %s", err)
	}

	// 签名
	signature, err := rsa.SignPKCS1v15(nil, pKey, crypto.SHA512, digest[:])
	if err != nil {
		return nil, fmt.Errorf("failed to sign: %s", err)
	}

	return signature, nil
}

func (RSASHA512) GenerateKey() ([]byte, []byte) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(fmt.Sprintf("failed to generate RSA key: %s", err))
	}

	privKeyBytes := x509.MarshalPKCS1PrivateKey(privKey)
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		panic(fmt.Sprintf("failed to marshal public key: %s", err))
	}

	return privKeyBytes, pubKeyBytes
}

type ECDSAP256SHA256 struct{}

func (ECDSAP256SHA256) Sign(data, privKey []byte) ([]byte, error) {
	// 计算明文摘要
	digest := sha256.Sum256(data)

	// 重建 ECDSA 私钥
	curve := elliptic.P256()
	pKey := new(ecdsa.PrivateKey)
	pKey.PublicKey.Curve = curve
	pKey.D = new(big.Int).SetBytes(privKey)
	pKey.PublicKey.X, pKey.PublicKey.Y = curve.ScalarBaseMult(privKey)

	// 签名
	r, s, err := ecdsa.Sign(rand.Reader, pKey, digest[:])
	if err != nil {
		return nil, fmt.Errorf("failed to sign: %s", err)
	}

	signature := append(padToSize(r.Bytes(), 32),
		padToSize(s.Bytes(), 32)...)

	return signature, nil
}

func (ECDSAP256SHA256) GenerateKey() ([]byte, []byte) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("failed to generate ECDSA key: %s", err))
	}
	privKeyBytes := privKey.D.Bytes()
	pubKeyBytes := append(padToSize(privKey.PublicKey.X.Bytes(), 32),
		padToSize(privKey.PublicKey.Y.Bytes(), 32)...)
	return privKeyBytes, pubKeyBytes
}

type ECDSAP384SHA384 struct{}

type MyReader struct {
}

func (MyReader) Read(p []byte) (n int, err error) {
	for i := 0; i < len(p); i++ {
		p[i] = 1
	}
	return len(p), nil
}

func (ECDSAP384SHA384) Sign(data, privKey []byte) ([]byte, error) {
	// 计算明文摘要
	digest := sha512.Sum384(data)

	// 重建 ECDSA 私钥
	var pKey *ecdsa.PrivateKey

	xpkey, err := x509.ParsePKCS8PrivateKey(privKey)
	if err != nil {
		curve := elliptic.P384()
		pKey = new(ecdsa.PrivateKey)
		pKey.PublicKey.Curve = curve
		pKey.D = new(big.Int).SetBytes(privKey)
		pKey.PublicKey.X, pKey.PublicKey.Y = curve.ScalarBaseMult(privKey)
	} else {
		pKey = xpkey.(*ecdsa.PrivateKey)
	}

	// 签名
	r, s, err := ecdsa.Sign(MyReader{}, pKey, digest[:])
	if err != nil {
		return nil, fmt.Errorf("failed to sign: %s", err)
	}

	signature := append(padToSize(r.Bytes(), 48), padToSize(s.Bytes(), 48)...)

	return signature, nil
}

func (ECDSAP384SHA384) GenerateKey() ([]byte, []byte) {
	privKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("failed to generate ECDSA key: %s", err))
	}
	privKeyBytes := privKey.D.Bytes()
	pubKeyBytes := append(padToSize(privKey.PublicKey.X.Bytes(), 48), padToSize(privKey.PublicKey.Y.Bytes(), 48)...)
	return privKeyBytes, pubKeyBytes
}

// ED25519 is the implementation of the Ed25519 signature algorithm
type ED25519 struct{}

func (ED25519) Sign(data, privKey []byte) ([]byte, error) {
	// 计算明文摘要
	digest := sha512.Sum512(data)

	// 使用 Ed25519 签名
	signature := ed25519.Sign(privKey, digest[:])

	return signature, nil
}

func (ED25519) GenerateKey() ([]byte, []byte) {
	// 生成 Ed25519 密钥对
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("failed to generate Ed25519 key: %s", err))
	}
	return privKey, pubKey
}
