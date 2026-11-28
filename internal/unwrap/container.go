package unwrap

import (
	"bytes"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/pkcs12"
)

// The import's refusals (spec 039): each names what, never a value.
var (
	ErrPassword    = errors.New("the key does not open with that password")
	ErrNoPassword  = errors.New("the key is encrypted: a password is needed")
	ErrNotTheCerts = errors.New("the key's modulus is not the certificate's")
	ErrNotRSA      = errors.New("the key is not RSA")
)

// The modulus' bounds: SQL Server's certificates (2048-4096).
const (
	MinBits = 2048
	MaxBits = 4096
)

// Import opens a certificate (DER or PEM) and its key - a PVK (SQL Server's BACKUP CERTIFICATE), a PFX/PKCS#12,
// or a PEM (PKCS#1, PKCS#8) - with its password, and checks them: an RSA key of 2048-4096 bits, the certificate's
// own. Neither the container nor the password is kept.
func Import(certificate, key, password []byte) (*Key, error) {
	der, pub, err := parseCertificate(certificate)
	if err != nil {
		return nil, err
	}
	priv, err := parseKey(key, password)
	if err != nil {
		return nil, err
	}
	if bits := priv.N.BitLen(); bits < MinBits || bits > MaxBits {
		return nil, fmt.Errorf("an RSA key of %d bits: %d to %d are imported", bits, MinBits, MaxBits)
	}
	if !pub.Equal(&priv.PublicKey) {
		return nil, ErrNotTheCerts
	}
	return &Key{Certificate: der, Thumbprint: Thumbprint(der), Bits: priv.N.BitLen(), Private: priv}, nil
}

// parseCertificate reads a DER or a PEM certificate: its DER and RSA public key.
func parseCertificate(data []byte) ([]byte, *rsa.PublicKey, error) {
	der := data
	if block, _ := pem.Decode(data); block != nil {
		if block.Type != "CERTIFICATE" {
			return nil, nil, errors.New("the certificate's PEM is not a CERTIFICATE")
		}
		der = block.Bytes
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, errors.New("the certificate does not parse (DER or PEM)")
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, nil, errors.New("the certificate's key is not RSA")
	}
	return bytes.Clone(der), pub, nil
}

const pvkMagic = 0xB0B5F11E

// parseKey reads a PVK, a PEM or a PFX, by its content.
func parseKey(data, password []byte) (*rsa.PrivateKey, error) {
	switch {
	case len(data) >= 4 && binary.LittleEndian.Uint32(data) == pvkMagic:
		return parsePVK(data, password)
	case bytes.Contains(data, []byte("-----BEGIN")):
		return parsePEM(data, password)
	}
	return parsePFX(data, password)
}

// parsePVK reads Microsoft's PVK: a header (magic, reserved, key type, encrypted, salt length, key length), the
// salt, then a PRIVATEKEYBLOB whose bytes after its 8-byte BLOBHEADER are RC4-encrypted with
// SHA1(salt || password)[:16] (or the old 40-bit key: its first 5 bytes) when the header says so.
func parsePVK(data, password []byte) (*rsa.PrivateKey, error) {
	if len(data) < 24 {
		return nil, errors.New("the PVK is shorter than its header")
	}
	u32 := func(at int) uint32 { return binary.LittleEndian.Uint32(data[at:]) }
	encrypted, saltLen, keyLen := u32(12), u32(16), u32(20)
	if saltLen > 1024 || keyLen > 64<<10 || uint64(len(data)) < 24+uint64(saltLen)+uint64(keyLen) {
		return nil, errors.New("the PVK's lengths are not its size")
	}
	salt := data[24 : 24+saltLen]
	blob := data[24+saltLen : 24+saltLen+keyLen]
	// BLOBHEADER: PRIVATEKEYBLOB (0x07), version 2, reserved, an RSA key exchange or signature key
	if len(blob) < 8 || blob[0] != 0x07 || blob[1] != 0x02 {
		return nil, errors.New("the PVK holds no PRIVATEKEYBLOB")
	}
	if alg := binary.LittleEndian.Uint32(blob[4:]); alg != 0xA400 && alg != 0x2400 {
		return nil, ErrNotRSA
	}
	body := blob[8:]
	if encrypted == 0 {
		return rsaBlob(body)
	}
	if len(password) == 0 {
		return nil, ErrNoPassword
	}
	h := sha1.New()
	h.Write(salt)
	h.Write(password)
	sum := h.Sum(nil)
	defer clear(sum)
	weak := make([]byte, 16)
	copy(weak, sum[:5])
	defer clear(weak)
	for _, key := range [][]byte{sum[:16], weak} {
		plain := make([]byte, len(body))
		c, err := rc4.NewCipher(key)
		if err != nil {
			return nil, ErrPassword
		}
		c.XORKeyStream(plain, body)
		priv, err := rsaBlob(plain)
		clear(plain)
		if err == nil {
			return priv, nil
		}
	}
	return nil, ErrPassword // the one answer, whatever did not open
}

// rsaBlob reads an RSA2 blob: RSAPUBKEY ('RSA2', bit length, public exponent), then little-endian the modulus
// (bits/8), prime1, prime2, exponent1, exponent2, coefficient (bits/16 each) and the private exponent (bits/8).
func rsaBlob(b []byte) (*rsa.PrivateKey, error) {
	if len(b) < 12 || string(b[:4]) != "RSA2" {
		return nil, errors.New("the key blob is not an RSA private key")
	}
	bits := binary.LittleEndian.Uint32(b[4:])
	exp := binary.LittleEndian.Uint32(b[8:])
	if bits == 0 || bits%16 != 0 || bits > 16384 {
		return nil, errors.New("the key blob's bit length is not one")
	}
	full, half := int(bits/8), int(bits/16)
	if len(b) < 12+2*full+5*half {
		return nil, errors.New("the key blob is shorter than its bit length")
	}
	at := 12
	next := func(n int) *big.Int {
		le := b[at : at+n]
		at += n
		be := make([]byte, n)
		for i, c := range le {
			be[n-1-i] = c
		}
		v := new(big.Int).SetBytes(be)
		clear(be)
		return v
	}
	n := next(full)
	p, q := next(half), next(half)
	_, _, _ = next(half), next(half), next(half) // exponent1, exponent2, coefficient: recomputed
	d := next(full)
	if exp < 3 || exp > 1<<31-1 {
		return nil, errors.New("the key blob's public exponent is not one")
	}
	priv := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: int(exp)}, D: d, Primes: []*big.Int{p, q}}
	if err := priv.Validate(); err != nil {
		return nil, errors.New("the key blob is not a consistent RSA key")
	}
	priv.Precompute()
	return priv, nil
}

// parsePEM reads PKCS#1 or PKCS#8, unencrypted - or a legacy encrypted PKCS#1 (Proc-Type) with its password.
func parsePEM(data, password []byte) (*rsa.PrivateKey, error) {
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, errors.New("the PEM holds no private key (PKCS#1 or PKCS#8)")
		}
		der := block.Bytes
		//lint:ignore SA1019 the legacy encrypted PEM is what some tools still write
		if x509.IsEncryptedPEMBlock(block) { //nolint:staticcheck
			if len(password) == 0 {
				return nil, ErrNoPassword
			}
			var err error
			der, err = x509.DecryptPEMBlock(block, password) //nolint:staticcheck
			if err != nil {
				return nil, ErrPassword
			}
		}
		switch block.Type {
		case "RSA PRIVATE KEY":
			priv, err := x509.ParsePKCS1PrivateKey(der)
			if err != nil {
				return nil, errors.New("the PEM's RSA PRIVATE KEY does not parse")
			}
			return priv, nil
		case "PRIVATE KEY":
			return pkcs8RSA(der)
		case "ENCRYPTED PRIVATE KEY":
			return nil, errors.New("an encrypted PKCS#8 PEM is not read: give the PVK or the PFX, or the key unencrypted")
		case "EC PRIVATE KEY":
			return nil, ErrNotRSA
		}
	}
}

func pkcs8RSA(der []byte) (*rsa.PrivateKey, error) {
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errors.New("the PKCS#8 key does not parse")
	}
	priv, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, ErrNotRSA
	}
	return priv, nil
}

// parsePFX reads a PKCS#12 file's private key (a PFX of BACKUP CERTIFICATE … FORMAT = 'PFX').
func parsePFX(data, password []byte) (*rsa.PrivateKey, error) {
	blocks, err := pkcs12.ToPEM(data, string(password))
	if errors.Is(err, pkcs12.ErrIncorrectPassword) {
		return nil, ErrPassword
	}
	if err != nil && len(data) > 0 && data[0] == 0x30 {
		// a DER sequence: a PFX, of a kind golang.org/x/crypto/pkcs12 does not read (a SHA-256 MAC, SQL Server 2025's)
		return nil, errors.New("the PFX is not read by this version (its MAC or cipher): give the key as a PVK " +
			"(BACKUP CERTIFICATE … WITH PRIVATE KEY (FILE = …)) or a PEM")
	}
	if err != nil {
		return nil, errors.New("the key is none of PVK, PFX or PEM")
	}
	for _, b := range blocks {
		if b.Type != "PRIVATE KEY" {
			continue
		}
		if priv, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
			return priv, nil
		}
		return pkcs8RSA(b.Bytes)
	}
	return nil, errors.New("the PFX holds no private key")
}
