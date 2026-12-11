package sign

import (
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
)

// MarshalPrivate is a private key as the sealed store keeps it: PKCS#8 DER.
func MarshalPrivate(signer crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return nil, errors.New("the private key does not encode")
	}
	return der, nil
}

// ParsePrivate reads one private key: a PEM block (PRIVATE KEY, RSA PRIVATE KEY, EC PRIVATE KEY) or base64 PKCS#8
// DER - as a key record holds it, or the sealed store's DER. The error never quotes the key.
func ParsePrivate(text string) (crypto.Signer, error) {
	text = strings.TrimSpace(text)
	var der []byte
	kind := "PRIVATE KEY"
	if block, rest := pem.Decode([]byte(text)); block != nil {
		if strings.TrimSpace(string(rest)) != "" {
			return nil, errors.New("one PEM block per key")
		}
		der, kind = block.Bytes, block.Type
	} else {
		raw, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return nil, errors.New("a key is a PEM block or base64 PKCS#8 DER")
		}
		der = raw
	}
	return parseDER(kind, der)
}

// ParsePrivateDER reads the sealed store's PKCS#8 DER.
func ParsePrivateDER(der []byte) (crypto.Signer, error) { return parseDER("PRIVATE KEY", der) }

func parseDER(kind string, der []byte) (crypto.Signer, error) {
	var key any
	var err error
	switch kind {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(der)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(der)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(der)
	default:
		return nil, errors.New("a PEM block of a private key: PRIVATE KEY, RSA PRIVATE KEY or EC PRIVATE KEY")
	}
	if err != nil {
		return nil, errors.New("the private key does not parse")
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("not a signing key")
	}
	return signer, nil
}
