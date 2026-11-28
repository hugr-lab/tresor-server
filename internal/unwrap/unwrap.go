// Package unwrap is spec 039's sealed key: a SQL Server certificate's RSA key, held by the service as a record of
// type tresor_unwrap_key that is never served, which unwraps a backup's content key for a mint (tresor specs/048).
// The key never leaves the service: what a mint answers is the PLAINTEXTKEYBLOB of one backup. Nothing here logs
// or puts in an error a key, a password, an input or what it unwraps.
package unwrap

import (
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Type is the sealed key's record type: never served, written only by tresor-server's own import.
const Type = "tresor_unwrap_key"

// RefPrefix begins a param served by a mint (an operation): mint+unwrap://key/<name> in phase 1.
const RefPrefix = "mint+unwrap://"

// MaxInput is the most an unwrap takes: a wrapped key of an RSA-4096 certificate.
const MaxInput = 512

// IsType says whether a record's type is the sealed key's.
func IsType(typ string) bool { return strings.EqualFold(typ, Type) }

// textOf is a param's text: a string, or a typed VARCHAR's value.
func textOf(raw json.RawMessage) (string, bool) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, true
	}
	var typed struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	}
	if json.Unmarshal(raw, &typed) == nil && strings.EqualFold(typed.Type, "VARCHAR") {
		return typed.Value, true
	}
	return "", false
}

// IsOperation says whether a param's value is a mint+unwrap:// reference: served by a mint, never in material.
func IsOperation(raw json.RawMessage) bool {
	text, ok := textOf(raw)
	return ok && strings.HasPrefix(text, RefPrefix)
}

// Operations are the params of a secret served by a mint, each with its reference.
func Operations(params map[string]json.RawMessage) map[string]string {
	out := map[string]string{}
	for k, raw := range params {
		if IsOperation(raw) {
			out[k], _ = textOf(raw)
		}
	}
	return out
}

// kmsKinds are the KMS references of spec 039's later phases: parsed, and refused by this version.
var kmsKinds = []string{"azkv/", "aws/", "gcp/", "vault/"}

// ParseRef reads mint+unwrap://key/<name>: the sealed key's name. A KMS's reference is refused by this version.
func ParseRef(ref string) (string, error) {
	rest, ok := strings.CutPrefix(ref, RefPrefix)
	if !ok {
		return "", errors.New("is no mint+unwrap:// reference")
	}
	for _, kind := range kmsKinds {
		if strings.HasPrefix(rest, kind) {
			return "", fmt.Errorf("names a key in a KMS (mint+unwrap://%s…): not served by this version - "+
				"a sealed key only, mint+unwrap://key/<name>", kind)
		}
	}
	name, ok := strings.CutPrefix(rest, "key/")
	if !ok || name == "" {
		return "", errors.New("is no mint+unwrap://key/<name> reference")
	}
	return name, nil
}

// Key is a certificate and its key, as an import opened them.
type Key struct {
	Certificate []byte // DER
	Thumbprint  string // upper-case hex SHA-1 of the DER
	Bits        int
	Private     *rsa.PrivateKey
}

// Thumbprint is a certificate's: the upper-case hex SHA-1 of its DER, as SQL Server shows it.
func Thumbprint(der []byte) string {
	sum := sha1.Sum(der)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// ErrInput is every unwrap's failure, whatever its cause: the caller is never told which step failed.
var ErrInput = errors.New("the input does not unwrap")

// the PLAINTEXTKEYBLOB's algorithms and their key lengths
var keyLengths = map[uint32]uint32{
	0x660E: 16, // CALG_AES_128
	0x660F: 24, // CALG_AES_192
	0x6610: 32, // CALG_AES_256
	0x6603: 24, // CALG_3DES
}

// blobSize is a PLAINTEXTKEYBLOB's, as SQL Server writes it whatever the key's length.
const blobSize = 44

// Unwrap is SQL Server's: the wrapped key as the backup stores it (CryptoAPI, little-endian) reversed, decrypted
// with RSA-OAEP (SHA-256, MGF1-SHA-256 - never PKCS#1 v1.5), and checked as a PLAINTEXTKEYBLOB. Any failure is
// ErrInput, wrapped with the step for the service's log only.
func Unwrap(priv *rsa.PrivateKey, wrapped []byte) ([]byte, error) {
	if len(wrapped) == 0 || len(wrapped) > MaxInput {
		return nil, fmt.Errorf("%w: its size", ErrInput)
	}
	if len(wrapped) != priv.Size() {
		return nil, fmt.Errorf("%w: not the key's size", ErrInput)
	}
	ct := make([]byte, len(wrapped))
	for i, b := range wrapped {
		ct[len(ct)-1-i] = b
	}
	// rsa.DecryptOAEP's MGF1 uses the same hash (SHA-256), as SQL Server's
	blob, err := rsa.DecryptOAEP(sha256.New(), nil, priv, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: decryption", ErrInput)
	}
	if !plaintextKeyBlob(blob) {
		clear(blob)
		return nil, fmt.Errorf("%w: not a PLAINTEXTKEYBLOB", ErrInput)
	}
	return blob, nil
}

// plaintextKeyBlob checks a PLAINTEXTKEYBLOB (tresor specs/048, unwrap): a 12-byte header - bType 0x08, bVersion
// 0x02, reserved 0, a known aiKeyAlg, dwKeySize its key's length - the key's bytes present, and what follows them
// zeros up to SQL Server's 44 bytes. It is answered as decrypted.
func plaintextKeyBlob(b []byte) bool {
	if len(b) < 12 || len(b) > blobSize || b[0] != 0x08 || b[1] != 0x02 || b[2] != 0 || b[3] != 0 {
		return false
	}
	want, ok := keyLengths[binary.LittleEndian.Uint32(b[4:8])]
	if !ok || binary.LittleEndian.Uint32(b[8:12]) != want || len(b) < 12+int(want) {
		return false
	}
	pad := byte(0)
	for _, c := range b[12+want:] {
		pad |= c
	}
	return pad == 0
}
