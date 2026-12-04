// Package unwrap is spec 039's unwrap (tresor specs/048, 050): a SQL Server certificate's RSA key unwraps a
// backup's content key for a mint, and what a mint answers is the PLAINTEXTKEYBLOB of one backup - never the key.
// The service knows no secret type: the key is where the operation's reference says - a record of the service's
// own type tresor_unwrap_key (never served, as a service login: mint+unwrap://key/<name>) or a value in a
// reference source (mint+unwrap://ref+<scheme>://...), both decrypted here; or a key in a KMS, decrypted there
// (mint+unwrap://azkv/<vault>/<key>). Nothing here logs or puts in an error a key, an input or what it unwraps.
package unwrap

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/hugr-lab/tresor-server/internal/material"
)

// Type is the key record's type (the owner, 2026-11-28: as a service login): written by an administrator with the
// ordinary PUT, its `keys` redacted, never served (not listed, 404 on a read, granted to no one).
const Type = "tresor_unwrap_key"

// ParamKeys is a key record's one param: its private keys, a VARCHAR or a VARCHAR[] - each a PEM, base64 DER, or a
// ref+ reference to one.
const ParamKeys = "keys"

// RefPrefix begins a param served by a mint (an operation): mint+unwrap://key/<name> (a key record),
// mint+unwrap://ref+<scheme>://... (a key in a reference source), or mint+unwrap://<source>/<key> (a key in a KMS:
// azkv, spec 039 phase 2).
const RefPrefix = "mint+unwrap://"

// MaxInput is the most an unwrap takes: a wrapped key of an RSA-4096 certificate.
const MaxInput = 512

// IsType says whether a record's type is the key record's.
func IsType(typ string) bool { return strings.EqualFold(typ, Type) }

// reservedForm is what a client takes for a computed param's reference, whatever the operation (tresor's protocol
// reserves it): a VARCHAR beginning mint+<operation>://, an operation lower case. Another spelling is another
// operation: mint+Unwrap:// is no reference to unwrap.
var reservedForm = regexp.MustCompile(`^mint\+([a-z0-9_-]+)://`)

// operationName is an operation's spelling: lower case.
var operationName = regexp.MustCompile(`^[a-z0-9_-]+$`)

// OperationName says whether a text is an operation's name, as the reserved form spells one.
func OperationName(op string) bool { return operationName.MatchString(op) }

// ReservedOperation is the operation a text names when it is of the reserved form mint+<operation>://….
func ReservedOperation(text string) (string, bool) {
	m := reservedForm.FindStringSubmatch(text)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// TextOf is a param's text when it is a VARCHAR: a string, or a typed VARCHAR's value (the type in any case).
func TextOf(raw json.RawMessage) (string, bool) { return textOf(raw) }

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
	if json.Unmarshal(raw, &typed) == nil && strings.EqualFold(strings.TrimSpace(typed.Type), "VARCHAR") {
		return typed.Value, true
	}
	return "", false
}

// IsOperation says whether a param, of any name, is computed (tresor specs/050): its value (a string, or a typed
// VARCHAR's) the reference to its operation, mint+unwrap://... (the scheme as written: lower case) - served as
// stored (the reference, never a key), computed by a mint that names the operation.
func IsOperation(name string, raw json.RawMessage) bool {
	text, ok := textOf(raw)
	return ok && strings.HasPrefix(text, RefPrefix)
}

// Operations are the params of a secret served by a mint, each with its reference.
func Operations(params map[string]json.RawMessage) map[string]string {
	out := map[string]string{}
	for k, raw := range params {
		if IsOperation(k, raw) {
			out[k], _ = textOf(raw)
		}
	}
	return out
}

// Ref is a mint+unwrap:// reference: a key record's (Record, its name), a reference source's value (Material, the
// ref+ text), or a key in a KMS (its Scheme, and Where - what follows it, the source's to parse).
type Ref struct {
	Record        string
	Material      string
	Scheme, Where string
}

// Held says whether the service decrypts with the key itself (a key record, a reference source's value): OAEP,
// then PKCS#1 v1.5 (tresor specs/050). A KMS's key decrypts in the KMS, OAEP only.
func (r Ref) Held() bool { return r.Record != "" || r.Material != "" }

// String is the reference as logged: where, never a value.
func (r Ref) String() string {
	switch {
	case r.Record != "":
		return RefPrefix + "key/" + r.Record
	case r.Material != "":
		return RefPrefix + r.Material
	}
	return RefPrefix + r.Scheme + "/" + r.Where
}

// ParseRef reads mint+unwrap://key/<name> (a key record), mint+unwrap://ref+<scheme>://... (a reference source's
// value: whether a source admits it is the resolver's to say), or mint+unwrap://<source>/<where> (a key in a KMS:
// whether one is configured, and admits it, is the source's to say).
func ParseRef(ref string) (Ref, error) {
	rest, ok := strings.CutPrefix(ref, RefPrefix)
	if !ok {
		return Ref{}, errors.New("is no mint+unwrap:// reference")
	}
	if strings.HasPrefix(rest, material.Prefix) {
		return Ref{Material: rest}, nil
	}
	if name, ok := strings.CutPrefix(rest, "key/"); ok {
		if name == "" {
			return Ref{}, errors.New("is no mint+unwrap://key/<name> reference")
		}
		return Ref{Record: name}, nil
	}
	scheme, where, ok := strings.Cut(rest, "/")
	if !ok || where == "" || !material.SchemeName(scheme) {
		return Ref{}, errors.New("is no mint+unwrap://key/<name>, mint+unwrap://ref+<scheme>://... nor " +
			"mint+unwrap://<source>/<key> reference")
	}
	return Ref{Scheme: scheme, Where: where}, nil
}

// Thumbprint is a certificate's: the upper-case hex SHA-1 of its DER, as SQL Server shows it.
func Thumbprint(der []byte) string {
	sum := sha1.Sum(der)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// ErrInput is every unwrap's failure, whatever its cause: the caller is never told which step failed.
var ErrInput = errors.New("the input does not unwrap")

// the PLAINTEXTKEYBLOB's algorithms and their key lengths
var keyLengths = []struct{ alg, size uint32 }{
	{0x660E, 16}, // CALG_AES_128
	{0x660F, 24}, // CALG_AES_192
	{0x6610, 32}, // CALG_AES_256
	{0x6603, 24}, // CALG_3DES
}

// blobSize is a PLAINTEXTKEYBLOB's, as SQL Server writes it whatever the key's length - and the v1.5 decoy's.
const blobSize = 44

// Padding is what a mint's context.padding allows (tresor specs/050): both in turn (none said), or one.
type Padding int

const (
	// PaddingAny: RSA-OAEP (SHA-256) first, then PKCS#1 v1.5 - both run when OAEP fails.
	PaddingAny Padding = iota
	// PaddingOAEP: RSA-OAEP with SHA-256 (hash and MGF1), no label - SQL Server 2025's.
	PaddingOAEP
	// PaddingPKCS1v15: PKCS#1 v1.5, with implicit rejection - SQL Server 2017-2022's.
	PaddingPKCS1v15
)

// String is the padding as context.padding and the audit name it: oaep-sha256, pkcs1v15 ("" for PaddingAny).
func (p Padding) String() string {
	switch p {
	case PaddingOAEP:
		return "oaep-sha256"
	case PaddingPKCS1v15:
		return "pkcs1v15"
	}
	return ""
}

// ParsePadding reads context.padding: oaep-sha256 or pkcs1v15; ok false for any other.
func ParsePadding(s string) (Padding, bool) {
	switch s {
	case "oaep-sha256":
		return PaddingOAEP, true
	case "pkcs1v15":
		return PaddingPKCS1v15, true
	}
	return PaddingAny, false
}

// Unwrap is SQL Server's with a key the service holds: the wrapped key as the backup stores it (CryptoAPI,
// little-endian) reversed, decrypted, and checked as a PLAINTEXTKEYBLOB. The decryption is RSA-OAEP (SHA-256,
// MGF1-SHA-256) and, when that does not give a PLAINTEXTKEYBLOB, always PKCS#1 v1.5 too (tresor specs/050): a
// failure takes both steps, whichever failed. v1.5 rejects implicitly - rsa.DecryptPKCS1v15SessionKey into 44
// random bytes, which a bad padding leaves as they are, so a padding failure is a blob that does not check, the
// same as any other. padding restricts it to one step. It answers the padding that served; any failure is
// ErrInput, wrapped with the step for the service's log only.
func Unwrap(priv *rsa.PrivateKey, wrapped []byte, padding Padding) ([]byte, Padding, error) {
	used := PaddingPKCS1v15
	blob, err := UnwrapWith(priv.Size(), wrapped, func(ct []byte) ([]byte, error) {
		if padding != PaddingPKCS1v15 {
			// rsa.DecryptOAEP's MGF1 uses the same hash (SHA-256), as SQL Server's
			if blob, err := rsa.DecryptOAEP(sha256.New(), nil, priv, ct, nil); err == nil {
				if plaintextKeyBlob(blob) {
					used = PaddingOAEP
					return blob, nil
				}
				clear(blob)
			}
			if padding == PaddingOAEP {
				return nil, ErrInput
			}
		}
		decoy := make([]byte, blobSize) // fresh for every call: a decoy reused would tell a failure
		if _, err := rand.Read(decoy); err != nil {
			return nil, fmt.Errorf("the decoy: %w", err) // crypto/rand does not fail: not the input's
		}
		if err := rsa.DecryptPKCS1v15SessionKey(nil, priv, ct, decoy); err != nil {
			clear(decoy)
			return nil, ErrInput // the ciphertext's size, or over the modulus
		}
		return decoy, nil // the blob, or the random bytes: checked alike
	})
	if err != nil {
		return nil, PaddingAny, err
	}
	return blob, used, nil
}

// UnwrapWith is Unwrap with the decryption elsewhere (a key in a KMS, spec 039): size is the key's modulus in
// bytes; decrypt gets the ciphertext reversed (big-endian, as RSA-OAEP-256 takes it) and answers ErrInput for one
// that does not decrypt - any other error of its own is returned as it is (not the input's: the KMS's). What it
// decrypts is checked as a PLAINTEXTKEYBLOB exactly as Unwrap's.
func UnwrapWith(size int, wrapped []byte, decrypt func(ct []byte) ([]byte, error)) ([]byte, error) {
	return unwrapWith(size, wrapped, true, decrypt)
}

// UnwrapAsGiven is UnwrapWith for an EKM key's wrapped key (SQL Server Connector, tresor specs/050): the bytes as
// the backup stores them are the ciphertext, not reversed.
func UnwrapAsGiven(size int, wrapped []byte, decrypt func(ct []byte) ([]byte, error)) ([]byte, error) {
	return unwrapWith(size, wrapped, false, decrypt)
}

func unwrapWith(size int, wrapped []byte, reverse bool, decrypt func(ct []byte) ([]byte, error)) ([]byte, error) {
	if len(wrapped) == 0 || len(wrapped) > MaxInput {
		return nil, fmt.Errorf("%w: its size", ErrInput)
	}
	if len(wrapped) != size {
		return nil, fmt.Errorf("%w: not the key's size", ErrInput)
	}
	ct := make([]byte, len(wrapped))
	for i, b := range wrapped {
		if reverse {
			ct[len(ct)-1-i] = b
		} else {
			ct[i] = b
		}
	}
	blob, err := decrypt(ct)
	if errors.Is(err, ErrInput) {
		return nil, fmt.Errorf("%w: decryption", ErrInput)
	}
	if err != nil {
		return nil, err
	}
	if !plaintextKeyBlob(blob) {
		clear(blob)
		return nil, fmt.Errorf("%w: not a PLAINTEXTKEYBLOB", ErrInput)
	}
	return blob, nil
}

// plaintextKeyBlob checks a PLAINTEXTKEYBLOB (tresor specs/048, unwrap): a 12-byte header - bType 0x08, bVersion
// 0x02, reserved 0, a known aiKeyAlg, dwKeySize its key's length - the key's bytes present, and what follows them
// zeros up to SQL Server's 44 bytes. It is answered as decrypted. In constant time over the decrypted bytes
// (crypto/subtle, as tresor's reference server): every field and every byte is looked at whatever an earlier one
// held, so the check's time tells nothing of a plaintext - only its length, which is OAEP's answer or v1.5's
// fixed 44.
func plaintextKeyBlob(b []byte) bool {
	if len(b) < 12 || len(b) > blobSize {
		return false
	}
	ok := subtle.ConstantTimeByteEq(b[0], 0x08) & subtle.ConstantTimeByteEq(b[1], 0x02) &
		subtle.ConstantTimeByteEq(b[2], 0) & subtle.ConstantTimeByteEq(b[3], 0)
	alg, size := binary.LittleEndian.Uint32(b[4:8]), binary.LittleEndian.Uint32(b[8:12])
	known, want := 0, 0 // the algorithm's key length, selected without a branch; 0 when none
	for _, k := range keyLengths {
		eq := subtle.ConstantTimeCompare(u32(alg), u32(k.alg)) & subtle.ConstantTimeCompare(u32(size), u32(k.size))
		known |= eq
		want = subtle.ConstantTimeSelect(eq, int(k.size), want)
	}
	ok &= known & subtle.ConstantTimeLessOrEq(12+want, len(b))
	pad := 0 // a byte past the key that is not zero
	for i := 12; i < len(b); i++ {
		pad |= subtle.ConstantTimeLessOrEq(12+want, i) & (1 ^ subtle.ConstantTimeByteEq(b[i], 0))
	}
	return ok&(1^pad) == 1
}

// u32 is a little-endian uint32's bytes, for a comparison in constant time.
func u32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }
