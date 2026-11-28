package unwrap

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ParamVersions is the record's one param: its versions, sealed and redacted - every certificate's key the name
// holds (a rotation adds one; the old backups still need the old).
const ParamVersions = "versions"

// ParamNextVersion is the number the next version gets: monotonic, never one a deleted version had.
const ParamNextVersion = "next_version"

// NextVersion is a record's next version number: its own, at least one past every version it holds.
func NextVersion(params map[string]json.RawMessage, versions []Version) int {
	next := 1
	if text, ok := textOf(params[ParamNextVersion]); ok {
		if n, err := strconv.Atoi(text); err == nil {
			next = n
		}
	}
	for _, v := range versions {
		next = max(next, v.Version+1)
	}
	return next
}

// Version is one certificate and its key, in a record.
type Version struct {
	Version     int       `json:"version"` // 1..n, the service's
	Certificate []byte    `json:"certificate"`
	Thumbprint  string    `json:"thumbprint"`
	Bits        int       `json:"bits"`
	PrivateKey  []byte    `json:"private_key,omitempty"` // PKCS#8 DER; never in an Info
	CreatedAt   time.Time `json:"created_at"`
}

// Info is a version as it may be shown: never its key.
func (v Version) Info() Version {
	v.PrivateKey = nil
	return v
}

// Versions reads a record's versions, newest first; each one's thumbprint is its certificate's.
func Versions(params map[string]json.RawMessage) ([]Version, error) {
	text, ok := textOf(params[ParamVersions])
	if !ok {
		return nil, errors.New("the sealed key holds no versions")
	}
	var out []Version
	if err := json.Unmarshal([]byte(text), &out); err != nil || len(out) == 0 {
		return nil, errors.New("the sealed key's versions do not read")
	}
	for _, v := range out {
		if v.Thumbprint != Thumbprint(v.Certificate) {
			return nil, fmt.Errorf("the sealed key's version %d: its thumbprint is not its certificate's", v.Version)
		}
	}
	slices.SortFunc(out, func(a, b Version) int { return b.Version - a.Version })
	return out, nil
}

// encodeVersions is the record's params: its versions, and the next version's number.
func encodeVersions(versions []Version, next int) (map[string]json.RawMessage, error) {
	data, err := json.Marshal(versions)
	if err != nil {
		return nil, errors.New("the sealed key's versions could not be written")
	}
	defer clear(data)
	raw, err := json.Marshal(string(data))
	if err != nil {
		return nil, errors.New("the sealed key's versions could not be written")
	}
	nextRaw, _ := json.Marshal(strconv.Itoa(next))
	return map[string]json.RawMessage{ParamVersions: raw, ParamNextVersion: nextRaw}, nil
}

// Open is a version's key, checked again to be its certificate's (one that does not open is an error, never an
// empty key).
func (v Version) Open() (*rsa.PrivateKey, error) {
	parsed, err := x509.ParsePKCS8PrivateKey(v.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("the sealed key's version %d does not parse", v.Version)
	}
	priv, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("the sealed key's version %d is not RSA", v.Version)
	}
	cert, err := x509.ParseCertificate(v.Certificate)
	if err != nil {
		return nil, fmt.Errorf("the sealed key's version %d: its certificate does not parse", v.Version)
	}
	if pub, ok := cert.PublicKey.(*rsa.PublicKey); !ok || !pub.Equal(&priv.PublicKey) {
		return nil, fmt.Errorf("the sealed key's version %d: its key is not its certificate's", v.Version)
	}
	return priv, nil
}

// --- a secret's certificates -----------------------------------------------------------------------------------

// The params of a secret an unwrap serves (tresor specs/048, whatever its type): one certificate or a list, and their
// thumbprints.
const (
	SecretCertificate  = "certificate"
	SecretCertificates = "certificates"
	SecretThumbprint   = "thumbprint"
	SecretThumbprints  = "thumbprints"
)

// typedValue is a param as written: a string, or {type, value}.
func typedValue(raw json.RawMessage) (typ string, value json.RawMessage, ok bool) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return "VARCHAR", raw, true
	}
	var typed struct {
		Type  string          `json:"type"`
		Value json.RawMessage `json:"value"`
	}
	if json.Unmarshal(raw, &typed) != nil || typed.Type == "" {
		return "", nil, false
	}
	return strings.ToUpper(strings.TrimSpace(typed.Type)), typed.Value, true
}

// texts are a param's strings: a VARCHAR, or a LIST(VARCHAR) (VARCHAR[]).
func texts(raw json.RawMessage) ([]string, error) {
	typ, value, ok := typedValue(raw)
	if !ok {
		return nil, errors.New("is neither a string nor {type, value}")
	}
	switch typ {
	case "VARCHAR":
		var s string
		if json.Unmarshal(value, &s) != nil {
			return nil, errors.New("is not a string")
		}
		return []string{s}, nil
	case "VARCHAR[]", "LIST(VARCHAR)":
		var out []string
		if json.Unmarshal(value, &out) != nil {
			return nil, errors.New("is not a list of strings")
		}
		return out, nil
	}
	return nil, errors.New("is not VARCHAR or LIST(VARCHAR)")
}

// certificateDER reads one certificate's text: base64 DER (or a PEM).
func certificateDER(text string) ([]byte, error) {
	if block, _ := pem.Decode([]byte(text)); block != nil {
		if block.Type != "CERTIFICATE" {
			return nil, errors.New("holds a PEM that is not a CERTIFICATE")
		}
		return block.Bytes, nil
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), ""))
	if err != nil {
		return nil, errors.New("holds a certificate that is not base64 DER")
	}
	return der, nil
}

// certsOf reads one param's certificates, in its order.
func certsOf(params map[string]json.RawMessage, name string) ([][]byte, error) {
	raw, ok := params[name]
	if !ok {
		return nil, nil
	}
	list, err := texts(raw)
	if err != nil {
		return nil, fmt.Errorf("parameter %q %v", name, err)
	}
	out := make([][]byte, 0, len(list))
	for _, text := range list {
		der, err := certificateDER(text)
		if err != nil {
			return nil, fmt.Errorf("parameter %q %v", name, err)
		}
		if _, err := x509.ParseCertificate(der); err != nil {
			return nil, fmt.Errorf("parameter %q holds a certificate that does not parse", name)
		}
		out = append(out, der)
	}
	return out, nil
}

// tpsOf reads one param's thumbprints, upper-case, in its order; has says whether the secret has the param.
func tpsOf(params map[string]json.RawMessage, name string) ([]string, bool, error) {
	raw, ok := params[name]
	if !ok {
		return nil, false, nil
	}
	list, err := texts(raw)
	if err != nil {
		return nil, true, fmt.Errorf("parameter %q %v", name, err)
	}
	out := make([]string, len(list))
	for i, tp := range list {
		out[i] = strings.ToUpper(strings.TrimSpace(tp))
	}
	return out, true, nil
}

// CertificatesOf are the certificates a secret names - `certificate` and `certificates`, each once: the
// allow-list of the key's versions that may serve it.
func CertificatesOf(params map[string]json.RawMessage) ([][]byte, error) {
	var out [][]byte
	for _, name := range []string{SecretCertificate, SecretCertificates} {
		certs, err := certsOf(params, name)
		if err != nil {
			return nil, err
		}
		for _, der := range certs {
			if !slices.ContainsFunc(out, func(c []byte) bool { return bytes.Equal(c, der) }) {
				out = append(out, der)
			}
		}
	}
	return out, nil
}

// Matching are the record's versions whose certificate is one of certs, newest first.
func Matching(versions []Version, certs [][]byte) []Version {
	var out []Version
	for _, v := range versions {
		if slices.ContainsFunc(certs, func(c []byte) bool { return bytes.Equal(c, v.Certificate) }) {
			out = append(out, v)
		}
	}
	return out
}

// CheckSecret checks, at a write, a secret whose param unwraps with a record's versions: it names at least one
// certificate, each one a version's; a thumbprint is its certificate's - `thumbprint` the `certificate`'s,
// `thumbprints` the `certificates`' in the same order.
func CheckSecret(params map[string]json.RawMessage, versions []Version, keyName string) error {
	return CheckSecretBy(params, func(c []byte) bool { return len(Matching(versions, [][]byte{c})) > 0 },
		fmt.Sprintf("the sealed key %q", keyName))
}

// CheckSecretBy is CheckSecret for a key whose versions held says (a KMS's: by their public keys); key names it
// in the refusal.
func CheckSecretBy(params map[string]json.RawMessage, held func(cert []byte) bool, key string) error {
	certs, err := CertificatesOf(params)
	if err != nil {
		return err
	}
	if len(certs) == 0 {
		return errors.New("a secret that unwraps names its certificates (certificates, or certificate)")
	}
	for _, c := range certs {
		if !held(c) {
			return fmt.Errorf("the certificate %s is no version of %s", Thumbprint(c), key)
		}
	}
	for _, pair := range [][2]string{{SecretCertificate, SecretThumbprint}, {SecretCertificates, SecretThumbprints}} {
		tps, has, err := tpsOf(params, pair[1])
		if err != nil {
			return err
		}
		if !has {
			continue
		}
		certs, _ := certsOf(params, pair[0])
		if len(certs) != len(tps) {
			return fmt.Errorf("parameter %q lists a thumbprint for each of %q, in its order", pair[1], pair[0])
		}
		for i, c := range certs {
			if Thumbprint(c) != tps[i] {
				return fmt.Errorf("parameter %q: %s is not the thumbprint of %q's certificate %d", pair[1], tps[i], pair[0], i+1)
			}
		}
	}
	return nil
}
