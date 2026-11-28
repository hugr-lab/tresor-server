package unwrap

// A secret's certificates (tresor specs/048, whatever its type): the allow-list of the keys that serve it.

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
)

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

// ThumbprintsOf are the thumbprints a secret names - `thumbprint` and `thumbprints`, upper-case, each once: an EKM
// key's (an ASYMMETRIC KEY in Key Vault, tresor specs/050), which no certificate gives.
func ThumbprintsOf(params map[string]json.RawMessage) []string {
	var out []string
	for _, name := range []string{SecretThumbprint, SecretThumbprints} {
		tps, _, err := tpsOf(params, name)
		if err != nil {
			continue
		}
		for _, tp := range tps {
			if tp != "" && !slices.Contains(out, tp) {
				out = append(out, tp)
			}
		}
	}
	return out
}

// CheckSecretBy checks a secret whose param unwraps with a key - held says it serves a certificate (a held key's by
// its public key, a KMS's versions by theirs) - for the references check (an operator's: a write checks no value);
// key names it in the finding. The secret names at least one certificate, each one served; a thumbprint is its
// certificate's - `thumbprint` the `certificate`'s, `thumbprints` the `certificates`' in the same order.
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
			return fmt.Errorf("the certificate %s matches no key of %s", Thumbprint(c), key)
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
