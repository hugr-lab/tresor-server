package sign

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hugr-lab/tresor-server/internal/state"
)

// RefPrefix begins a param computed by a sign: mint+sign://generate (a key the service made for this secret),
// mint+sign://key/<name> (a key record an administrator wrote), mint+sign://transit/<mount>/<key> (a Transit key an
// operator made).
const RefPrefix = "mint+sign://"

// GenerateRef is the reference asking the service for a key (tresor specs/060), served as stored.
const GenerateRef = RefPrefix + "generate"

// The secret's params the operation reads (tresor specs/060).
const (
	ParamAlgorithm  = "algorithm"
	ParamPublicKeys = "public_keys"
	ParamContext    = "signature_context"
	ParamRotation   = "rotation_period"
)

// Type is a key record's type (keys made outside, written by an administrator): never served, as tresor_unwrap_key.
const Type = "tresor_signing_key"

// ParamKeys is a key record's one param: its private keys (a VARCHAR, or a VARCHAR[]), each PEM or base64 PKCS#8.
const ParamKeys = "keys"

// IsType: the key record's type, in any case.
func IsType(typ string) bool { return strings.EqualFold(typ, Type) }

// Ref is a parsed mint+sign:// reference.
type Ref struct {
	Generate bool
	Record   string // mint+sign://key/<name>
	Mount    string // mint+sign://transit/<mount>/<key>
	Key      string
	Scheme   string // mint+sign://<source>/<where>: a key in a configured source (spec 046)
	Where    string
}

// Made: the service made (and keeps) the key.
func (r Ref) Made() bool { return r.Generate }

// String is the reference as logged.
func (r Ref) String() string {
	switch {
	case r.Generate:
		return GenerateRef
	case r.Record != "":
		return RefPrefix + "key/" + r.Record
	case r.Scheme != "":
		return RefPrefix + r.Scheme + "/" + r.Where
	}
	return RefPrefix + "transit/" + r.Mount + "/" + r.Key
}

var segment = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}$`)

// ParseRef reads a mint+sign:// reference.
func ParseRef(text string) (Ref, error) {
	rest, ok := strings.CutPrefix(text, RefPrefix)
	if !ok {
		return Ref{}, errors.New("is no mint+sign:// reference")
	}
	if rest == "generate" {
		return Ref{Generate: true}, nil
	}
	if name, ok := strings.CutPrefix(rest, "key/"); ok && name != "" {
		return Ref{Record: name}, nil
	}
	if where, ok := strings.CutPrefix(rest, "transit/"); ok {
		mount, key, ok := strings.Cut(where, "/")
		if ok && segment.MatchString(mount) && segment.MatchString(key) && mount != ".." && key != ".." {
			return Ref{Mount: mount, Key: key}, nil
		}
		return Ref{}, errors.New("is no mint+sign://transit/<mount>/<key> reference")
	}
	// spec 046: a key of a configured source - its kind's (azkv, aws, gcp) or a named one; the source reads where
	if scheme, where, ok := strings.Cut(rest, "/"); ok && sourceName.MatchString(scheme) && where != "" {
		return Ref{Scheme: scheme, Where: where}, nil
	}
	return Ref{}, errors.New("is no mint+sign://generate, mint+sign://key/<name>, mint+sign://transit/<mount>/<key> nor " +
		"mint+sign://<source>/<key> reference")
}

// sourceName is a source's name, as the references' schemes are (material): a lower-case letter, then letters and
// digits with single dashes.
var sourceName = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

// Operations are a secret's params holding a mint+sign:// reference (a string, or a typed VARCHAR), by name.
func Operations(params map[string]json.RawMessage) map[string]string {
	out := map[string]string{}
	for k, raw := range params {
		if text, ok := varchar(raw); ok && strings.HasPrefix(text, RefPrefix) {
			out[k] = text
		}
	}
	return out
}

// IsOperation: a param holding a mint+sign:// reference.
func IsOperation(raw json.RawMessage) bool {
	text, ok := varchar(raw)
	return ok && strings.HasPrefix(text, RefPrefix)
}

// varchar is a param's text: a string, or a typed VARCHAR's value.
func varchar(raw json.RawMessage) (string, bool) {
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

// Text is a plain param's text (a string or a typed VARCHAR); false when absent or not one.
func Text(params map[string]json.RawMessage, key string) (string, bool) {
	raw, ok := params[key]
	if !ok {
		return "", false
	}
	return varchar(raw)
}

// Texts is a VARCHAR[] param's texts (a typed list, or a JSON array of strings); a single VARCHAR is one.
func Texts(raw json.RawMessage) ([]string, error) {
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list, nil
	}
	if s, ok := varchar(raw); ok {
		return []string{s}, nil
	}
	var typed struct {
		Type  string   `json:"type"`
		Value []string `json:"value"`
	}
	if json.Unmarshal(raw, &typed) == nil && typed.Value != nil {
		return typed.Value, nil
	}
	return nil, errors.New("is not a VARCHAR[] of base64 DER keys")
}

// PublicKeys reads the written public_keys (base64 DER SubjectPublicKeyInfo), each fitting the algorithm.
func PublicKeys(a Algorithm, raw json.RawMessage) ([]PublicKey, error) {
	texts, err := Texts(raw)
	if err != nil {
		return nil, err
	}
	out := make([]PublicKey, 0, len(texts))
	seen := map[string]bool{}
	for i, t := range texts {
		der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(t))
		if err != nil {
			return nil, errors.New("a key is not base64 DER")
		}
		pub, err := ParsePublic(a, der)
		if err != nil {
			return nil, errors.New("key " + itoa(i) + ": " + err.Error())
		}
		if !seen[pub.Fingerprint] {
			seen[pub.Fingerprint] = true
			out = append(out, pub)
		}
	}
	return out, nil
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// PublicKeysParam is public_keys as served: a typed VARCHAR[] of base64 DER.
func PublicKeysParam(keys []PublicKey) json.RawMessage {
	texts := make([]string, len(keys))
	for i, k := range keys {
		texts[i] = base64.StdEncoding.EncodeToString(k.DER)
	}
	raw, _ := json.Marshal(map[string]any{"type": "VARCHAR[]", "value": texts})
	return raw
}

// CheckContext: signature_context only beside ML-DSA, UTF-8, at most 255 bytes.
func CheckContext(a Algorithm, params map[string]json.RawMessage) (string, error) {
	raw, ok := params[ParamContext]
	if !ok {
		return "", nil
	}
	text, isText := varchar(raw)
	switch {
	case !a.Contextual():
		return "", errors.New("signature_context is for ML-DSA and SLH-DSA only")
	case !isText || !utf8.ValidString(text) || len(text) > 255:
		return "", errors.New("signature_context is UTF-8 text of at most 255 bytes")
	}
	return text, nil
}

var rotation = regexp.MustCompile(`^[1-9][0-9]*[smhd]$`)

// ParseRotation reads rotation_period ([1-9][0-9]*[smhd]); "" when absent.
func ParseRotation(params map[string]json.RawMessage) (string, error) {
	raw, ok := params[ParamRotation]
	if !ok {
		return "", nil
	}
	text, isText := varchar(raw)
	if !isText || !rotation.MatchString(text) {
		return "", errors.New("rotation_period is a positive whole number of s, m, h or d: 90d")
	}
	if _, err := RotationDuration(text); err != nil {
		return "", err
	}
	return text, nil
}

// RotationDuration is a rotation_period's length.
func RotationDuration(text string) (time.Duration, error) {
	unit := map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour}[text[len(text)-1]]
	var n int64
	for _, c := range text[:len(text)-1] {
		n = n*10 + int64(c-'0')
		if n > 1<<40 {
			return 0, errors.New("rotation_period is too long")
		}
	}
	return time.Duration(n) * unit, nil
}

// HiddenKey is the hidden param holding the key the service made for a secret (state.HiddenPrefix).
const HiddenKey = state.HiddenPrefix + "sign"

// Made is what the service keeps of a key it made: sealed (its PKCS#8 DER), or where it is in a store - Transit
// (mount, name), Key Vault (vault, name), AWS KMS (key: its ARN), Cloud KMS (key: its resource name).
type Made struct {
	Store   string `json:"store"` // sealed | transit | azkv | aws | gcp
	Private []byte `json:"private,omitempty"`
	Mount   string `json:"mount,omitempty"`
	Vault   string `json:"vault,omitempty"`
	Name    string `json:"name,omitempty"`
	Key     string `json:"key,omitempty"`
}

// The stores a made key may be in.
var madeStores = []string{"sealed", "transit", "azkv", "aws", "gcp"}

// MadeOf reads a secret's made key; false when it holds none.
func MadeOf(hidden map[string]json.RawMessage) (Made, bool) {
	raw, ok := hidden[HiddenKey]
	if !ok {
		return Made{}, false
	}
	var m Made
	if json.Unmarshal(raw, &m) != nil || !slices.Contains(madeStores, m.Store) {
		return Made{}, false
	}
	return m, true
}

// Hidden is m as the hidden param.
func (m Made) Hidden() map[string]json.RawMessage {
	raw, _ := json.Marshal(m)
	return map[string]json.RawMessage{HiddenKey: raw}
}
