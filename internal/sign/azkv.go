package sign

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"

	"github.com/hugr-lab/tresor-server/internal/material"
)

// AzKVOps are the Key Vault key operations sign uses (spec 046): azkeys.Client, or a test's.
type AzKVOps interface {
	CreateKey(ctx context.Context, name string, p azkeys.CreateKeyParameters, o *azkeys.CreateKeyOptions) (azkeys.CreateKeyResponse, error)
	GetKey(ctx context.Context, name, version string, o *azkeys.GetKeyOptions) (azkeys.GetKeyResponse, error)
	NewListKeyPropertiesVersionsPager(name string, o *azkeys.ListKeyPropertiesVersionsOptions) *runtime.Pager[azkeys.ListKeyPropertiesVersionsResponse]
	Sign(ctx context.Context, name, version string, p azkeys.SignParameters, o *azkeys.SignOptions) (azkeys.SignResponse, error)
	DeleteKey(ctx context.Context, name string, o *azkeys.DeleteKeyOptions) (azkeys.DeleteKeyResponse, error)
	PurgeDeletedKey(ctx context.Context, name string, o *azkeys.PurgeDeletedKeyOptions) (azkeys.PurgeDeletedKeyResponse, error)
	GetDeletedKey(ctx context.Context, name string, o *azkeys.GetDeletedKeyOptions) (azkeys.GetDeletedKeyResponse, error)
	UpdateKeyRotationPolicy(ctx context.Context, name string, p azkeys.KeyRotationPolicy, o *azkeys.UpdateKeyRotationPolicyOptions) (azkeys.UpdateKeyRotationPolicyResponse, error)
}

// azkvTimeout bounds one call to a vault, its retries included.
const azkvTimeout = 15 * time.Second

// azkvKeyName is a Key Vault key's name.
var azkvKeyName = regexp.MustCompile(`^[A-Za-z0-9-]{1,127}$`)

// azkvVaultName is a vault's name.
var azkvVaultName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,22}[a-z0-9]$`)

// azkvAlg is the algorithm's Key Vault signature algorithm, key type and size or curve; false when Key Vault has
// none (Ed25519, ML-DSA).
func azkvAlg(a Algorithm, hsm bool) (alg azkeys.SignatureAlgorithm, kty azkeys.KeyType, curve azkeys.CurveName, ok bool) {
	suffix := map[int]string{32: "256", 48: "384", 64: "512"}[a.InputSize()]
	switch a.Kind {
	case KindRSAPKCS1, KindRSAPSS:
		kty = azkeys.KeyTypeRSA
		if hsm {
			kty = azkeys.KeyTypeRSAHSM
		}
		prefix := "RS"
		if a.Kind == KindRSAPSS {
			prefix = "PS"
		}
		return azkeys.SignatureAlgorithm(prefix + suffix), kty, "", true
	case KindECDSA:
		kty = azkeys.KeyTypeEC
		if hsm {
			kty = azkeys.KeyTypeECHSM
		}
		return azkeys.SignatureAlgorithm("ES" + suffix), kty, azkeys.CurveName(a.Curve.Params().Name), true
	}
	return "", "", "", false
}

// azkvClassify is a Key Vault error as a key source's failure: 403 refused, 404 gone, 429/5xx unavailable, 400 a
// fault (ErrKeyType where a creation's parameters were refused).
func azkvClassify(err error, creating bool) error {
	var re *azcore.ResponseError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &re) && re.StatusCode == http.StatusForbidden:
		return fmt.Errorf("%w (Key Vault: 403 %s)", material.ErrKeyRefused, re.ErrorCode)
	case errors.As(err, &re) && re.StatusCode == http.StatusNotFound:
		return fmt.Errorf("%w (Key Vault: 404)", material.ErrKeyGone)
	case errors.As(err, &re) && (re.StatusCode == http.StatusTooManyRequests || re.StatusCode >= 500):
		return fmt.Errorf("%w (Key Vault: %d)", material.ErrKeyUnavailable, re.StatusCode)
	case errors.As(err, &re) && re.StatusCode == http.StatusBadRequest && creating:
		return fmt.Errorf("%w (Key Vault: 400 %s)", ErrKeyType, re.ErrorCode)
	case errors.As(err, &re):
		return fmt.Errorf("%w (Key Vault: %d %s)", material.ErrKeyFault, re.StatusCode, re.ErrorCode)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%w (Key Vault: no answer in time)", material.ErrKeyUnavailable)
	}
	return fmt.Errorf("%w (Key Vault: unreachable)", material.ErrKeyUnavailable)
}

// azkvVersions are a key's versions Key Vault signs with now - enabled, past nbf, not expired - each with its public
// half checked against the algorithm, oldest first.
func azkvVersions(ctx context.Context, ops AzKVOps, name string, a Algorithm) ([]Version, error) {
	ctx, cancel := context.WithTimeout(ctx, azkvTimeout)
	defer cancel()
	now := time.Now()
	type cand struct {
		id      string
		created time.Time
	}
	var cands []cand
	pager := ops.NewListKeyPropertiesVersionsPager(name, nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, azkvClassify(err, false)
		}
		for _, p := range page.Value {
			if p == nil || p.KID == nil || !azkvUsable(p.Attributes, now) {
				continue
			}
			c := cand{id: p.KID.Version()}
			if p.Attributes != nil && p.Attributes.Created != nil {
				c.created = *p.Attributes.Created
			}
			cands = append(cands, c)
		}
	}
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].created.Before(cands[j].created) })
	var out []Version
	for i, c := range cands {
		got, err := ops.GetKey(ctx, name, c.id, nil)
		if err != nil {
			return nil, azkvClassify(err, false)
		}
		der, err := azkvPublicDER(got.Key)
		if err != nil {
			return nil, fmt.Errorf("%w: version %s's public key: %v", material.ErrKeyFault, c.id, err)
		}
		pub, err := ParsePublic(a, der)
		if err != nil {
			return nil, fmt.Errorf("%w: version %s: %v", material.ErrKeyFault, c.id, err)
		}
		out = append(out, Version{ID: c.id, Public: pub, order: i})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no version signs", material.ErrKeyGone)
	}
	return out, nil
}

// azkvUsable: enabled, past its not-before, not expired - what Key Vault signs with.
func azkvUsable(a *azkeys.KeyAttributes, now time.Time) bool {
	if a == nil {
		return true
	}
	if a.Enabled != nil && !*a.Enabled {
		return false
	}
	if a.NotBefore != nil && now.Before(*a.NotBefore) {
		return false
	}
	return a.Expires == nil || now.Before(*a.Expires)
}

// azkvPublicDER is a JWK's public key as DER SubjectPublicKeyInfo: RSA (n, e) or EC (crv, x, y).
func azkvPublicDER(k *azkeys.JSONWebKey) ([]byte, error) {
	if k == nil || k.Kty == nil {
		return nil, errors.New("no key")
	}
	switch *k.Kty {
	case azkeys.KeyTypeRSA, azkeys.KeyTypeRSAHSM:
		if len(k.N) == 0 || len(k.E) == 0 || len(k.E) > 4 {
			return nil, errors.New("not an RSA key")
		}
		e := 0
		for _, b := range k.E {
			e = e<<8 | int(b)
		}
		return x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: new(big.Int).SetBytes(k.N), E: e})
	case azkeys.KeyTypeEC, azkeys.KeyTypeECHSM:
		var curve elliptic.Curve
		switch {
		case k.Crv != nil && *k.Crv == azkeys.CurveNameP256:
			curve = elliptic.P256()
		case k.Crv != nil && *k.Crv == azkeys.CurveNameP384:
			curve = elliptic.P384()
		default:
			return nil, errors.New("a curve this service does not sign with")
		}
		size := (curve.Params().BitSize + 7) / 8
		if len(k.X) == 0 || len(k.X) > size || len(k.Y) == 0 || len(k.Y) > size {
			return nil, errors.New("not an EC point")
		}
		point := append([]byte{4}, append(pad(k.X, size), pad(k.Y, size)...)...)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, point)
		if err != nil {
			return nil, errors.New("not a point of the curve")
		}
		return x509.MarshalPKIXPublicKey(pub)
	}
	return nil, errors.New("a key type this service does not sign with")
}

func pad(b []byte, n int) []byte {
	if len(b) >= n {
		return b
	}
	return append(make([]byte, n-len(b)), b...)
}

// azkvSign signs a digest with exactly that version; an ECDSA signature, r‖s from Key Vault, is encoded as the
// protocol's ASN.1 DER.
func azkvSign(ctx context.Context, ops AzKVOps, name, version string, a Algorithm, input []byte) ([]byte, error) {
	alg, _, _, ok := azkvAlg(a, false)
	if !ok {
		return nil, ErrKeyType
	}
	ctx, cancel := context.WithTimeout(ctx, azkvTimeout)
	defer cancel()
	got, err := ops.Sign(ctx, name, version, azkeys.SignParameters{Algorithm: &alg, Value: input}, nil)
	if err != nil {
		return nil, azkvClassify(err, false)
	}
	if got.KID != nil && got.KID.Version() != "" && got.KID.Version() != version {
		return nil, fmt.Errorf("%w: a signature by another version", material.ErrKeyFault)
	}
	if a.Kind != KindECDSA {
		return got.Result, nil
	}
	half := (a.Curve.Params().BitSize + 7) / 8
	if len(got.Result) != 2*half {
		return nil, fmt.Errorf("%w: an ECDSA signature of another size", material.ErrKeyFault)
	}
	return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(got.Result[:half]), new(big.Int).SetBytes(got.Result[half:])})
}

// AzKVMaker makes the service's keys in the vault a deployment gives it whole (spec 046): random names,
// non-exportable (no release policy), RSA or EC (their -HSM kinds with HSM), rotating by the key's rotation policy.
type AzKVMaker struct {
	Ops AzKVOps
	HSM bool
}

func (m AzKVMaker) Serves(a Algorithm) bool { _, _, _, ok := azkvAlg(a, m.HSM); return ok }

func (m AzKVMaker) Rotates() bool { return true }

func (m AzKVMaker) Versions(ctx context.Context, key string, a Algorithm) ([]Version, error) {
	return azkvVersions(ctx, m.Ops, key, a)
}

func (m AzKVMaker) Sign(ctx context.Context, key, version string, a Algorithm, input []byte) ([]byte, error) {
	return azkvSign(ctx, m.Ops, key, version, a, input)
}

// azkvRotation is rotation_period as Key Vault's timeAfterCreate: whole days, 7 at least (Key Vault's minimum
// rotation time) - ErrKeyType otherwise.
func azkvRotation(rotation string) (string, error) {
	if !strings.HasSuffix(rotation, "d") {
		return "", fmt.Errorf("%w: Key Vault rotates by days (rotation_period: <n>d, 7 at least)", ErrKeyType)
	}
	n, err := strconv.Atoi(strings.TrimSuffix(rotation, "d"))
	if err != nil || n < 7 {
		return "", fmt.Errorf("%w: Key Vault rotates a key every 7 days at most often", ErrKeyType)
	}
	return "P" + strconv.Itoa(n) + "D", nil
}

func (m AzKVMaker) Make(ctx context.Context, a Algorithm, rotation string) (string, error) {
	_, kty, curve, ok := azkvAlg(a, m.HSM)
	if !ok {
		return "", ErrKeyType
	}
	after := ""
	if rotation != "" {
		var err error
		if after, err = azkvRotation(rotation); err != nil {
			return "", err
		}
	}
	name := "k" + randomName() // a name of no meaning, beginning with a letter
	p := azkeys.CreateKeyParameters{Kty: &kty, KeyOps: []*azkeys.KeyOperation{to.Ptr(azkeys.KeyOperationSign),
		to.Ptr(azkeys.KeyOperationVerify)}, KeyAttributes: &azkeys.KeyAttributes{Exportable: to.Ptr(false)}}
	if a.Kind == KindECDSA {
		p.Curve = &curve
	} else {
		p.KeySize = to.Ptr(int32(a.Bits))
	}
	cctx, cancel := context.WithTimeout(ctx, azkvTimeout)
	defer cancel()
	if _, err := m.Ops.CreateKey(cctx, name, p, nil); err != nil {
		return "", azkvClassify(err, true)
	}
	if after != "" {
		if err := m.setPolicy(cctx, name, after); err != nil {
			_ = m.Destroy(context.WithoutCancel(ctx), name) // a key whose rotation could not be set goes
			return "", err
		}
	}
	return name, nil
}

func (m AzKVMaker) setPolicy(ctx context.Context, name, after string) error {
	var actions []*azkeys.LifetimeAction
	if after != "" {
		actions = []*azkeys.LifetimeAction{{Trigger: &azkeys.LifetimeActionTrigger{TimeAfterCreate: &after},
			Action: &azkeys.LifetimeActionType{Type: to.Ptr(azkeys.KeyRotationPolicyActionRotate)}}}
	}
	_, err := m.Ops.UpdateKeyRotationPolicy(ctx, name, azkeys.KeyRotationPolicy{LifetimeActions: actions}, nil)
	return azkvClassify(err, true)
}

func (m AzKVMaker) SetRotation(ctx context.Context, key, rotation string) error {
	after := ""
	if rotation != "" {
		var err error
		if after, err = azkvRotation(rotation); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, azkvTimeout)
	defer cancel()
	return m.setPolicy(ctx, key, after)
}

// Destroy deletes the key, then purges it (tresor specs/060: also in a store that keeps deleted keys). The deletion
// completes behind the call: the deleted key is waited for, then purged. A vault refusing the purge (purge
// protection, or a role without keys/purge/action) keeps it recoverable until its retention ends - ErrPurgeRefused
// says so.
func (m AzKVMaker) Destroy(ctx context.Context, key string) error {
	ctx, cancel := context.WithTimeout(ctx, 4*azkvTimeout)
	defer cancel()
	var re *azcore.ResponseError
	if _, err := m.Ops.DeleteKey(ctx, key, nil); err != nil {
		if !errors.As(err, &re) || re.StatusCode != http.StatusNotFound {
			return azkvClassify(err, false)
		}
		// no such key: deleted before, purged or not - a purge says which
		if _, err := m.Ops.PurgeDeletedKey(ctx, key, nil); err == nil || (errors.As(err, &re) && re.StatusCode == http.StatusNotFound) {
			return nil
		} else if errors.As(err, &re) && re.StatusCode == http.StatusForbidden {
			return ErrPurgeRefused
		} else {
			return azkvClassify(err, false)
		}
	}
	// the deleted key appears once the deletion completes (404 until then)
	for {
		_, err := m.Ops.GetDeletedKey(ctx, key, nil)
		if err == nil {
			break
		}
		if !errors.As(err, &re) || re.StatusCode != http.StatusNotFound {
			return azkvClassify(err, false)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: the key's deletion did not complete in time", material.ErrKeyUnavailable)
		case <-time.After(azkvPoll):
		}
	}
	for attempt := 0; ; attempt++ {
		_, err := m.Ops.PurgeDeletedKey(ctx, key, nil)
		switch {
		case err == nil:
			return nil
		case errors.As(err, &re) && re.StatusCode == http.StatusForbidden:
			return ErrPurgeRefused
		case errors.As(err, &re) && re.StatusCode == http.StatusConflict && attempt < 20:
			select {
			case <-ctx.Done():
				return azkvClassify(ctx.Err(), false)
			case <-time.After(azkvPoll):
			}
		default:
			return azkvClassify(err, false)
		}
	}
}

// azkvPoll is how often a deletion in progress is asked about.
var azkvPoll = 500 * time.Millisecond

// ErrPurgeRefused: the key was deleted, and the store keeps it recoverable for its retention (purge protection) -
// destroyed as far as the store allows, logged.
var ErrPurgeRefused = errors.New("the key was deleted; the store refuses its purge (purge protection, or a role without the purge) and keeps it for its retention")

// AzKVSource is a Key Vault source's keys made outside (spec 046): mint+sign://<source>/<vault>/<key>, within its
// allowlist's keys (allow[].keys), never the service's own keys (its KEK, its client_auth key) nor the vault its
// made keys are in.
type AzKVSource struct {
	Ops      func(vault string) (AzKVOps, error)
	Allow    []AzKVAllow
	Reserved map[string]bool // vault/key in lower case
	Made     string          // the vault given to the service's made keys
}

// AzKVAllow admits a vault's keys whose names start with one of Keys.
type AzKVAllow struct {
	Vault string
	Keys  []string
}

func (s AzKVSource) Parse(where string) (string, error) {
	vault, key, ok := strings.Cut(where, "/")
	vault = strings.ToLower(vault)
	switch {
	case !ok || !azkvVaultName.MatchString(vault) || !azkvKeyName.MatchString(key):
		return "", errors.New("is no <vault>/<key> of Key Vault")
	case vault == s.Made:
		return "", errors.New("names a key in the vault of the service's own made keys: never a reference's")
	case s.Reserved[vault+"/"+strings.ToLower(key)]:
		return "", errors.New("names the service's own key (its KEK, its client_auth key)")
	}
	for _, a := range s.Allow {
		if !strings.EqualFold(a.Vault, vault) {
			continue
		}
		for _, p := range a.Keys {
			if strings.HasPrefix(strings.ToLower(key), strings.ToLower(p)) {
				return vault + "/" + key, nil
			}
		}
	}
	return "", errors.New("names a key outside the source's allowlist (allow[].keys)")
}

func (s AzKVSource) opsOf(key string) (AzKVOps, string, error) {
	vault, name, _ := strings.Cut(key, "/")
	ops, err := s.Ops(vault)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", material.ErrKeyFault, err)
	}
	return ops, name, nil
}

func (s AzKVSource) Versions(ctx context.Context, key string, a Algorithm) ([]Version, error) {
	ops, name, err := s.opsOf(key)
	if err != nil {
		return nil, err
	}
	return azkvVersions(ctx, ops, name, a)
}

func (s AzKVSource) Sign(ctx context.Context, key, version string, a Algorithm, input []byte) ([]byte, error) {
	ops, name, err := s.opsOf(key)
	if err != nil {
		return nil, err
	}
	return azkvSign(ctx, ops, name, version, a, input)
}

// AzKVClient reaches a vault's keys (https://<vault><suffix>) with a credential: few, short retries - a sign waits
// for no long throttle (a Retry-After past 2s is answered as is: 503).
func AzKVClient(vaultURL string, cred azcore.TokenCredential) (AzKVOps, error) {
	return azkeys.NewClient(vaultURL, cred, &azkeys.ClientOptions{ClientOptions: azcore.ClientOptions{Retry: policy.RetryOptions{
		MaxRetries: 2, RetryDelay: 200 * time.Millisecond, MaxRetryDelay: 2 * time.Second, TryTimeout: 10 * time.Second}}})
}

// AzKVReserved reads key URLs (https://<vault host>/keys/<name>[/<version>]) as vault/key in lower case: the service's
// own keys, which no reference names.
func AzKVReserved(urls []string) map[string]bool {
	out := map[string]bool{}
	for _, u := range urls {
		rest, ok := strings.CutPrefix(strings.ToLower(u), "https://")
		if !ok {
			continue
		}
		host, path, _ := strings.Cut(rest, "/")
		vault, _, _ := strings.Cut(host, ".")
		if name, ok := strings.CutPrefix(path, "keys/"); ok {
			name, _, _ = strings.Cut(name, "/")
			out[vault+"/"+name] = true
		}
	}
	return out
}
