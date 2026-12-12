package sign

import (
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	kmsapi "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/api/iterator"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/hugr-lab/tresor-server/internal/material"
)

// GCPKMS are the Cloud KMS operations sign uses (spec 046): GCPClient over the KeyManagementClient, or a test's.
type GCPKMS interface {
	CreateCryptoKey(ctx context.Context, req *kmspb.CreateCryptoKeyRequest, opts ...gax.CallOption) (*kmspb.CryptoKey, error)
	GetCryptoKeyVersion(ctx context.Context, req *kmspb.GetCryptoKeyVersionRequest, opts ...gax.CallOption) (*kmspb.CryptoKeyVersion, error)
	GetPublicKey(ctx context.Context, req *kmspb.GetPublicKeyRequest, opts ...gax.CallOption) (*kmspb.PublicKey, error)
	AsymmetricSign(ctx context.Context, req *kmspb.AsymmetricSignRequest, opts ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error)
	DestroyCryptoKeyVersion(ctx context.Context, req *kmspb.DestroyCryptoKeyVersionRequest, opts ...gax.CallOption) (*kmspb.CryptoKeyVersion, error)
	// ListVersions are a key's versions, every page read.
	ListVersions(ctx context.Context, key string) ([]*kmspb.CryptoKeyVersion, error)
}

// GCPClient is the KeyManagementClient as GCPKMS.
type GCPClient struct{ *kmsapi.KeyManagementClient }

func (c GCPClient) ListVersions(ctx context.Context, key string) ([]*kmspb.CryptoKeyVersion, error) {
	var out []*kmspb.CryptoKeyVersion
	it := c.ListCryptoKeyVersions(ctx, &kmspb.ListCryptoKeyVersionsRequest{Parent: key})
	for {
		v, err := it.Next()
		if errors.Is(err, iterator.Done) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
}

// gcpTimeout bounds one call to Cloud KMS; gcpGenerating how long a made key's first version may take to generate.
const (
	gcpTimeout    = 15 * time.Second
	gcpGenerating = 60 * time.Second
)

// gcpPoll is how often a generating version is asked again.
var gcpPoll = 500 * time.Millisecond

// gcpAlg is the algorithm's Cloud KMS algorithm; false when Cloud KMS has none (RSA only as it has them: 2048, 3072
// and 4096 with SHA-256, and 4096 with SHA-512).
func gcpAlg(a Algorithm) (kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm, bool) {
	name := ""
	switch a.Kind {
	case KindRSAPKCS1, KindRSAPSS:
		pad := "PKCS1"
		if a.Kind == KindRSAPSS {
			pad = "PSS"
		}
		name = fmt.Sprintf("RSA_SIGN_%s_%d_SHA%d", pad, a.Bits, a.InputSize()*8)
	case KindECDSA:
		name = fmt.Sprintf("EC_SIGN_P%s_SHA%d", strings.TrimPrefix(a.Curve.Params().Name, "P-"), a.InputSize()*8)
	case KindEd25519:
		name = "EC_SIGN_ED25519"
	case KindMLDSA:
		name = "PQ_SIGN_ML_DSA_" + strings.TrimPrefix(a.Name, "ml-dsa-")
	}
	v, ok := kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm_value[name]
	return kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm(v), ok && name != ""
}

// gcpClassify is a Cloud KMS error as a key source's failure.
func gcpClassify(err error, creating bool) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		if errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("%w (Cloud KMS: no answer in time)", material.ErrKeyUnavailable)
		}
		return fmt.Errorf("%w (Cloud KMS: unreachable)", material.ErrKeyUnavailable)
	}
	switch st.Code() {
	case codes.PermissionDenied, codes.Unauthenticated:
		return fmt.Errorf("%w (Cloud KMS: %s)", material.ErrKeyRefused, st.Code())
	case codes.NotFound, codes.FailedPrecondition:
		return fmt.Errorf("%w (Cloud KMS: %s)", material.ErrKeyGone, st.Code())
	case codes.Unavailable, codes.ResourceExhausted, codes.DeadlineExceeded, codes.Internal, codes.Aborted:
		return fmt.Errorf("%w (Cloud KMS: %s)", material.ErrKeyUnavailable, st.Code())
	case codes.InvalidArgument, codes.AlreadyExists:
		if creating {
			return fmt.Errorf("%w (Cloud KMS: %s)", ErrKeyType, st.Code())
		}
	}
	return fmt.Errorf("%w (Cloud KMS: %s)", material.ErrKeyFault, st.Code())
}

// gcpVersions are a key's versions Cloud KMS signs with - ENABLED, of the algorithm - each with its public half
// (PEM; an ML-DSA key's as NIST's raw bytes, made a SubjectPublicKeyInfo here), oldest first.
func gcpVersions(ctx context.Context, c GCPKMS, key string, a Algorithm) ([]Version, error) {
	want, ok := gcpAlg(a)
	if !ok {
		return nil, ErrKeyType
	}
	ctx, cancel := context.WithTimeout(ctx, gcpTimeout)
	defer cancel()
	list, err := c.ListVersions(ctx, key)
	if err != nil {
		return nil, gcpClassify(err, false)
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].GetCreateTime().AsTime().Before(list[j].GetCreateTime().AsTime()) })
	var out []Version
	for i, v := range list {
		if v.GetState() != kmspb.CryptoKeyVersion_ENABLED {
			continue
		}
		if v.GetAlgorithm() != want {
			return nil, fmt.Errorf("%w: a version of %s, not of %s", material.ErrKeyFault, v.GetAlgorithm(), a.Name)
		}
		der, err := gcpPublicDER(ctx, c, v.GetName(), a)
		if err != nil {
			return nil, err
		}
		pub, err := ParsePublic(a, der)
		if err != nil {
			return nil, fmt.Errorf("%w: a version's public key: %v", material.ErrKeyFault, err)
		}
		out = append(out, Version{ID: v.GetName(), Public: pub, order: i})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no version signs", material.ErrKeyGone)
	}
	return out, nil
}

func gcpPublicDER(ctx context.Context, c GCPKMS, version string, a Algorithm) ([]byte, error) {
	req := &kmspb.GetPublicKeyRequest{Name: version}
	if a.Kind == KindMLDSA {
		req.PublicKeyFormat = kmspb.PublicKey_NIST_PQC
	}
	p, err := c.GetPublicKey(ctx, req)
	if err != nil {
		return nil, gcpClassify(err, false)
	}
	if a.Kind == KindMLDSA {
		pk, err := mldsa.NewPublicKey(a.MLDSA, p.GetPublicKey().GetData())
		if err != nil {
			return nil, fmt.Errorf("%w: not an %s public key", material.ErrKeyFault, a.MLDSA)
		}
		return x509.MarshalPKIXPublicKey(pk)
	}
	block, _ := pem.Decode([]byte(p.GetPem()))
	if block == nil {
		return nil, fmt.Errorf("%w: a public key that is no PEM", material.ErrKeyFault)
	}
	return block.Bytes, nil
}

// gcpSign signs with exactly that version: a digest, or Ed25519's and ML-DSA's message (data).
func gcpSign(ctx context.Context, c GCPKMS, version string, a Algorithm, input []byte) ([]byte, error) {
	req := &kmspb.AsymmetricSignRequest{Name: version}
	switch a.InputSize() {
	case 32:
		req.Digest = &kmspb.Digest{Digest: &kmspb.Digest_Sha256{Sha256: input}}
	case 48:
		req.Digest = &kmspb.Digest{Digest: &kmspb.Digest_Sha384{Sha384: input}}
	case 64:
		req.Digest = &kmspb.Digest{Digest: &kmspb.Digest_Sha512{Sha512: input}}
	default:
		req.Data = input
	}
	ctx, cancel := context.WithTimeout(ctx, gcpTimeout)
	defer cancel()
	out, err := c.AsymmetricSign(ctx, req)
	if st, ok := status.FromError(err); err != nil && ok && st.Code() == codes.InvalidArgument {
		return nil, ErrInput // the key and its algorithm are the store's: only the input is left
	}
	if err != nil {
		return nil, gcpClassify(err, false)
	}
	if out.GetName() != "" && out.GetName() != version {
		return nil, fmt.Errorf("%w: a signature by another version", material.ErrKeyFault)
	}
	return out.GetSignature(), nil
}

// GCPMaker makes the service's keys in the key ring a deployment gives it whole (spec 046): random names,
// ASYMMETRIC_SIGN of the algorithm, SOFTWARE or HSM; Cloud KMS rotates no asymmetric key. A key is never deleted by
// Cloud KMS: its versions' destruction is scheduled (the key ring's schedule, 24 hours at least).
type GCPMaker struct {
	KMS     GCPKMS
	KeyRing string // projects/<p>/locations/<l>/keyRings/<r>
	HSM     bool
}

func (m GCPMaker) Serves(a Algorithm) bool { _, ok := gcpAlg(a); return ok }

func (m GCPMaker) Rotates() bool { return false }

func (m GCPMaker) owns(key string) error {
	if !strings.HasPrefix(key, m.KeyRing+"/cryptoKeys/") {
		return fmt.Errorf("%w: a key outside the service's key ring", material.ErrKeyFault)
	}
	return nil
}

func (m GCPMaker) Versions(ctx context.Context, key string, a Algorithm) ([]Version, error) {
	if err := m.owns(key); err != nil {
		return nil, err
	}
	return gcpVersions(ctx, m.KMS, key, a)
}

func (m GCPMaker) Sign(ctx context.Context, key, version string, a Algorithm, input []byte) ([]byte, error) {
	if err := m.owns(key); err != nil || !strings.HasPrefix(version, key+"/cryptoKeyVersions/") {
		return nil, fmt.Errorf("%w: a version outside the key", material.ErrKeyFault)
	}
	return gcpSign(ctx, m.KMS, version, a, input)
}

func (m GCPMaker) Make(ctx context.Context, a Algorithm, rotation string) (string, error) {
	alg, ok := gcpAlg(a)
	if !ok || rotation != "" {
		return "", ErrKeyType
	}
	level := kmspb.ProtectionLevel_SOFTWARE
	if m.HSM {
		level = kmspb.ProtectionLevel_HSM
	}
	cctx, cancel := context.WithTimeout(ctx, gcpTimeout)
	defer cancel()
	key, err := m.KMS.CreateCryptoKey(cctx, &kmspb.CreateCryptoKeyRequest{Parent: m.KeyRing, CryptoKeyId: "k" + randomName(),
		CryptoKey: &kmspb.CryptoKey{Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN, VersionTemplate: &kmspb.CryptoKeyVersionTemplate{
			Algorithm: alg, ProtectionLevel: level}}})
	if err != nil {
		return "", gcpClassify(err, true)
	}
	if !strings.HasPrefix(key.GetName(), m.KeyRing+"/cryptoKeys/") {
		return "", fmt.Errorf("%w: Cloud KMS named a key outside the key ring", material.ErrKeyFault)
	}
	// a key that is not to be the secret's goes (best effort: its versions' destruction scheduled)
	orphan := func(err error) (string, error) {
		_ = m.Destroy(context.WithoutCancel(ctx), key.GetName())
		return "", err
	}
	// the first version generates behind the call: the key is the secret's once it signs
	deadline := time.Now().Add(gcpGenerating)
	for {
		v, err := m.KMS.GetCryptoKeyVersion(ctx, &kmspb.GetCryptoKeyVersionRequest{Name: key.GetName() + "/cryptoKeyVersions/1"})
		switch {
		case err == nil && v.GetState() == kmspb.CryptoKeyVersion_ENABLED:
			return key.GetName(), nil
		case err == nil && v.GetState() != kmspb.CryptoKeyVersion_PENDING_GENERATION:
			return orphan(fmt.Errorf("%w: the key's version did not generate (%s)", material.ErrKeyFault, v.GetState()))
		case err != nil && !errors.Is(gcpClassify(err, false), material.ErrKeyGone):
			return orphan(gcpClassify(err, false))
		case time.Now().After(deadline):
			return orphan(fmt.Errorf("%w: the key's version is still generating", material.ErrKeyUnavailable))
		}
		select {
		case <-ctx.Done():
			return orphan(gcpClassify(ctx.Err(), false))
		case <-time.After(gcpPoll):
		}
	}
}

func (m GCPMaker) SetRotation(_ context.Context, _, rotation string) error {
	if rotation != "" {
		return fmt.Errorf("%w: Cloud KMS rotates no asymmetric key", ErrKeyType)
	}
	return nil
}

// Destroy schedules the destruction of every version not destroyed yet; the key's name stays (Cloud KMS deletes no
// key).
func (m GCPMaker) Destroy(ctx context.Context, key string) error {
	if err := m.owns(key); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*gcpTimeout)
	defer cancel()
	list, err := m.KMS.ListVersions(ctx, key)
	if err != nil {
		if errors.Is(gcpClassify(err, false), material.ErrKeyGone) {
			return nil
		}
		return gcpClassify(err, false)
	}
	for _, v := range list {
		switch v.GetState() {
		case kmspb.CryptoKeyVersion_DESTROYED, kmspb.CryptoKeyVersion_DESTROY_SCHEDULED:
			continue
		}
		if _, err := m.KMS.DestroyCryptoKeyVersion(ctx, &kmspb.DestroyCryptoKeyVersionRequest{Name: v.GetName()}); err != nil {
			return gcpClassify(err, false)
		}
	}
	return nil
}

// gcpKeyRef is a reference's key: <project>/<location>/<keyring>/<key>.
var gcpKeyRef = regexp.MustCompile(`^([a-z][a-z0-9-]{4,28}[a-z0-9])/([a-z0-9-]+)/([A-Za-z0-9_-]{1,63})/([A-Za-z0-9_-]{1,63})$`)

// GCPSource is a GCP source's keys made outside (spec 046): mint+sign://<source>/<project>/<location>/<keyring>/<key>,
// within its allowlist (allow[].keys: per project, starts of <location>/<keyring>/<key>), never the service's key
// ring.
type GCPSource struct {
	KMS   GCPKMS
	Allow []GCPAllow
	Made  string // the key ring given to the service's made keys
	// Reserved are the service's own Cloud KMS keys (its KEK, its MAC key, its assertion keys): crypto key names, a
	// version's stripped.
	Reserved []string
}

// GCPAllow admits a project's keys whose <location>/<keyring>/<key> starts with one of Keys.
type GCPAllow struct {
	Project string
	Keys    []string
}

func (s GCPSource) Parse(where string) (string, error) {
	m := gcpKeyRef.FindStringSubmatch(where)
	if m == nil {
		return "", errors.New("is no <project>/<location>/<keyring>/<key> of Cloud KMS")
	}
	ring := "projects/" + m[1] + "/locations/" + m[2] + "/keyRings/" + m[3]
	key := ring + "/cryptoKeys/" + m[4]
	// compared past the project: a project is named by its id or its number, so a ring of the same location and
	// name in any project is refused - more than needed, never less
	if s.Made != "" && gcpPastProject(ring) == gcpPastProject(s.Made) {
		return "", errors.New("names a key in the key ring of the service's own made keys: never a reference's")
	}
	for _, r := range s.Reserved {
		if r, _, _ = strings.Cut(r, "/cryptoKeyVersions/"); gcpPastProject(r) == gcpPastProject(key) {
			return "", errors.New("names the service's own key (its KEK, its client_auth key)")
		}
	}
	rest := m[2] + "/" + m[3] + "/" + m[4]
	for _, a := range s.Allow {
		if a.Project != m[1] {
			continue
		}
		for _, p := range a.Keys {
			if strings.HasPrefix(rest, p) {
				return ring + "/cryptoKeys/" + m[4], nil
			}
		}
	}
	return "", errors.New("names a key outside the source's allowlist (allow[].keys)")
}

// gcpPastProject is a Cloud KMS name past projects/<project>/.
func gcpPastProject(name string) string {
	if _, rest, ok := strings.Cut(strings.TrimPrefix(name, "projects/"), "/"); ok {
		return rest
	}
	return name
}

func (s GCPSource) Versions(ctx context.Context, key string, a Algorithm) ([]Version, error) {
	return gcpVersions(ctx, s.KMS, key, a)
}

func (s GCPSource) Sign(ctx context.Context, key, version string, a Algorithm, input []byte) ([]byte, error) {
	if !strings.HasPrefix(version, key+"/cryptoKeyVersions/") {
		return nil, fmt.Errorf("%w: a version outside the key", material.ErrKeyFault)
	}
	return gcpSign(ctx, s.KMS, version, a, input)
}
