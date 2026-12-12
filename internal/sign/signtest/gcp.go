package signtest

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// CloudKMS is Cloud KMS's asymmetric signing keys for the tests of sign (spec 046), in memory: CreateCryptoKey (its
// first version generating once before it is ENABLED), versions, GetPublicKey (PEM; NIST_PQC raw for ML-DSA),
// AsymmetricSign (a digest, or data; ECDSA in DER), DestroyCryptoKeyVersion.
type CloudKMS struct {
	t    *testing.T
	mu   sync.Mutex
	keys map[string]*gcpKey // by crypto key name
	// Fail answers every call with this code.
	Fail codes.Code
}

type gcpKey struct {
	alg      kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
	versions []*gcpVersion
}

type gcpVersion struct {
	name    string
	signer  crypto.Signer
	state   kmspb.CryptoKeyVersion_CryptoKeyVersionState
	created time.Time
	pending int // GetCryptoKeyVersion answers PENDING_GENERATION this many times
}

// NewCloudKMS is an empty Cloud KMS.
func NewCloudKMS(t *testing.T) *CloudKMS { return &CloudKMS{t: t, keys: map[string]*gcpKey{}} }

func (k *CloudKMS) failed() error {
	if k.Fail != codes.OK {
		return status.Error(k.Fail, k.Fail.String())
	}
	return nil
}

func (k *CloudKMS) generate(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) crypto.Signer {
	name := alg.String()
	var signer crypto.Signer
	var err error
	switch {
	case strings.HasPrefix(name, "RSA_SIGN_"): // RSA_SIGN_<padding>_<bits>_SHA<n>
		var bits int
		if parts := strings.Split(name, "_"); len(parts) == 5 {
			_, _ = fmt.Sscanf(parts[3], "%d", &bits)
		}
		signer, err = rsa.GenerateKey(rand.Reader, bits)
	case name == "EC_SIGN_P256_SHA256":
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case name == "EC_SIGN_P384_SHA384":
		signer, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case name == "EC_SIGN_ED25519":
		_, signer, err = ed25519.GenerateKey(rand.Reader)
	case name == "PQ_SIGN_ML_DSA_44":
		signer, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case name == "PQ_SIGN_ML_DSA_65":
		signer, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case name == "PQ_SIGN_ML_DSA_87":
		signer, err = mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		return nil
	}
	if err != nil {
		k.t.Fatal(err)
	}
	return signer
}

// Add makes a key outside the service in ring: its name.
func (k *CloudKMS) Add(ring, id string, alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) string {
	key, err := k.CreateCryptoKey(context.Background(), &kmspb.CreateCryptoKeyRequest{Parent: ring, CryptoKeyId: id,
		CryptoKey: &kmspb.CryptoKey{Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN, VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: alg}}})
	if err != nil {
		k.t.Fatal(err)
	}
	k.mu.Lock()
	k.keys[key.Name].versions[0].pending = 0
	k.mu.Unlock()
	return key.Name
}

// Rotate adds an enabled version to a key (a new version, as an administrator makes one).
func (k *CloudKMS) Rotate(key string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	g := k.keys[key]
	g.versions = append(g.versions, &gcpVersion{name: fmt.Sprintf("%s/cryptoKeyVersions/%d", key, len(g.versions)+1),
		signer: k.generate(g.alg), state: kmspb.CryptoKeyVersion_ENABLED, created: time.Now().Add(time.Duration(len(g.versions)) * time.Second)})
}

// States are a key's versions' states, oldest first.
func (k *CloudKMS) States(key string) []kmspb.CryptoKeyVersion_CryptoKeyVersionState {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []kmspb.CryptoKeyVersion_CryptoKeyVersionState
	if g := k.keys[key]; g != nil {
		for _, v := range g.versions {
			out = append(out, v.state)
		}
	}
	return out
}

// Keys are the names of the keys it holds.
func (k *CloudKMS) Keys() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []string
	for n := range k.keys {
		out = append(out, n)
	}
	return out
}

func (k *CloudKMS) version(name string) (*gcpKey, *gcpVersion) {
	key, _, _ := strings.Cut(name, "/cryptoKeyVersions/")
	g := k.keys[key]
	if g == nil {
		return nil, nil
	}
	for _, v := range g.versions {
		if v.name == name {
			return g, v
		}
	}
	return g, nil
}

func (k *CloudKMS) CreateCryptoKey(_ context.Context, req *kmspb.CreateCryptoKeyRequest, _ ...gax.CallOption) (*kmspb.CryptoKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.failed(); err != nil {
		return nil, err
	}
	alg := req.GetCryptoKey().GetVersionTemplate().GetAlgorithm()
	signer := k.generate(alg)
	if signer == nil || req.GetCryptoKey().GetPurpose() != kmspb.CryptoKey_ASYMMETRIC_SIGN {
		return nil, status.Error(codes.InvalidArgument, "algorithm")
	}
	name := req.GetParent() + "/cryptoKeys/" + req.GetCryptoKeyId()
	if k.keys[name] != nil {
		return nil, status.Error(codes.AlreadyExists, "exists")
	}
	k.keys[name] = &gcpKey{alg: alg, versions: []*gcpVersion{{name: name + "/cryptoKeyVersions/1", signer: signer,
		state: kmspb.CryptoKeyVersion_ENABLED, created: time.Now(), pending: 1}}}
	return &kmspb.CryptoKey{Name: name, Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN}, nil
}

func (k *CloudKMS) GetCryptoKeyVersion(_ context.Context, req *kmspb.GetCryptoKeyVersionRequest, _ ...gax.CallOption) (*kmspb.CryptoKeyVersion, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.failed(); err != nil {
		return nil, err
	}
	g, v := k.version(req.GetName())
	if v == nil {
		return nil, status.Error(codes.NotFound, "version")
	}
	st := v.state
	if v.pending > 0 {
		v.pending--
		st = kmspb.CryptoKeyVersion_PENDING_GENERATION
	}
	return &kmspb.CryptoKeyVersion{Name: v.name, State: st, Algorithm: g.alg, CreateTime: timestamppb.New(v.created)}, nil
}

func (k *CloudKMS) ListVersions(_ context.Context, key string) ([]*kmspb.CryptoKeyVersion, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.failed(); err != nil {
		return nil, err
	}
	g := k.keys[key]
	if g == nil {
		return nil, status.Error(codes.NotFound, "key")
	}
	var out []*kmspb.CryptoKeyVersion
	for _, v := range g.versions {
		out = append(out, &kmspb.CryptoKeyVersion{Name: v.name, State: v.state, Algorithm: g.alg, CreateTime: timestamppb.New(v.created)})
	}
	return out, nil
}

func (k *CloudKMS) GetPublicKey(_ context.Context, req *kmspb.GetPublicKeyRequest, _ ...gax.CallOption) (*kmspb.PublicKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.failed(); err != nil {
		return nil, err
	}
	g, v := k.version(req.GetName())
	if v == nil || v.state != kmspb.CryptoKeyVersion_ENABLED {
		return nil, status.Error(codes.FailedPrecondition, "version")
	}
	if pk, ok := v.signer.Public().(*mldsa.PublicKey); ok {
		if req.GetPublicKeyFormat() != kmspb.PublicKey_NIST_PQC {
			return nil, status.Error(codes.InvalidArgument, "an ML-DSA key's format is NIST_PQC")
		}
		return &kmspb.PublicKey{Name: v.name, Algorithm: g.alg, PublicKeyFormat: kmspb.PublicKey_NIST_PQC,
			PublicKey: &kmspb.ChecksummedData{Data: pk.Bytes()}}, nil
	}
	der, err := x509.MarshalPKIXPublicKey(v.signer.Public())
	if err != nil {
		k.t.Fatal(err)
	}
	return &kmspb.PublicKey{Name: v.name, Algorithm: g.alg, Pem: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}, nil
}

func (k *CloudKMS) AsymmetricSign(_ context.Context, req *kmspb.AsymmetricSignRequest, _ ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.failed(); err != nil {
		return nil, err
	}
	g, v := k.version(req.GetName())
	if v == nil || v.state != kmspb.CryptoKeyVersion_ENABLED {
		return nil, status.Error(codes.FailedPrecondition, "version")
	}
	name := g.alg.String()
	var digest []byte
	var hash crypto.Hash
	switch d := req.GetDigest().GetDigest().(type) {
	case *kmspb.Digest_Sha256:
		digest, hash = d.Sha256, crypto.SHA256
	case *kmspb.Digest_Sha384:
		digest, hash = d.Sha384, crypto.SHA384
	case *kmspb.Digest_Sha512:
		digest, hash = d.Sha512, crypto.SHA512
	}
	var sig []byte
	var err error
	switch {
	case strings.HasPrefix(name, "RSA_SIGN_PKCS1") && digest != nil:
		sig, err = rsa.SignPKCS1v15(rand.Reader, v.signer.(*rsa.PrivateKey), hash, digest)
	case strings.HasPrefix(name, "RSA_SIGN_PSS") && digest != nil:
		sig, err = rsa.SignPSS(rand.Reader, v.signer.(*rsa.PrivateKey), hash, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case strings.HasPrefix(name, "EC_SIGN_P") && digest != nil:
		sig, err = ecdsa.SignASN1(rand.Reader, v.signer.(*ecdsa.PrivateKey), digest)
	case name == "EC_SIGN_ED25519" && digest == nil:
		sig = ed25519.Sign(v.signer.(ed25519.PrivateKey), req.GetData())
	case strings.HasPrefix(name, "PQ_SIGN_ML_DSA") && digest == nil && len(req.GetData()) <= 64<<10:
		sig, err = v.signer.Sign(rand.Reader, req.GetData(), crypto.Hash(0))
	default:
		return nil, status.Error(codes.InvalidArgument, "input")
	}
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "input")
	}
	return &kmspb.AsymmetricSignResponse{Signature: sig, Name: v.name}, nil
}

func (k *CloudKMS) DestroyCryptoKeyVersion(_ context.Context, req *kmspb.DestroyCryptoKeyVersionRequest, _ ...gax.CallOption) (*kmspb.CryptoKeyVersion, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.failed(); err != nil {
		return nil, err
	}
	_, v := k.version(req.GetName())
	if v == nil {
		return nil, status.Error(codes.NotFound, "version")
	}
	if v.state == kmspb.CryptoKeyVersion_DESTROY_SCHEDULED || v.state == kmspb.CryptoKeyVersion_DESTROYED {
		return nil, status.Error(codes.FailedPrecondition, "destroyed")
	}
	v.state = kmspb.CryptoKeyVersion_DESTROY_SCHEDULED
	return &kmspb.CryptoKeyVersion{Name: v.name, State: v.state}, nil
}
