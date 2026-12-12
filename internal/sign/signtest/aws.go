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
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"
)

// KMS is AWS KMS's asymmetric keys for the tests of sign (spec 046), in memory: CreateKey of every signing spec,
// tags, DescribeKey, GetPublicKey (DER), Sign (DIGEST, RAW, EXTERNAL_MU; ECDSA in DER), ScheduleKeyDeletion.
type KMS struct {
	t    *testing.T
	mu   sync.Mutex
	keys map[string]*kmsKey
	// aliases: alias/<name> to a key's ARN
	aliases map[string]string
	n       int
	// Fail answers every call with this error code; Signed are the message types Sign was given.
	Fail   string
	Signed []types.MessageType
}

type kmsKey struct {
	spec   types.KeySpec
	signer crypto.Signer
	state  types.KeyState
	tags   []types.Tag
}

// NewKMS is an empty KMS.
func NewKMS(t *testing.T) *KMS {
	return &KMS{t: t, keys: map[string]*kmsKey{}, aliases: map[string]string{}}
}

// Alias names a key alias/<name>: DescribeKey, GetPublicKey and Sign resolve it (as an alias or its ARN),
// ListResourceTags does not (KMS's takes a key id or ARN only).
func (k *KMS) Alias(name, arn string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.aliases["alias/"+name] = arn
}

func apiError(code string) error { return &smithy.GenericAPIError{Code: code, Message: code} }

// Add makes a key outside the service (no tag): its ARN.
func (k *KMS) Add(spec types.KeySpec) string {
	out, err := k.CreateKey(context.Background(), &kms.CreateKeyInput{KeySpec: spec, KeyUsage: types.KeyUsageTypeSignVerify})
	if err != nil {
		k.t.Fatal(err)
	}
	return *out.KeyMetadata.Arn
}

// State is a key's state.
func (k *KMS) State(arn string) types.KeyState {
	k.mu.Lock()
	defer k.mu.Unlock()
	if key := k.keys[arn]; key != nil {
		return key.state
	}
	return ""
}

// Keys are the ARNs of the keys it holds.
func (k *KMS) Keys() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []string
	for a := range k.keys {
		out = append(out, a)
	}
	return out
}

func (k *KMS) find(id *string) (*kmsKey, error) {
	_, key, err := k.resolve(aws.ToString(id))
	return key, err
}

// resolve is a key by its ARN, an alias/<name>, or an alias's ARN: the key's ARN.
func (k *KMS) resolve(id string) (string, *kmsKey, error) {
	if k.Fail != "" {
		return "", nil, apiError(k.Fail)
	}
	if i := strings.Index(id, ":alias/"); i >= 0 && strings.HasPrefix(id, "arn:aws:kms:") {
		id = id[i+1:]
	}
	if arn, ok := k.aliases[id]; ok {
		id = arn
	}
	key := k.keys[id]
	if key == nil {
		return "", nil, apiError("NotFoundException")
	}
	return id, key, nil
}

func (k *KMS) CreateKey(_ context.Context, in *kms.CreateKeyInput, _ ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.Fail != "" {
		return nil, apiError(k.Fail)
	}
	var signer crypto.Signer
	var err error
	s := string(in.KeySpec)
	switch {
	case strings.HasPrefix(s, "RSA_"):
		var bits int
		_, _ = fmt.Sscanf(s, "RSA_%d", &bits)
		signer, err = rsa.GenerateKey(rand.Reader, bits)
	case s == "ECC_NIST_P256":
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case s == "ECC_NIST_P384":
		signer, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case s == "ECC_NIST_EDWARDS25519":
		_, signer, err = ed25519.GenerateKey(rand.Reader)
	case s == "ML_DSA_44":
		signer, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case s == "ML_DSA_65":
		signer, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case s == "ML_DSA_87":
		signer, err = mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		return nil, apiError("ValidationException")
	}
	if err != nil {
		k.t.Fatal(err)
	}
	k.n++
	arn := fmt.Sprintf("arn:aws:kms:eu-central-1:123456789012:key/k-%04d", k.n)
	k.keys[arn] = &kmsKey{spec: in.KeySpec, signer: signer, state: types.KeyStateEnabled, tags: in.Tags}
	return &kms.CreateKeyOutput{KeyMetadata: &types.KeyMetadata{Arn: &arn, KeyId: &arn, KeySpec: in.KeySpec,
		KeyState: types.KeyStateEnabled, KeyUsage: types.KeyUsageTypeSignVerify}}, nil
}

func (k *KMS) DescribeKey(_ context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	arn, key, err := k.resolve(aws.ToString(in.KeyId))
	if err != nil {
		return nil, err
	}
	return &kms.DescribeKeyOutput{KeyMetadata: &types.KeyMetadata{Arn: &arn, KeyId: &arn, KeySpec: key.spec, KeyState: key.state,
		KeyUsage: types.KeyUsageTypeSignVerify}}, nil
}

func (k *KMS) GetPublicKey(_ context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	key, err := k.find(in.KeyId)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(key.signer.Public())
	if err != nil {
		k.t.Fatal(err)
	}
	return &kms.GetPublicKeyOutput{PublicKey: der, KeySpec: key.spec}, nil
}

func (k *KMS) Sign(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	key, err := k.find(in.KeyId)
	if err != nil {
		return nil, err
	}
	if key.state != types.KeyStateEnabled {
		return nil, apiError("KMSInvalidStateException")
	}
	k.Signed = append(k.Signed, in.MessageType)
	alg := string(in.SigningAlgorithm)
	hash := map[string]crypto.Hash{"256": crypto.SHA256, "384": crypto.SHA384, "512": crypto.SHA512}[alg[len(alg)-3:]]
	var sig []byte
	switch {
	case strings.HasPrefix(alg, "RSASSA_PKCS1") && in.MessageType == types.MessageTypeDigest:
		sig, err = rsa.SignPKCS1v15(rand.Reader, key.signer.(*rsa.PrivateKey), hash, in.Message)
	case strings.HasPrefix(alg, "RSASSA_PSS") && in.MessageType == types.MessageTypeDigest:
		sig, err = rsa.SignPSS(rand.Reader, key.signer.(*rsa.PrivateKey), hash, in.Message, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case strings.HasPrefix(alg, "ECDSA") && in.MessageType == types.MessageTypeDigest:
		sig, err = ecdsa.SignASN1(rand.Reader, key.signer.(*ecdsa.PrivateKey), in.Message)
	case alg == "ED25519_SHA_512" && in.MessageType == types.MessageTypeRaw && len(in.Message) <= 4096:
		sig = ed25519.Sign(key.signer.(ed25519.PrivateKey), in.Message)
	case alg == "ML_DSA_SHAKE_256" && in.MessageType == types.MessageTypeRaw && len(in.Message) <= 4096:
		sig, err = key.signer.Sign(rand.Reader, in.Message, crypto.Hash(0))
	case alg == "ML_DSA_SHAKE_256" && in.MessageType == types.MessageTypeExternalMu && len(in.Message) == 64:
		sig, err = key.signer.Sign(rand.Reader, in.Message, crypto.MLDSAMu)
	default:
		return nil, apiError("ValidationException")
	}
	if err != nil {
		return nil, apiError("ValidationException")
	}
	return &kms.SignOutput{Signature: sig, SigningAlgorithm: in.SigningAlgorithm, KeyId: in.KeyId}, nil
}

func (k *KMS) ScheduleKeyDeletion(_ context.Context, in *kms.ScheduleKeyDeletionInput, _ ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	key, err := k.find(in.KeyId)
	if err != nil {
		return nil, err
	}
	if key.state == types.KeyStatePendingDeletion {
		return nil, apiError("KMSInvalidStateException")
	}
	if w := aws.ToInt32(in.PendingWindowInDays); w < 7 || w > 30 {
		return nil, apiError("ValidationException")
	}
	key.state = types.KeyStatePendingDeletion
	return &kms.ScheduleKeyDeletionOutput{KeyId: in.KeyId}, nil
}

func (k *KMS) ListResourceTags(_ context.Context, in *kms.ListResourceTagsInput, _ ...func(*kms.Options)) (*kms.ListResourceTagsOutput, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if strings.Contains(aws.ToString(in.KeyId), "alias/") {
		return nil, apiError("InvalidArnException")
	}
	key, err := k.find(in.KeyId)
	if err != nil {
		return nil, err
	}
	return &kms.ListResourceTagsOutput{Tags: key.tags}, nil
}
