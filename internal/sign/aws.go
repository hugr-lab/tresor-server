package sign

import (
	"context"
	"crypto/mldsa"
	"crypto/sha3"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"

	"github.com/hugr-lab/tresor-server/internal/material"
)

// AWSKMS are the KMS operations sign uses (spec 046): kms.Client, or a test's.
type AWSKMS interface {
	CreateKey(ctx context.Context, in *kms.CreateKeyInput, o ...func(*kms.Options)) (*kms.CreateKeyOutput, error)
	DescribeKey(ctx context.Context, in *kms.DescribeKeyInput, o ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
	GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, o ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	Sign(ctx context.Context, in *kms.SignInput, o ...func(*kms.Options)) (*kms.SignOutput, error)
	ScheduleKeyDeletion(ctx context.Context, in *kms.ScheduleKeyDeletionInput, o ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error)
	ListResourceTags(ctx context.Context, in *kms.ListResourceTagsInput, o ...func(*kms.Options)) (*kms.ListResourceTagsOutput, error)
}

// AWSTag marks the keys the service makes in KMS (the owner, 2026-12-12): an account has no folder for keys, so its
// IAM policy is conditioned on this tag (aws:RequestTag, aws:ResourceTag) - a tag, not a name.
const AWSTag = "tresor-sign"

// awsRawMax is the longest message KMS signs as RAW.
const awsRawMax = 4096

// awsTimeout bounds one call to KMS, its retries included.
const awsTimeout = 15 * time.Second

// awsSpec is the algorithm's KMS key spec and signing algorithm; false when KMS has none.
func awsSpec(a Algorithm) (types.KeySpec, types.SigningAlgorithmSpec, bool) {
	h := map[int]string{32: "256", 48: "384", 64: "512"}[a.InputSize()]
	switch a.Kind {
	case KindRSAPKCS1:
		return types.KeySpec(fmt.Sprintf("RSA_%d", a.Bits)), types.SigningAlgorithmSpec("RSASSA_PKCS1_V1_5_SHA_" + h), true
	case KindRSAPSS:
		return types.KeySpec(fmt.Sprintf("RSA_%d", a.Bits)), types.SigningAlgorithmSpec("RSASSA_PSS_SHA_" + h), true
	case KindECDSA:
		return types.KeySpec("ECC_NIST_P" + strings.TrimPrefix(a.Curve.Params().Name, "P-")), types.SigningAlgorithmSpec("ECDSA_SHA_" + h), true
	case KindEd25519:
		return types.KeySpecEccNistEdwards25519, types.SigningAlgorithmSpecEd25519Sha512, true
	case KindMLDSA:
		return types.KeySpec("ML_DSA_" + strings.TrimPrefix(a.Name, "ml-dsa-")), types.SigningAlgorithmSpecMlDsaShake256, true
	}
	return "", "", false
}

// awsClassify is a KMS error as a key source's failure: access denied refused; not found, disabled or pending
// deletion gone; throttled or a 5xx unavailable; a creation's bad parameters ErrKeyType.
func awsClassify(err error, creating bool) error {
	var ae smithy.APIError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ae):
		code := ae.ErrorCode()
		switch code {
		case "AccessDeniedException", "UnrecognizedClientException":
			return fmt.Errorf("%w (KMS: %s)", material.ErrKeyRefused, code)
		case "NotFoundException", "DisabledException", "KMSInvalidStateException":
			return fmt.Errorf("%w (KMS: %s)", material.ErrKeyGone, code)
		case "ThrottlingException", "KMSInternalException", "DependencyTimeoutException", "KeyUnavailableException":
			return fmt.Errorf("%w (KMS: %s)", material.ErrKeyUnavailable, code)
		case "ValidationException", "UnsupportedOperationException", "LimitExceededException":
			if creating {
				return fmt.Errorf("%w (KMS: %s)", ErrKeyType, code)
			}
		}
		return fmt.Errorf("%w (KMS: %s)", material.ErrKeyFault, code)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%w (KMS: no answer in time)", material.ErrKeyUnavailable)
	}
	return fmt.Errorf("%w (KMS: unreachable)", material.ErrKeyUnavailable)
}

// awsVersion is a KMS key's one key pair: an asymmetric key has no versions. It must be enabled, and of the
// algorithm's spec.
func awsVersion(ctx context.Context, c AWSKMS, key string, a Algorithm) ([]Version, error) {
	ctx, cancel := context.WithTimeout(ctx, awsTimeout)
	defer cancel()
	d, err := c.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: &key})
	if err != nil {
		return nil, awsClassify(err, false)
	}
	spec, _, _ := awsSpec(a)
	md := d.KeyMetadata
	switch {
	case md == nil || md.KeyState != types.KeyStateEnabled:
		return nil, fmt.Errorf("%w: the KMS key is not enabled", material.ErrKeyGone)
	case md.KeySpec != spec || md.KeyUsage != types.KeyUsageTypeSignVerify:
		return nil, fmt.Errorf("%w: the KMS key is a %s %s key, not one for %s", material.ErrKeyFault, md.KeySpec, md.KeyUsage, a.Name)
	}
	p, err := c.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: &key})
	if err != nil {
		return nil, awsClassify(err, false)
	}
	pub, err := ParsePublic(a, p.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: the KMS key's public key: %v", material.ErrKeyFault, err)
	}
	return []Version{{ID: "1", Public: pub}}, nil
}

// awsSign signs with the key: a digest (DIGEST), Ed25519's message (RAW, 4096 bytes at most), ML-DSA's message
// (RAW up to 4096 bytes, longer as its external μ, FIPS 204 6.2, computed here with the empty context).
func awsSign(ctx context.Context, c AWSKMS, key string, pub PublicKey, a Algorithm, input []byte) ([]byte, error) {
	_, alg, ok := awsSpec(a)
	if !ok {
		return nil, ErrKeyType
	}
	in := &kms.SignInput{KeyId: &key, SigningAlgorithm: alg, Message: input, MessageType: types.MessageTypeRaw}
	switch {
	case a.Prehashed():
		in.MessageType = types.MessageTypeDigest
	case len(input) > awsRawMax && a.Kind == KindMLDSA:
		mu, err := externalMu(pub, input)
		if err != nil {
			return nil, err
		}
		in.Message, in.MessageType = mu, types.MessageTypeExternalMu
	case len(input) > awsRawMax:
		return nil, ErrInput
	}
	ctx, cancel := context.WithTimeout(ctx, awsTimeout)
	defer cancel()
	out, err := c.Sign(ctx, in)
	if err != nil {
		return nil, awsClassify(err, false)
	}
	return out.Signature, nil
}

// externalMu is ML-DSA's μ (FIPS 204, algorithm 7 line 6): SHAKE256(tr ‖ M′, 64) with tr = SHAKE256(pk, 64) and M′ =
// 0 ‖ 0 ‖ M - the pure form, the empty context.
func externalMu(pub PublicKey, msg []byte) ([]byte, error) {
	pk, ok := pub.Key.(*mldsa.PublicKey)
	if !ok {
		return nil, errors.New("not an ML-DSA key")
	}
	tr := sha3.SumSHAKE256(pk.Bytes(), 64)
	h := sha3.NewSHAKE256()
	h.Write(tr)
	h.Write([]byte{0, 0})
	h.Write(msg)
	mu := make([]byte, 64)
	_, _ = h.Read(mu)
	return mu, nil
}

// AWSMaker makes the service's keys in KMS, tagged AWSTag (spec 046): SIGN_VERIFY keys of the algorithm's spec,
// generated in KMS (never exportable). KMS rotates no asymmetric key: a new key is a new secret.
type AWSMaker struct {
	KMS AWSKMS
}

func (m AWSMaker) Serves(a Algorithm) bool { _, _, ok := awsSpec(a); return ok }

func (m AWSMaker) Rotates() bool { return false }

// owns: the key carries the service's tag - a key the service made, never one a row merely names.
func (m AWSMaker) owns(ctx context.Context, key string) error {
	ctx, cancel := context.WithTimeout(ctx, awsTimeout)
	defer cancel()
	tags, err := m.KMS.ListResourceTags(ctx, &kms.ListResourceTagsInput{KeyId: &key})
	if err != nil {
		return awsClassify(err, false)
	}
	for _, t := range tags.Tags {
		if aws.ToString(t.TagKey) == AWSTag {
			return nil
		}
	}
	return fmt.Errorf("%w: the KMS key does not carry the service's tag (%s)", material.ErrKeyFault, AWSTag)
}

func (m AWSMaker) Versions(ctx context.Context, key string, a Algorithm) ([]Version, error) {
	if err := m.owns(ctx, key); err != nil {
		return nil, err
	}
	return awsVersion(ctx, m.KMS, key, a)
}

func (m AWSMaker) Sign(ctx context.Context, key, version string, a Algorithm, input []byte) ([]byte, error) {
	var pub PublicKey
	if a.Kind == KindMLDSA && len(input) > awsRawMax {
		vs, err := awsVersion(ctx, m.KMS, key, a)
		if err != nil {
			return nil, err
		}
		pub = vs[0].Public
	}
	return awsSign(ctx, m.KMS, key, pub, a, input)
}

func (m AWSMaker) Make(ctx context.Context, a Algorithm, rotation string) (string, error) {
	spec, _, ok := awsSpec(a)
	if !ok || rotation != "" {
		return "", ErrKeyType
	}
	ctx, cancel := context.WithTimeout(ctx, awsTimeout)
	defer cancel()
	out, err := m.KMS.CreateKey(ctx, &kms.CreateKeyInput{KeySpec: spec, KeyUsage: types.KeyUsageTypeSignVerify,
		Origin: types.OriginTypeAwsKms, Description: aws.String("a signing key of tresor-server (spec 046)"),
		Tags: []types.Tag{{TagKey: aws.String(AWSTag), TagValue: aws.String("true")}}})
	if err != nil {
		return "", awsClassify(err, true)
	}
	if out.KeyMetadata == nil || out.KeyMetadata.Arn == nil {
		return "", fmt.Errorf("%w: KMS made a key and named none", material.ErrKeyFault)
	}
	return *out.KeyMetadata.Arn, nil
}

func (m AWSMaker) SetRotation(_ context.Context, _, rotation string) error {
	if rotation != "" {
		return fmt.Errorf("%w: KMS rotates no asymmetric key", ErrKeyType)
	}
	return nil
}

// Destroy schedules the key's deletion with the shortest window KMS has, 7 days: KMS keeps it pending for that long,
// unusable, and erases no key at once (documented: tresor specs/060's "also in a store that keeps deleted keys").
func (m AWSMaker) Destroy(ctx context.Context, key string) error {
	if err := m.owns(ctx, key); err != nil {
		if errors.Is(err, material.ErrKeyGone) {
			return nil
		}
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, awsTimeout)
	defer cancel()
	_, err := m.KMS.ScheduleKeyDeletion(ctx, &kms.ScheduleKeyDeletionInput{KeyId: &key, PendingWindowInDays: aws.Int32(7)})
	var ae smithy.APIError
	if errors.As(err, &ae) && (ae.ErrorCode() == "NotFoundException" || ae.ErrorCode() == "KMSInvalidStateException") {
		return nil // gone, or pending deletion already
	}
	return awsClassify(err, false)
}

// awsKeyRef is how a reference names a KMS key: its id, alias/<name>, or an ARN of either.
var awsKeyRef = regexp.MustCompile(`^(arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:(key/[A-Za-z0-9-]+|alias/[A-Za-z0-9/_-]+)|[A-Za-z0-9-]{1,128}|alias/[A-Za-z0-9/_-]+)$`)

// AWSSource is an AWS source's keys made outside (spec 046): mint+sign://<source>/<key>, its key named by id, alias
// or ARN, within its allowlist (allow[].keys: those starts), never one the service made (its tag).
type AWSSource struct {
	KMS   AWSKMS
	Allow []string
	// Reserved are the service's own KMS keys (its KEK, its assertion keys), as configured: compared by the ARN KMS
	// answers for each, so no alias or id of one passes.
	Reserved []string
}

func (s AWSSource) Parse(where string) (string, error) {
	if !awsKeyRef.MatchString(where) || strings.Contains(where, "..") {
		return "", errors.New("is no KMS key: <key id>, alias/<name>, or an ARN of either")
	}
	for _, p := range s.Allow {
		if strings.HasPrefix(where, p) {
			return where, nil
		}
	}
	return "", errors.New("names a key outside the source's allowlist (allow[].keys)")
}

// reserved: the key is one of the service's own, by the ARN KMS answers for it and for each of them.
func (s AWSSource) reserved(ctx context.Context, key string) error {
	if len(s.Reserved) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, awsTimeout)
	defer cancel()
	arnOf := func(k string) (string, error) {
		d, err := s.KMS.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: &k})
		if err != nil || d.KeyMetadata == nil {
			return "", awsClassify(err, false)
		}
		return aws.ToString(d.KeyMetadata.Arn), nil
	}
	arn, err := arnOf(key)
	if err != nil {
		return err
	}
	for _, r := range s.Reserved {
		if r == key || r == arn {
			return fmt.Errorf("%w: the service's own key (its KEK, its client_auth key), never a reference's", material.ErrKeyFault)
		}
		if other, err := arnOf(r); err == nil && other == arn {
			return fmt.Errorf("%w: the service's own key (its KEK, its client_auth key), never a reference's", material.ErrKeyFault)
		}
	}
	return nil
}

func (s AWSSource) Versions(ctx context.Context, key string, a Algorithm) ([]Version, error) {
	if err := s.reserved(ctx, key); err != nil {
		return nil, err
	}
	// a key the service made serves only the secret it was made for (tresor specs/060)
	if err := (AWSMaker{KMS: s.KMS}).owns(ctx, key); err == nil {
		return nil, fmt.Errorf("%w: a key the service made, never a reference's", material.ErrKeyFault)
	} else if !errors.Is(err, material.ErrKeyFault) {
		return nil, err
	}
	return awsVersion(ctx, s.KMS, key, a)
}

func (s AWSSource) Sign(ctx context.Context, key, version string, a Algorithm, input []byte) ([]byte, error) {
	var pub PublicKey
	if a.Kind == KindMLDSA && len(input) > awsRawMax {
		vs, err := awsVersion(ctx, s.KMS, key, a)
		if err != nil {
			return nil, err
		}
		pub = vs[0].Public
	}
	return awsSign(ctx, s.KMS, key, pub, a, input)
}
