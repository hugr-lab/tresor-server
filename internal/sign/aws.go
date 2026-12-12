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
		case "LimitExceededException":
			return fmt.Errorf("%w (KMS: %s)", material.ErrKeyUnavailable, code) // a quota, not the key's kind
		case "ValidationException", "UnsupportedOperationException":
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

// awsDescribe is a key's metadata, an alias or an id resolved: its ARN is KMS's own.
func awsDescribe(ctx context.Context, c AWSKMS, key string) (*types.KeyMetadata, error) {
	ctx, cancel := context.WithTimeout(ctx, awsTimeout)
	defer cancel()
	d, err := c.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: &key})
	if err != nil {
		return nil, awsClassify(err, false)
	}
	if d.KeyMetadata == nil || d.KeyMetadata.Arn == nil {
		return nil, fmt.Errorf("%w: KMS described no key", material.ErrKeyFault)
	}
	return d.KeyMetadata, nil
}

// errNotTagged: the key does not carry the service's tag.
var errNotTagged = errors.New("not the service's key")

// awsTagged is whether a key (by its ARN) carries tag AWSTag of value: errNotTagged when it does not, any other error
// fails closed.
func awsTagged(ctx context.Context, c AWSKMS, arn, value string) error {
	ctx, cancel := context.WithTimeout(ctx, awsTimeout)
	defer cancel()
	tags, err := c.ListResourceTags(ctx, &kms.ListResourceTagsInput{KeyId: &arn})
	if err != nil {
		return awsClassify(err, false)
	}
	for _, t := range tags.Tags {
		if aws.ToString(t.TagKey) == AWSTag && aws.ToString(t.TagValue) == value {
			return nil
		}
	}
	return errNotTagged
}

// awsArnAccount is an ARN's account.
func awsArnAccount(arn string) string {
	parts := strings.Split(arn, ":")
	if len(parts) < 6 {
		return ""
	}
	return parts[4]
}

// awsVersion is a KMS key's one key pair: an asymmetric key has no versions. It must be enabled, and of the
// algorithm's spec.
func awsVersion(ctx context.Context, c AWSKMS, key string, a Algorithm) ([]Version, error) {
	md, err := awsDescribe(ctx, c, key)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, awsTimeout)
	defer cancel()
	spec, _, _ := awsSpec(a)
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
	Tag string // the value of its tag (default "true"): the deployment's
}

func (m AWSMaker) tag() string {
	if m.Tag == "" {
		return "true"
	}
	return m.Tag
}

func (m AWSMaker) Serves(a Algorithm) bool { _, _, ok := awsSpec(a); return ok }

func (m AWSMaker) Rotates() bool { return false }

// owns: the key carries the service's tag - a key the service made, never one a row merely names.
func (m AWSMaker) owns(ctx context.Context, key string) error {
	md, err := awsDescribe(ctx, m.KMS, key)
	if err != nil {
		return err
	}
	if err := awsTagged(ctx, m.KMS, aws.ToString(md.Arn), m.tag()); errors.Is(err, errNotTagged) {
		return fmt.Errorf("%w: the KMS key does not carry the service's tag (%s)", material.ErrKeyFault, AWSTag)
	} else if err != nil {
		return err
	}
	return nil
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
		Tags: []types.Tag{{TagKey: aws.String(AWSTag), TagValue: aws.String(m.tag())}}})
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
	if errors.As(err, &ae) && ae.ErrorCode() == "NotFoundException" {
		return nil
	}
	if errors.As(err, &ae) && ae.ErrorCode() == "KMSInvalidStateException" {
		// pending deletion already - or another state, which is no destruction
		if md, derr := awsDescribe(ctx, m.KMS, key); derr == nil && md.KeyState == types.KeyStatePendingDeletion {
			return nil
		}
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
	// MadeAccount is the account the service makes its keys in, and Tag their tag's value: a key there carrying it
	// is a made key, never a reference's. Empty: the service makes none in KMS.
	MadeAccount, Tag string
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

// CheckAttach refuses a key that is none of a reference's (spec 046): one of the service's own (by the ARN KMS answers
// for it and for each of them), or one it made (its tag, in its account). Any failure to tell fails closed.
func (s AWSSource) CheckAttach(ctx context.Context, key string) error {
	md, err := awsDescribe(ctx, s.KMS, key)
	if err != nil {
		return err
	}
	arn := aws.ToString(md.Arn)
	for _, r := range s.Reserved {
		if r == key || r == arn {
			return fmt.Errorf("%w: the service's own key (its KEK, its client_auth key), never a reference's", material.ErrKeyFault)
		}
		if other, err := awsDescribe(ctx, s.KMS, r); err == nil && aws.ToString(other.Arn) == arn {
			return fmt.Errorf("%w: the service's own key (its KEK, its client_auth key), never a reference's", material.ErrKeyFault)
		}
	}
	if s.MadeAccount != "" && awsArnAccount(arn) == s.MadeAccount {
		tag := s.Tag
		if tag == "" {
			tag = "true"
		}
		switch err := awsTagged(ctx, s.KMS, arn, tag); {
		case err == nil:
			return fmt.Errorf("%w: a key the service made, never a reference's", material.ErrKeyFault)
		case !errors.Is(err, errNotTagged):
			return err
		}
	}
	return nil
}

func (s AWSSource) Versions(ctx context.Context, key string, a Algorithm) ([]Version, error) {
	if err := s.CheckAttach(ctx, key); err != nil {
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
