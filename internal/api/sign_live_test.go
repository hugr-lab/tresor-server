//go:build live

package api

// Live runs of spec 046 against real key stores (scripts/dev/sign_live.sh): the service as it runs (a memory store,
// the test IdP) with the real clients - sign made keys and attached keys, signatures verified here by the public
// keys the service serves, or (attached) by the public key the store gives the operator. Nothing is printed of an
// input or a signature: they are compared.
//
//	Azure (the az CLI's login, DefaultAzureCredential):
//	  TRESOR_LIVE_SIGN_VAULT=<made> TRESOR_LIVE_CORP_VAULT=<corp> TRESOR_LIVE_CORP_KEY=<key> \
//	    go test -tags live -count=1 -run TestLiveSignAzureKeyVault -v ./internal/api
//	AWS (AWS_PROFILE, AWS_REGION):
//	  TRESOR_LIVE_AWS_TAG=<tag> TRESOR_LIVE_AWS_ATTACHED=alias/<name> \
//	    go test -tags live -count=1 -run TestLiveSignAWSKMS -v ./internal/api

import (
	"context"
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/hugr-lab/tresor-server/internal/azure"
	"github.com/hugr-lab/tresor-server/internal/sign"
)

// liveSteps logs PASS or FAIL per step, and keeps every input and signature to prove none reached the log.
type liveSteps struct {
	t      *testing.T
	f      *fixture
	shown  []string
	failed bool
}

func (s *liveSteps) step(name string, ok bool, detail ...any) bool {
	s.t.Helper()
	if ok {
		s.t.Logf("PASS: %s", name)
	} else {
		s.failed = true
		s.t.Errorf("FAIL: %s %v", name, detail)
	}
	return ok
}

// signs mints over input with the key named (or the one), and verifies the signature by pub.
func (s *liveSteps) signs(secret string, a sign.Algorithm, pub sign.PublicKey, input []byte, key string) bool {
	s.t.Helper()
	r := s.f.do("POST", "/v1/secrets/"+secret+"/mint", s.f.alice, mintSignBody(input, key))
	if r.status != 200 {
		s.t.Logf("  the mint of %s: %d %s", secret, r.status, r.problemType(s.t))
		return false
	}
	v, _ := r.json(s.t)["value"].(string)
	sig, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return false
	}
	s.shown = append(s.shown, v, base64.StdEncoding.EncodeToString(input))
	return sign.Verify(a, pub, input, sig, "") == nil
}

func (s *liveSteps) noLeaks() {
	s.t.Helper()
	logs := s.f.logs.String()
	for _, v := range s.shown {
		if len(v) > 16 && strings.Contains(logs, v) {
			s.t.Fatal("FAIL: an input or a signature reached the service's log")
		}
	}
	s.t.Log("PASS: nothing of an input or a signature in the service's log")
}

func (s *liveSteps) put(name, body string) int {
	r := s.f.do("PUT", "/v1/secrets/"+name, s.f.admin, body)
	if r.status >= 400 {
		s.t.Logf("  %s: %d %s", name, r.status, r.problemType(s.t))
	}
	return r.status
}

func (s *liveSteps) grant(name string) {
	s.f.do("PUT", "/v1/secrets/"+name+"/grants/a", s.f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
}

func liveMsg(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func publicKeysJSON(ders ...[]byte) string {
	var out []string
	for _, d := range ders {
		out = append(out, base64.StdEncoding.EncodeToString(d))
	}
	raw, _ := json.Marshal(map[string]any{"type": "VARCHAR[]", "value": out})
	return string(raw)
}

func azOut(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("az", args...)
	cmd.Stderr = nil
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

func TestLiveSignAzureKeyVault(t *testing.T) {
	made, corp, corpKey := os.Getenv("TRESOR_LIVE_SIGN_VAULT"), os.Getenv("TRESOR_LIVE_CORP_VAULT"), os.Getenv("TRESOR_LIVE_CORP_KEY")
	if made == "" || corp == "" || corpKey == "" {
		t.Skip("TRESOR_LIVE_SIGN_VAULT / TRESOR_LIVE_CORP_VAULT / TRESOR_LIVE_CORP_KEY name no vaults")
	}
	cred, err := azure.Credential(azure.Identity{Kind: "default"})
	if err != nil {
		t.Fatal(err)
	}
	url := func(v string) string { return "https://" + v + ".vault.azure.net" }
	ops, err := sign.AzKVClient(url(made), cred)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureConfig(t, "", true, "sign: {keys: azkv, azkv: {vault: "+made+"}}\n",
		WithSignMaker("azkv", sign.AzKVMaker{Ops: ops}),
		WithSignSource("azkv", sign.AzKVSource{
			Ops:   func(v string) (sign.AzKVOps, error) { return sign.AzKVClient(url(v), cred) },
			Allow: []sign.AzKVAllow{{Vault: corp, Keys: []string{corpKey}}}, Made: made}))
	s := &liveSteps{t: t, f: f}
	keysIn := func() []string {
		out, _ := azOut(t, "keyvault", "key", "list", "--vault-name", made, "--query", "[].name", "-o", "tsv")
		if out == "" {
			return nil
		}
		return strings.Fields(out)
	}
	before := len(keysIn())

	// made keys: each algorithm Key Vault serves, signed and verified by the public key served
	type made1 struct{ name, alg, more string }
	for _, m := range []made1{
		{"es256", "ecdsa-p256-sha256", `,"rotation_period":"30d"`},
		{"es384", "ecdsa-p384-sha384", ""},
		{"ps3072", "rsa-3072-pss-sha384", ""},
		{"rs2048", "rsa-2048-pkcs1v15-sha512", ""},
	} {
		a, _ := sign.Lookup(m.alg)
		if !s.step("made in Key Vault: "+m.alg, s.put(m.name, signSecret(m.alg, sign.GenerateRef, m.more)) == 201) {
			continue
		}
		s.grant(m.name)
		keys := publicKeysOf(t, f, m.name, f.alice, a)
		s.step(m.name+": one public key served", len(keys) == 1, len(keys))
		if len(keys) == 1 {
			s.step(m.name+": a signature verified by it", s.signs(m.name, a, keys[0], hashOf(a.Hash, liveMsg(64)), ""))
		}
	}
	created := keysIn()
	s.step("four keys made in the vault", len(created) == before+4, len(created)-before)

	// what Key Vault has not, or a rotation it refuses: 422, no key made
	for name, body := range map[string]string{
		"ed25519":           signSecret("ed25519", sign.GenerateRef, ""),
		"ml-dsa-44":         signSecret("ml-dsa-44", sign.GenerateRef, ""),
		"rotation 6d":       signSecret("ecdsa-p256-sha256", sign.GenerateRef, `,"rotation_period":"6d"`),
		"rotation 12h":      signSecret("ecdsa-p256-sha256", sign.GenerateRef, `,"rotation_period":"12h"`),
		"signature_context": signSecret("ml-dsa-44", sign.GenerateRef, `,"signature_context":"x"`),
	} {
		s.step("refused at the write: "+name, s.put("refused", body) == 422)
	}
	s.step("no key made by a refused write", len(keysIn()) == len(created))

	// the rotation policy, and a rotation in the vault: two public keys, each signing when named
	es, _ := sign.Lookup("ecdsa-p256-sha256")
	var esKey string
	for _, n := range created {
		raw, _ := azOut(t, "keyvault", "key", "rotation-policy", "show", "--vault-name", made, "-n", n, "--query", "lifetimeActions", "-o", "json")
		var actions []map[string]any // az flattens the action: {action, timeAfterCreate, timeBeforeExpiry}
		_ = json.Unmarshal([]byte(raw), &actions)
		for _, a := range actions {
			if act, _ := a["action"].(string); strings.EqualFold(act, "rotate") && a["timeAfterCreate"] == "P30D" {
				esKey = n
			}
		}
	}
	if s.step("rotation_period 30d is the key's rotation policy (timeAfterCreate P30D)", esKey != "") {
		_, err := azOut(t, "keyvault", "key", "rotate", "--vault-name", made, "-n", esKey, "-o", "none")
		s.step("rotated in Key Vault", err == nil, err)
		f.srv.signLists.forget("made/azkv:")
		keys := publicKeysOf(t, f, "es256", f.alice, es)
		if s.step("after the rotation: two public keys served", len(keys) == 2, len(keys)) {
			for i, k := range keys {
				s.step("after the rotation: the key named signs ("+[]string{"first", "second"}[i]+")",
					s.signs("es256", es, k, hashOf(crypto.SHA256, liveMsg(32)), k.Fingerprint))
			}
		}
	}

	// an attached key, within allow[].sign_keys: verified by the public key the vault gives the operator
	derFile := t.TempDir() + "/corp.der"
	_, err = azOut(t, "keyvault", "key", "download", "--vault-name", corp, "-n", corpKey, "-e", "DER", "-f", derFile)
	der, rerr := os.ReadFile(derFile)
	if s.step("the attached key's public key downloaded", err == nil && rerr == nil, err, rerr) {
		pub, perr := sign.ParsePublic(es, der)
		s.step("the attached key is P-256", perr == nil, perr)
		s.step("attached: mint+sign://azkv/"+corp+"/"+corpKey,
			s.put("attached", signSecret("ecdsa-p256-sha256", "mint+sign://azkv/"+corp+"/"+corpKey, `,"public_keys":`+publicKeysJSON(der))) == 201)
		s.grant("attached")
		s.step("attached: a signature verified by the downloaded key", perr == nil && s.signs("attached", es, pub, hashOf(crypto.SHA256, liveMsg(16)), ""))
	}
	if len(created) > 0 {
		s.step("a made key through a reference: refused",
			s.put("stolen", signSecret("ecdsa-p256-sha256", "mint+sign://azkv/"+made+"/"+created[0], `,"public_keys":`+publicKeysJSON(der))) == 422)
	}
	s.step("a key outside allow[].sign_keys: refused",
		s.put("outside", signSecret("ecdsa-p256-sha256", "mint+sign://azkv/"+corp+"/other-key", `,"public_keys":`+publicKeysJSON(der))) == 422)

	// deleted: each made key deleted and purged
	for _, n := range []string{"es256", "es384", "ps3072", "rs2048"} {
		r := f.do("DELETE", "/v1/secrets/"+n, f.admin, "")
		s.step("deleted: "+n, r.status == 204, r.status)
	}
	gone := false
	for i := 0; i < 24 && !gone; i++ {
		live := len(keysIn())
		deleted, _ := azOut(t, "keyvault", "key", "list-deleted", "--vault-name", made, "--query", "length(@)", "-o", "tsv")
		gone = live == before && (deleted == "0" || deleted == "")
		if !gone {
			time.Sleep(5 * time.Second)
		}
	}
	s.step("the made keys deleted and purged (none listed, none deleted-recoverable)", gone)
	s.noLeaks()
}

func TestLiveSignAWSKMS(t *testing.T) {
	tag, attached := os.Getenv("TRESOR_LIVE_AWS_TAG"), os.Getenv("TRESOR_LIVE_AWS_ATTACHED")
	if tag == "" || attached == "" {
		t.Skip("TRESOR_LIVE_AWS_TAG / TRESOR_LIVE_AWS_ATTACHED name no run")
	}
	ctx := context.Background()
	ac, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id, err := sts.NewFromConfig(ac).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		t.Fatal(err)
	}
	account, region := aws.ToString(id.Account), ac.Region
	c := kms.NewFromConfig(ac)
	f := newFixtureConfig(t, "", true, "sign: {keys: aws, aws: {region: "+region+", tag: "+tag+"}}\n",
		WithSignMaker("aws", sign.AWSMaker{KMS: c, Tag: tag}),
		WithSignSource("aws", sign.AWSSource{KMS: c, Allow: []string{"alias/tresor-live-", "arn:aws:kms:" + region + ":" + account + ":key/"},
			MadeAccount: account, Tag: tag}))
	s := &liveSteps{t: t, f: f}
	madeKeys := func() []string {
		var out []string
		p := kms.NewListKeysPaginator(c, &kms.ListKeysInput{})
		for p.HasMorePages() {
			page, err := p.NextPage(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range page.Keys {
				tags, err := c.ListResourceTags(ctx, &kms.ListResourceTagsInput{KeyId: k.KeyArn})
				if err != nil {
					continue // a key the run's identity may not read: not one it made
				}
				d, err := c.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: k.KeyArn})
				if err != nil || d.KeyMetadata.KeyState != types.KeyStateEnabled {
					continue
				}
				for _, tg := range tags.Tags {
					if aws.ToString(tg.TagKey) == sign.AWSTag && aws.ToString(tg.TagValue) == tag {
						out = append(out, aws.ToString(k.KeyArn))
					}
				}
			}
		}
		return out
	}
	before := len(madeKeys())

	type made1 struct {
		name, alg string
		input     []byte
	}
	for _, m := range []made1{
		{"es256", "ecdsa-p256-sha256", nil},
		{"ps2048", "rsa-2048-pss-sha256", nil},
		{"ed", "ed25519", liveMsg(1000)},
		{"pq44", "ml-dsa-44", liveMsg(100)},
		{"pq65", "ml-dsa-65", liveMsg(20000)}, // past RAW's 4096 bytes: by its external μ
	} {
		a, _ := sign.Lookup(m.alg)
		if !s.step("made in KMS: "+m.alg, s.put(m.name, signSecret(m.alg, sign.GenerateRef, "")) == 201) {
			continue
		}
		s.grant(m.name)
		keys := publicKeysOf(t, f, m.name, f.alice, a)
		input := m.input
		if input == nil {
			input = hashOf(a.Hash, liveMsg(64))
		}
		if s.step(m.name+": one public key served", len(keys) == 1, len(keys)) {
			s.step(m.name+": a signature verified by it", s.signs(m.name, a, keys[0], input, ""))
		}
	}
	created := madeKeys()
	s.step("five keys made, each tagged "+sign.AWSTag+": "+tag, len(created) == before+5, len(created)-before)
	r := f.do("POST", "/v1/secrets/ed/mint", f.alice, mintSignBody(liveMsg(5000), ""))
	s.step("Ed25519 past 4096 bytes: the one 422 invalid_input", r.status == 422 && r.problemType(t) == "invalid_input", r.status)
	s.step("rotation_period: refused (KMS rotates no asymmetric key)",
		s.put("refused", signSecret("ecdsa-p256-sha256", sign.GenerateRef, `,"rotation_period":"90d"`)) == 422)

	// an attached key through its alias, verified by the public key KMS gives the operator
	es, _ := sign.Lookup("ecdsa-p256-sha256")
	pk, err := c.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(attached)})
	if s.step("the attached key's public key read", err == nil, err) {
		pub, perr := sign.ParsePublic(es, pk.PublicKey)
		s.step("attached: mint+sign://aws/"+attached,
			s.put("attached", signSecret("ecdsa-p256-sha256", "mint+sign://aws/"+attached, `,"public_keys":`+publicKeysJSON(pk.PublicKey))) == 201)
		s.grant("attached")
		s.step("attached: a signature verified by KMS's public key", perr == nil && s.signs("attached", es, pub, hashOf(crypto.SHA256, liveMsg(16)), ""))
	}

	// a made key never a reference's: by its ARN, and by an alias of it (resolved to its ARN first)
	var victim string
	for _, k := range created {
		d, err := c.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(k)})
		if err == nil && d.KeyMetadata.KeySpec == types.KeySpecEccNistP256 {
			victim = k
		}
	}
	if s.step("the made P-256 key found", victim != "") {
		keys := publicKeysOf(t, f, "es256", f.alice, es) // its list warm in the cache
		pkj := publicKeysJSON(keys[0].DER)
		s.step("a made key by its ARN: refused", s.put("stolen", signSecret("ecdsa-p256-sha256", "mint+sign://aws/"+victim, `,"public_keys":`+pkj)) == 422)
		alias := "alias/tresor-live-made"
		_, err := c.CreateAlias(ctx, &kms.CreateAliasInput{AliasName: aws.String(alias), TargetKeyId: aws.String(victim)})
		if s.step("an alias of the made key created", err == nil, err) {
			s.step("a made key by an alias of it: refused", s.put("stolen", signSecret("ecdsa-p256-sha256", "mint+sign://aws/"+alias, `,"public_keys":`+pkj)) == 422)
			_, _ = c.DeleteAlias(ctx, &kms.DeleteAliasInput{AliasName: aws.String(alias)})
		}
	}

	// deleted: each made key pending deletion (KMS's 7 days)
	for _, n := range []string{"es256", "ps2048", "ed", "pq44", "pq65"} {
		r := f.do("DELETE", "/v1/secrets/"+n, f.admin, "")
		s.step("deleted: "+n, r.status == 204, r.status)
	}
	pending := 0
	for _, k := range created {
		d, err := c.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(k)})
		if err == nil && d.KeyMetadata.KeyState == types.KeyStatePendingDeletion {
			pending++
		}
	}
	s.step("every made key pending deletion", pending == len(created), pending, len(created))
	s.noLeaks()
}
