// Package config reads and validates the service's configuration: the reference server's (tresor specs/003,
// taken over from tresor under its MIT license) plus state: (spec 002).
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/hugr-lab/tresor-server/internal/login"
	"github.com/hugr-lab/tresor-server/internal/material"
	"github.com/hugr-lab/tresor-server/internal/sign"
	"github.com/hugr-lab/tresor-server/internal/unwrap"
)

// Config is the whole server configuration.
type Config struct {
	Listen    string   `yaml:"listen"`
	PublicURL string   `yaml:"public_url"`
	TLS       TLS      `yaml:"tls"`
	State     State    `yaml:"state"`
	Keys      Keys     `yaml:"keys"`
	Azure     Azure    `yaml:"azure"`
	AWS       AWS      `yaml:"aws"`
	GCP       GCP      `yaml:"gcp"`
	Vault     Vault    `yaml:"vault"`
	Material  Material `yaml:"material"`
	Issuers   []Issuer `yaml:"issuers"`
	Policy    Policy   `yaml:"policy"`
	// Audit and Telemetry are spec 005's: what the audit records, and whether spans continue tresor's trace.
	Audit     Audit     `yaml:"audit"`
	Telemetry Telemetry `yaml:"telemetry"`
	UI        UI        `yaml:"ui"`
	// CORS is for web pages that run tresor in DuckDB-wasm (tresor's protocol, Browsers; spec 022).
	CORS CORS `yaml:"cors"`
	// Dynamic is for generated parameters (spec 023).
	Dynamic Dynamic `yaml:"dynamic"`
	// Mint is for operations (spec 039; tresor specs/048): POST /v1/secrets/{name}/mint.
	Mint Mint `yaml:"mint"`
	// Sign is spec 045's (tresor specs/060): where the service makes a sign secret's key (mint+sign://generate),
	// and which Transit keys made outside a secret may sign with.
	Sign Sign `yaml:"sign"`
	// Store is the reference server's encrypted file: kept only to refuse a config that still has it (an
	// empty `store:` too: see load)
	Store any `yaml:"store"`
}

// TLS names the certificate the server serves with; empty means plain http (loopback only) - unless TLS ends
// at the platform's ingress (Offload: Container Apps, an ingress controller), which forwards plain http.
type TLS struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
	// Offload: TLS ends before this process; it listens with plain http on any address, public_url is https,
	// and the port must be reachable only through the ingress.
	Offload bool `yaml:"offload"`
}

// State says where the service keeps what it knows (spec 002).
type State struct {
	// Kind is the store: memory (lost when the process ends), sqlite (one replica), postgres, sqlserver or
	// kubernetes (several).
	Kind string `yaml:"kind"`
	// Path is the SQLite database's file.
	Path string `yaml:"path"`
	// DSN names a database server, the database and the user - never a password.
	DSN string `yaml:"dsn"`
	// Auth is how the service logs in to the database: entra (its Azure identity's token) or password
	// (PasswordEnv or PasswordFile, read again for each new connection).
	Auth         string `yaml:"auth"`
	PasswordEnv  string `yaml:"password_env"`
	PasswordFile string `yaml:"password_file"`
	// PasswordRef is a reference to the password (ref+k8s://, ref+azkv:// or ref+vault://), read for each new
	// connection. It
	// must be outside material's allowlists: an administrator must not be able to read it.
	PasswordRef string `yaml:"password_ref"`
	// Vault: auth vault - credentials from a Vault/OpenBao database secrets engine (spec 027), a user and a
	// password for each lease, through the vault: connection (or a named source's).
	Vault        *StateVault `yaml:"vault"`
	MaxOpenConns int         `yaml:"max_open_conns"`
	// MAC checks every row's MAC on a SQL store (spec 014): who may use what cannot change without the KEK. The
	// MAC is written always; tresor-server mac fills the rows written before. On by default (spec 022); false
	// turns the checks off. MACOn says what applies.
	MAC *bool `yaml:"mac"`
	// Namespace is where the kubernetes store keeps its resources: the pod's own by default; outside a pod
	// (KUBECONFIG) required.
	Namespace string `yaml:"namespace"`
	// Instance names the installation in the kubernetes store's MACs (spec 003): the namespace by default.
	// Kept stable, so a restore still verifies.
	Instance string `yaml:"instance"`
}

// SQL says whether the store is a SQL one (SQLite, PostgreSQL, SQL Server).
func (s State) SQL() bool { return s.Kind == "sqlite" || s.Kind == "postgres" || s.Kind == "sqlserver" }

// MACOn says whether a SQL store checks every row's MAC (spec 014): on unless state.mac is false (spec 022).
func (s State) MACOn() bool { return s.SQL() && (s.MAC == nil || *s.MAC) }

// Audit is what the audit records (spec 005): all (the default), changes (no successful read) or off.
type Audit struct {
	Level string `yaml:"level"`
}

// UI is the management console (spec 010): /ui/ and its API, /admin/v1.
type UI struct {
	// Enabled: the console and /admin/v1 (default true).
	Enabled *bool `yaml:"enabled"`
	// Environment labels the console's badge (prod, staging); unset, none.
	Environment string `yaml:"environment"`
	// AllowedOrigins are the hosts that mount the console as a microfrontend: CORS on /v1 and /admin/v1.
	AllowedOrigins []string `yaml:"allowed_origins"`
	// FrameAncestors are the pages that may frame /ui/ (its CSP); none by default.
	FrameAncestors []string `yaml:"frame_ancestors"`
	// ConnectSrc are more origins the sign-in calls, beside the issuers' own (its CSP): an IdP whose token or
	// user-info endpoint is on another host (Google: oauth2.googleapis.com; Entra: graph.microsoft.com).
	ConnectSrc []string `yaml:"connect_src"`
}

// Dynamic: generated parameters (spec 023).
type Dynamic struct {
	// Margin: expires_at is this long before what was generated expires (at most half of what is left);
	// default 10m - mssql renews a token 5 minutes before its exp.
	Margin time.Duration `yaml:"margin"`
	// LoginHosts: the hosts a service login may call (a name, or *.domain); empty - none may.
	LoginHosts []string `yaml:"login_hosts"`
	// Identities: what a rule (flow rule) or a signed client (flow jwt_assertion) may use - the operator's, never
	// an administrator's choice: each bounded to what it may be asked for.
	Identities []Identity `yaml:"identities"`
}

// Mint bounds the mints (spec 039): a token bucket per caller and secret, and how long a client may reuse a value.
type Mint struct {
	// Burst: the mints a caller may make at once on one secret (default 64: a striped backup's files).
	Burst int `yaml:"burst"`
	// PerSecond: the bucket's refill (default 8).
	PerSecond int `yaml:"per_second"`
	// CacheTTL: the cache_ttl a mint answers (default 5m; 0: none - a client computes each use with a request).
	CacheTTL *time.Duration `yaml:"cache_ttl"`
}

// The mints' defaults (spec 039).
const (
	DefaultMintBurst     = 64
	DefaultMintPerSecond = 8
	DefaultMintCacheTTL  = 5 * time.Minute
)

// BurstOr is mint.burst, or its default.
func (m Mint) BurstOr() int {
	if m.Burst == 0 {
		return DefaultMintBurst
	}
	return m.Burst
}

// PerSecondOr is mint.per_second, or its default.
func (m Mint) PerSecondOr() int {
	if m.PerSecond == 0 {
		return DefaultMintPerSecond
	}
	return m.PerSecond
}

// CacheTTLOr is mint.cache_ttl, or its default; 0 when set to 0.
func (m Mint) CacheTTLOr() time.Duration {
	if m.CacheTTL == nil {
		return DefaultMintCacheTTL
	}
	return *m.CacheTTL
}

func (m Mint) validate() error {
	if m.Burst < 0 || m.Burst > 10000 {
		return errors.New("mint.burst is 1 to 10000 (unset: 64)")
	}
	if m.PerSecond < 0 || m.PerSecond > 10000 {
		return errors.New("mint.per_second is 1 to 10000 (unset: 8)")
	}
	if m.CacheTTL != nil && (*m.CacheTTL < 0 || *m.CacheTTL > time.Hour) {
		return errors.New("mint.cache_ttl is 0 (none) to 1h (unset: 5m)")
	}
	return nil
}

// Sign is where the service keeps the keys it makes for sign secrets (spec 045), and the Transit keys made outside
// that a secret may reference.
type Sign struct {
	// Keys: sealed (the default) - its own store, sealed under the KEK; transit - Vault/OpenBao Transit, through
	// the vault: connection; azkv, aws, gcp - Key Vault, AWS KMS, Cloud KMS, with the service's identity there
	// (spec 046). Neither a writer nor a secret names it (tresor specs/060).
	Keys    string      `yaml:"keys"`
	Transit SignTransit `yaml:"transit"`
	AzKV    SignAzKV    `yaml:"azkv"`
	AWS     SignAWS     `yaml:"aws"`
	GCP     SignGCP     `yaml:"gcp"`
}

// SignAzKV is the Key Vault given whole to the keys the service makes (spec 046): Key Vault's RBAC scopes a vault or
// a key, never a name, so the vault is the service's.
type SignAzKV struct {
	Vault string `yaml:"vault"` // its name, or https://<name>.vault.azure.net/
	HSM   bool   `yaml:"hsm"`   // RSA-HSM / EC-HSM keys (a Premium vault)
}

// VaultName is sign.azkv.vault's name, in lower case.
func (a SignAzKV) VaultName() string {
	v := strings.ToLower(strings.TrimSpace(a.Vault))
	v = strings.TrimPrefix(v, "https://")
	v, _, _ = strings.Cut(v, "/")
	v, _, _ = strings.Cut(v, ".")
	return v
}

// SignAWS is where the service makes its KMS keys (spec 046): its region; the keys are found by their tag,
// tresor-sign, which its IAM policy is conditioned on.
type SignAWS struct {
	Region string `yaml:"region"` // required with sign.keys aws: kept while the service holds keys it made there
	// Tag is the value of the tag tresor-sign on the keys it makes (default "true"): a deployment's own, so two
	// deployments in one account never take each other's keys, and its IAM policy is conditioned on it.
	Tag string `yaml:"tag"`
}

// TagOr is sign.aws.tag, or "true".
func (a SignAWS) TagOr() string {
	if a.Tag == "" {
		return "true"
	}
	return a.Tag
}

// SignGCP is the key ring given whole to the keys the service makes (spec 046).
type SignGCP struct {
	Project  string `yaml:"project"`
	Location string `yaml:"location"`
	KeyRing  string `yaml:"keyring"`
	HSM      bool   `yaml:"hsm"` // protection level HSM
}

// KeyRingName is the key ring's resource name.
func (g SignGCP) KeyRingName() string {
	return "projects/" + g.Project + "/locations/" + g.Location + "/keyRings/" + g.KeyRing
}

// SignTransit is Transit for signing keys: the mount and the name prefix of the keys the service makes there (its
// Vault policy grants that prefix), and the keys made outside a secret may reference (mint+sign://transit/...).
type SignTransit struct {
	Mount  string           `yaml:"mount"`  // default transit
	Prefix string           `yaml:"prefix"` // default tresor-sign-
	Allow  []SignTransitKey `yaml:"allow"`
}

// SignTransitKey admits keys made outside: a mount, and name prefixes (none: every key of the mount).
type SignTransitKey struct {
	Mount    string   `yaml:"mount"`
	Prefixes []string `yaml:"prefixes"`
}

// The kinds of sign.keys.
const (
	SignKeysSealed  = "sealed"
	SignKeysTransit = "transit"
	SignKeysAzKV    = "azkv"
	SignKeysAWS     = "aws"
	SignKeysGCP     = "gcp"
)

// KeysOr is sign.keys, or sealed.
func (s Sign) KeysOr() string {
	if s.Keys == "" {
		return SignKeysSealed
	}
	return s.Keys
}

// MountOr is sign.transit.mount, or transit.
func (t SignTransit) MountOr() string {
	if t.Mount == "" {
		return "transit"
	}
	return t.Mount
}

// PrefixOr is sign.transit.prefix, or tresor-sign-.
func (t SignTransit) PrefixOr() string {
	if t.Prefix == "" {
		return "tresor-sign-"
	}
	return t.Prefix
}

// awsTagValue is a KMS tag's value.
var awsTagValue = regexp.MustCompile(`^[A-Za-z0-9_.:/=+@ -]{1,256}$`)

// azVaultName is a Key Vault's name; gcpName a location's or key ring's.
var (
	azVaultName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,22}[a-z0-9]$`)
	gcpName     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)
)

// transitName is a Transit mount's or key's name: a path segment.
var transitName = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}$`)

func (c *Config) validateSign() error {
	s := c.Sign
	switch s.KeysOr() {
	case SignKeysSealed, SignKeysTransit:
	case SignKeysAzKV:
		if !azVaultName.MatchString(s.AzKV.VaultName()) {
			return errors.New("sign.azkv.vault: the Key Vault given to the service's keys (its name, 3 to 24 letters, digits or dashes)")
		}
	case SignKeysAWS:
		if s.AWS.Region == "" {
			return errors.New("sign.aws.region: where the service makes its KMS keys - kept set while it holds keys it made there")
		}
	case SignKeysGCP:
		if s.GCP.KeyRing == "" {
			return errors.New("sign.gcp: project, location and keyring - the key ring given to the service's keys")
		}
	default:
		return errors.New("sign.keys is sealed (the default), transit, azkv, aws or gcp")
	}
	usesTransit := s.KeysOr() == SignKeysTransit || len(s.Transit.Allow) > 0
	if usesTransit && c.Vault.Address == "" {
		return errors.New("sign: Transit needs the vault: connection (vault.address)")
	}
	if g := s.GCP; g.KeyRing != "" || g.Project != "" {
		if !gcpProject.MatchString(g.Project) || !gcpName.MatchString(g.Location) || !gcpName.MatchString(g.KeyRing) {
			return errors.New("sign.gcp: project (its id, not its number), location and keyring - the key ring given to the service's keys")
		}
	}
	if t := s.AWS.Tag; t != "" && !awsTagValue.MatchString(t) {
		return errors.New("sign.aws.tag: a tag value (letters, digits, and _ . : / = + - @, 256 at most)")
	}
	if !transitName.MatchString(s.Transit.MountOr()) || s.Transit.MountOr() == ".." {
		return errors.New("sign.transit.mount is a Transit mount's name")
	}
	if p := s.Transit.PrefixOr(); !transitName.MatchString(p) || strings.HasSuffix(p, ".") {
		return errors.New("sign.transit.prefix is the start of a Transit key's name")
	}
	for i, a := range s.Transit.Allow {
		if !transitName.MatchString(a.Mount) || a.Mount == ".." {
			return fmt.Errorf("sign.transit.allow[%d].mount is a Transit mount's name", i)
		}
		for _, p := range a.Prefixes {
			if p == "" || !transitName.MatchString(p) {
				return fmt.Errorf("sign.transit.allow[%d].prefixes: %q is not the start of a Transit key's name", i, p)
			}
		}
	}
	return nil
}

// Identity is a workload identity, or a client's signing key, a service login may use (spec 023).
type Identity struct {
	Name string `yaml:"name"` // what a login's identity names
	Kind string `yaml:"kind"` // azure | gcp | aws_rds | aws_sts | jwt | snowflake
	// azure: a user-assigned identity's client id (managed, or workload with its federated credential); empty -
	// the service's own (azure.identity). gcp: a service account impersonated; empty - the service's own.
	ClientID       string `yaml:"client_id"`
	ServiceAccount string `yaml:"service_account"`
	// Scopes: azure, gcp - the only token scopes a login may ask for.
	Scopes []string `yaml:"scopes"`
	// RoleARN: aws_rds (optional), aws_sts (required) - a role assumed with the service's identity.
	RoleARN string `yaml:"role_arn"`
	// Endpoints, Users: aws_rds - the databases (host:port) and their users a token may be made for.
	Endpoints []string `yaml:"endpoints"`
	Users     []string `yaml:"users"`
	// Duration: aws_sts - the credentials' life (15m to 12h; default 1h).
	Duration time.Duration `yaml:"duration"`
	// Client: jwt - a private_key_jwt client: client_id and its key, as exchange's client_auth (keyvault, vault,
	// awskms, gcpkms, key_file); Audience is the assertion's aud (default: the token endpoint).
	Client   *ExchangeClient `yaml:"client"`
	Audience string          `yaml:"audience"`
	// TokenURLs: jwt, snowflake - the token endpoints its assertions may go to (one is redeemable there).
	TokenURLs []string `yaml:"token_urls"`
	// Account, User, PublicKeyFP: snowflake (spec 032) - a key-pair login's account identifier, user and the
	// public key's fingerprint (SHA256:..., as DESC USER shows it); Client holds the private key (no client id).
	Account     string `yaml:"account"`
	User        string `yaml:"user"`
	PublicKeyFP string `yaml:"public_key_fp"`
	// Destinations: azure, gcp, aws_rds, aws_sts - where its credentials may go: a rule's scope within these
	// (mssql://sql.corp.example, postgres://db.example:5432, s3://lake).
	Destinations []string `yaml:"destinations"`
}

// ownScopes are scopes the service's own identity never mints for a rule: they open its KEK or its secrets.
var ownScopes = []string{"https://vault.azure.net/.default", "https://managedhsm.azure.net/.default",
	"https://www.googleapis.com/auth/cloud-platform", "https://www.googleapis.com/auth/cloudkms"}

// IdentityKinds are the kinds of dynamic.identities.
var IdentityKinds = []string{"azure", "gcp", "aws_rds", "aws_sts", "jwt", "snowflake"}

// snowflakeFP is a public key's fingerprint as Snowflake shows it: SHA256: and the digest, base64.
var snowflakeFP = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}=$`)

// CORS: the web pages that call the service - tresor in DuckDB-wasm (spec 022). The console's hosts are
// ui.allowed_origins; neither implies the other.
type CORS struct {
	// AllowedOrigins: CORS on discovery and /v1 for these origins.
	AllowedOrigins []string `yaml:"allowed_origins"`
}

func (c CORS) validate() error {
	for _, o := range c.AllowedOrigins {
		if !IsOrigin(o) {
			return fmt.Errorf("cors.allowed_origins: %q is not an origin - https://host[:port] (http only to this "+
				"machine), no path, no wildcard", o)
		}
	}
	return nil
}

// On says whether the console is served.
func (u UI) On() bool { return u.Enabled == nil || *u.Enabled }

var uiEnvironment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,31}$`)

func (u UI) validate() error {
	if u.Environment != "" && !uiEnvironment.MatchString(u.Environment) {
		return errors.New("ui.environment: a short label - letters, digits, space . _ -, 32 at most")
	}
	for _, list := range []struct {
		name    string
		origins []string
	}{{"ui.allowed_origins", u.AllowedOrigins}, {"ui.frame_ancestors", u.FrameAncestors}, {"ui.connect_src", u.ConnectSrc}} {
		for _, o := range list.origins {
			if !IsOrigin(o) {
				return fmt.Errorf("%s: %q is not an origin - https://host[:port] (http only to this machine), "+
					"no path", list.name, o)
			}
		}
	}
	return nil
}

// originHost is a host as a browser writes it in an Origin: a lower-case DNS name, no wildcard (or an IP address).
var originHost = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// IsOrigin says whether o is a web origin exactly as a browser sends it - scheme://host[:port], the default
// port left out, nothing else (it lands in a CSP and in CORS: nothing may ride along) - https, or http to this
// machine.
func IsOrigin(o string) bool {
	u, err := url.Parse(o)
	if err != nil || u.Scheme+"://"+u.Host != o || (!originHost.MatchString(u.Hostname()) && net.ParseIP(u.Hostname()) == nil) {
		return false
	}
	if port := u.Port(); port != "" || strings.HasSuffix(u.Host, ":") {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port ||
			(u.Scheme == "https" && n == 443) || (u.Scheme == "http" && n == 80) {
			return false
		}
	}
	return u.Scheme == "https" || (u.Scheme == "http" && IsLoopback(u.Hostname()))
}

// Telemetry: OpenTelemetry takes its standard environment (OTEL_*); only what the service decides is here.
type Telemetry struct {
	// Traces: spans under tresor's trace (the default); false leaves the audit's trace_id only.
	Traces *bool `yaml:"traces"`
}

// TracesOn says whether spans are made: on unless set false.
func (t Telemetry) TracesOn() bool { return t.Traces == nil || *t.Traces }

// StateKinds are the stores this build knows.
// k8sPrefix is how a Kubernetes Secret's name may start.
var k8sPrefix = regexp.MustCompile(`^[a-z0-9][-a-z0-9.]*$`)

var StateKinds = []string{"memory", "sqlite", "postgres", "sqlserver", "kubernetes"}

// dnsLabel is a Kubernetes namespace's name.
var dnsLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// Keys is the KEK the params are sealed under (spec 002): local, a 32-byte key from the environment or a
// file; or azurekeyvault, a key in Key Vault or Managed HSM.
type Keys struct {
	Kind    string `yaml:"kind"`
	KeyEnv  string `yaml:"key_env"`
	KeyFile string `yaml:"key_file"`
	// Key is the azurekeyvault key's URL, https://<vault>/keys/<name>, with no version; or the vault KEK's
	// Transit key name.
	Key string `yaml:"key"`
	// Mount is the vault KEK's Transit mount (default transit).
	Mount string `yaml:"mount"`
	// MacKey is the awskms KEK's HMAC key (spec 012): its root, for an encryption key does not MAC.
	MacKey string `yaml:"mac_key"`
	// DataKeyMaxAge: a data key older than this is replaced for new values (default 30 days).
	DataKeyMaxAge time.Duration `yaml:"data_key_max_age"`
	// CacheTTL: how long an unwrapped data key stays in memory (default 5 minutes).
	CacheTTL time.Duration `yaml:"cache_ttl"`
	// Previous are KEKs data keys may still be wrapped under (spec 011): read only - they unwrap, never wrap.
	// A move to another KEK lists the old one here until `tresor-server rewrap` has moved every data key.
	Previous []KEK `yaml:"previous"`
}

// KEK is one key-encryption key: the current one's settings in Keys, a previous one's in Keys.Previous.
type KEK struct {
	Kind    string `yaml:"kind"`
	KeyEnv  string `yaml:"key_env"`
	KeyFile string `yaml:"key_file"`
	Key     string `yaml:"key"`
	Mount   string `yaml:"mount"`
	MacKey  string `yaml:"mac_key"`
}

// Current is the current KEK's settings.
func (k Keys) Current() KEK {
	return KEK{Kind: k.Kind, KeyEnv: k.KeyEnv, KeyFile: k.KeyFile, Key: k.Key, Mount: k.Mount, MacKey: k.MacKey}
}

// Kinds are the kinds of the current KEK and the previous ones, each once.
func (k Keys) Kinds() []string {
	out := []string{}
	for _, kek := range append([]KEK{k.Current()}, k.Previous...) {
		if kek.Kind != "" && !slices.Contains(out, kek.Kind) {
			out = append(out, kek.Kind)
		}
	}
	return out
}

// KeyKinds are the KEKs this build knows.
var KeyKinds = []string{"local", "azurekeyvault", "vault", "awskms", "gcpkms"}

// Vault is OpenBao or HashiCorp Vault (spec 007): where it is, and how the service logs in with no static
// secret.
type Vault struct {
	Address   string    `yaml:"address"`
	Namespace string    `yaml:"namespace"`
	CAFile    string    `yaml:"ca_file"`
	Auth      VaultAuth `yaml:"auth"`
}

// VaultAuth: kubernetes (the pod's ServiceAccount token, or JWTFile), jwt (JWTFile: a projected token), or
// token_file (a token a Vault Agent writes).
type VaultAuth struct {
	Method    string `yaml:"method"`
	Mount     string `yaml:"mount"`
	Role      string `yaml:"role"`
	JWTFile   string `yaml:"jwt_file"`
	TokenFile string `yaml:"token_file"`
}

// used: a Vault is configured.
func (v Vault) used() bool { return v.Address != "" }

func (v Vault) validate() error {
	if !v.used() {
		if v.Namespace != "" || v.CAFile != "" || v.Auth != (VaultAuth{}) {
			return errors.New("vault: address is required")
		}
		return nil
	}
	switch v.Auth.Method {
	case "kubernetes", "jwt":
		if v.Auth.Role == "" || v.Auth.TokenFile != "" {
			return fmt.Errorf("vault.auth: %s logs in with a role (and jwt_file), no token_file", v.Auth.Method)
		}
		if v.Auth.Method == "jwt" && v.Auth.JWTFile == "" {
			return errors.New("vault.auth: jwt logs in with jwt_file (a projected ServiceAccount token)")
		}
	case "token_file":
		if v.Auth.TokenFile == "" || v.Auth.Role != "" || v.Auth.JWTFile != "" || v.Auth.Mount != "" {
			return errors.New("vault.auth: token_file reads token_file, and nothing else")
		}
	default:
		return errors.New("vault.auth.method is kubernetes, jwt or token_file")
	}
	return nil
}

// Material is where references (ref+...) may read (spec 002).
type Material struct {
	AzKV  AzKV       `yaml:"azkv"`
	K8s   K8s        `yaml:"k8s"`
	Vault VaultAllow `yaml:"vault"`
	AWS   AWSAllow   `yaml:"aws"`
	GCP   GCPAllow   `yaml:"gcp"`
	// Sources are named sources (spec 008): more instances of a kind, ref+<name>://, each with its own
	// connection and allowlist.
	Sources []NamedSource `yaml:"sources"`
}

// NamedSource is one named source (spec 008): its name is the references' scheme.
type NamedSource struct {
	Name string `yaml:"name"`
	Kind string `yaml:"kind"` // vault | azkv | aws | gcp
	// Vault (kind vault) and Azure (kind azkv) are the source's own connection; unset, the top-level one.
	Vault     *Vault        `yaml:"vault"`
	Azure     *Azure        `yaml:"azure"`
	AWS       *AWS          `yaml:"aws"` // kind aws: its region, a role in another account
	Allow     []SourceAllow `yaml:"allow"`
	CacheTTL  time.Duration `yaml:"cache_ttl"`
	DNSSuffix string        `yaml:"dns_suffix"` // azkv
}

// SourceAllow is one place a named source may read: a KV v2 mount (vault) or a Key Vault (azkv), and the
// prefixes there.
type SourceAllow struct {
	Mount    string   `yaml:"mount"`
	Vault    string   `yaml:"vault"`
	Project  string   `yaml:"project"` // gcp
	Prefixes []string `yaml:"prefixes"`
	Keys     []string `yaml:"keys"` // azkv: the keys an unwrap may use (spec 039)
	// SignKeys: azkv, aws, gcp - the keys sign secrets may reference (spec 046), in the kind's syntax.
	SignKeys []string `yaml:"sign_keys"`
}

// NamedSourceKinds are the kinds a named source may be: k8s is not one (another cluster would need a kubeconfig
// with credentials).
var NamedSourceKinds = []string{"vault", "azkv", "aws", "gcp"}

// ReservedSourceNames are the kinds' own names, now and to come: never a named source's, so a reference or a
// password written to a kind's source never moves to another (spec 008).
// "key" is the key record's (spec 039: mint+unwrap://key/<name>).
var ReservedSourceNames = []string{"azkv", "k8s", "vault", "aws", "gcp", "key"}

// signReservedSchemes are sign's own (specs 045, 046: mint+sign://generate, mint+sign://transit/<mount>/<key>): a
// named source of either name holds no sign_keys (a 0.11.0 source of that name keeps working for references).
var signReservedSchemes = []string{"generate", "transit"}

// Source is a source with its connection resolved: a built-in section's (its name is its kind) or a named
// one's, with the top-level vault: or azure: when it has none of its own.
type Source struct {
	Name, Kind string
	Named      bool
	// OwnConnection: a named source's own vault: or azure: block; false, the top-level one's
	OwnConnection bool
	Vault         Vault      // kind vault: the connection
	Azure         Azure      // kind azkv: the identity
	AWS           AWS        // kind aws: the identity and the region
	AWSAllow      AWSAllow   // kind aws: the allowlist, the cache
	GCPAllow      GCPAllow   // kind gcp: the allowlist, the cache (the service's GCP identity)
	VaultAllow    VaultAllow // kind vault: the allowlist, the cache
	AzKV          AzKV       // kind azkv: the allowlist, the cache, the cloud
	K8s           K8s        // kind k8s
}

// Source is the source references of a scheme read from (configured or not: state.password_ref reads outside
// every allowlist); false for a name no source has.
func (c *Config) Source(scheme string) (Source, bool) {
	for _, n := range c.Material.Sources {
		if n.Name != scheme {
			continue
		}
		s := Source{Name: n.Name, Kind: n.Kind, Named: true, Vault: c.Vault, Azure: c.Azure, AWS: c.AWS}
		if n.AWS != nil {
			s.AWS, s.OwnConnection = *n.AWS, true
		}
		if n.Vault != nil {
			s.Vault, s.OwnConnection = *n.Vault, true
		}
		if n.Azure != nil {
			s.Azure, s.OwnConnection = *n.Azure, true
		}
		for _, a := range n.Allow {
			switch n.Kind {
			case "vault":
				s.VaultAllow.Allow = append(s.VaultAllow.Allow, VaultMount{Mount: a.Mount, Prefixes: a.Prefixes})
			case "azkv":
				s.AzKV.Allow = append(s.AzKV.Allow, AzKVAllow{Vault: a.Vault, Prefixes: a.Prefixes, Keys: a.Keys, SignKeys: a.SignKeys})
			case "aws":
				s.AWSAllow.Allow = append(s.AWSAllow.Allow, AWSPrefixes{Prefixes: a.Prefixes, SignKeys: a.SignKeys})
			case "gcp":
				s.GCPAllow.Allow = append(s.GCPAllow.Allow, GCPProject{Project: a.Project, Prefixes: a.Prefixes, SignKeys: a.SignKeys})
			}
		}
		s.VaultAllow.CacheTTL, s.AzKV.CacheTTL, s.AzKV.DNSSuffix, s.AWSAllow.CacheTTL, s.GCPAllow.CacheTTL = n.CacheTTL, n.CacheTTL, n.DNSSuffix, n.CacheTTL, n.CacheTTL
		return s, true
	}
	switch scheme {
	case "vault":
		return Source{Name: scheme, Kind: scheme, Vault: c.Vault, VaultAllow: c.Material.Vault}, true
	case "azkv":
		return Source{Name: scheme, Kind: scheme, Azure: c.Azure, AzKV: c.Material.AzKV}, true
	case "k8s":
		return Source{Name: scheme, Kind: scheme, K8s: c.Material.K8s}, true
	case "aws":
		return Source{Name: scheme, Kind: scheme, AWS: c.AWS, AWSAllow: c.Material.AWS}, true
	case "gcp":
		return Source{Name: scheme, Kind: scheme, GCPAllow: c.Material.GCP}, true
	}
	return Source{}, false
}

// Sources are the sources references may read from: the built-in sections with an allowlist, then the named.
func (c *Config) Sources() []Source {
	var out []Source
	for _, kind := range []string{"azkv", "k8s", "vault", "aws", "gcp"} {
		if s, _ := c.Source(kind); !s.Named && s.allows() {
			out = append(out, s)
		}
	}
	for _, n := range c.Material.Sources {
		s, _ := c.Source(n.Name)
		out = append(out, s)
	}
	return out
}

// allows: the source has an allowlist.
func (s Source) allows() bool {
	return len(s.VaultAllow.Allow) > 0 || len(s.AzKV.Allow) > 0 || len(s.K8s.Allow) > 0 || len(s.AWSAllow.Allow) > 0 || len(s.GCPAllow.Allow) > 0
}

// VaultAllow lets ref+vault://<mount>/<path>#<field> read KV v2 secrets (spec 007): only in the mounts and under
// the path prefixes listed, with the service's Vault login.
type VaultAllow struct {
	Allow []VaultMount `yaml:"allow"`
	// CacheTTL keeps a value read for this long (default 0: read at every fetch), at most 5 minutes.
	CacheTTL time.Duration `yaml:"cache_ttl"`
}

// VaultMount is one KV v2 mount, and the prefixes its secrets' paths must start with (none: all).
type VaultMount struct {
	Mount    string   `yaml:"mount"`
	Prefixes []string `yaml:"prefixes"`
}

// AWSAllow lets ref+aws://<secret>[#<field>] read Secrets Manager secrets (spec 012): only names starting with a
// listed prefix (an entry with none: every secret), in the source's region and account, with the service's AWS
// identity.
type AWSAllow struct {
	Allow []AWSPrefixes `yaml:"allow"`
	// CacheTTL keeps a value read for this long (default 0: read at every fetch), at most 5 minutes.
	CacheTTL time.Duration `yaml:"cache_ttl"`
}

// AWSPrefixes is one entry: the prefixes secrets' names must start with (none: all), and the KMS keys whose names
// start with SignKeys - a key id, alias/<name>, or an ARN's start - that sign secrets may reference (spec 046). An
// entry of sign_keys only admits keys only.
type AWSPrefixes struct {
	Prefixes []string `yaml:"prefixes"`
	SignKeys []string `yaml:"sign_keys"`
}

// Prefixes are the allowlist's prefixes, and whether an entry admits every secret.
func (a AWSAllow) Prefixes() (prefixes []string, all bool) {
	for _, e := range a.Allow {
		if len(e.Prefixes) == 0 && len(e.SignKeys) == 0 {
			all = true
		}
		prefixes = append(prefixes, e.Prefixes...)
	}
	return prefixes, all
}

// SignKeyPrefixes are the KMS keys the allowlist admits for sign (spec 046).
func (a AWSAllow) SignKeyPrefixes() []string {
	var out []string
	for _, e := range a.Allow {
		out = append(out, e.SignKeys...)
	}
	return out
}

// validate checks a Secrets Manager allowlist; where names it in errors.
func (a AWSAllow) validate(where string) error {
	if len(a.Allow) == 0 {
		return fmt.Errorf("%s: allow lists the secrets' name prefixes references may read - none, no references", where)
	}
	for i, e := range a.Allow {
		for _, p := range e.Prefixes {
			if p == "" || strings.HasPrefix(p, "arn:") {
				return fmt.Errorf("%s.allow[%d].prefixes: a secret name's start (duckdb/), not an ARN", where, i)
			}
		}
		for _, k := range e.SignKeys {
			if k == "" || strings.Contains(k, "..") || (!strings.HasPrefix(k, "arn:aws") && !strings.HasPrefix(k, "alias/") && strings.Contains(k, "/")) {
				return fmt.Errorf("%s.allow[%d].sign_keys: a KMS key's start - its id, alias/<name>, or an ARN's", where, i)
			}
		}
	}
	if a.CacheTTL < 0 || a.CacheTTL > 5*time.Minute {
		return fmt.Errorf("%s.cache_ttl is 0 to 5m: the longest a value may be read stale", where)
	}
	return nil
}

// GCPAllow lets ref+gcp://<project>/<secret> read Secret Manager secrets (spec 012): only in the projects and under
// the name prefixes listed, with the service's GCP identity.
type GCPAllow struct {
	Allow []GCPProject `yaml:"allow"`
	// CacheTTL keeps a value read for this long (default 0: read at every fetch), at most 5 minutes.
	CacheTTL time.Duration `yaml:"cache_ttl"`
}

// GCPProject is one project (its id or number), and the prefixes its secrets' names must start with (none: all) -
// and the Cloud KMS keys whose <location>/<keyring>/<key> starts with SignKeys that sign secrets may reference (spec
// 046). An entry of sign_keys only admits keys only.
type GCPProject struct {
	Project  string   `yaml:"project"`
	Prefixes []string `yaml:"prefixes"`
	SignKeys []string `yaml:"sign_keys"`
}

// validate checks a Secret Manager allowlist; where names it in errors.
func (g GCPAllow) validate(where string) error {
	if len(g.Allow) == 0 {
		return fmt.Errorf("%s: allow lists the projects references may read - none, no references", where)
	}
	for i, a := range g.Allow {
		if !gcpProject.MatchString(a.Project) {
			return fmt.Errorf("%s.allow[%d].project: a GCP project's id (not its number)", where, i)
		}
		for _, p := range a.Prefixes {
			if !gcpSecretPrefix.MatchString(p) {
				return fmt.Errorf("%s.allow[%d].prefixes: a secret name's start (letters, digits, _ or -)", where, i)
			}
		}
		for _, k := range a.SignKeys {
			if k == "" || strings.Contains(k, "..") || strings.HasPrefix(k, "/") || strings.Count(k, "/") > 2 {
				return fmt.Errorf("%s.allow[%d].sign_keys: the start of a Cloud KMS key's <location>/<keyring>/<key>", where, i)
			}
		}
	}
	if g.CacheTTL < 0 || g.CacheTTL > 5*time.Minute {
		return fmt.Errorf("%s.cache_ttl is 0 to 5m: the longest a value may be read stale", where)
	}
	return nil
}

// K8s lets ref+k8s://<namespace>/<secret>/<key> read Kubernetes Secrets (spec 003): only in the namespaces and
// under the name prefixes listed, with the service's ServiceAccount.
type K8s struct {
	Allow []K8sAllow `yaml:"allow"`
}

// K8sAllow is one namespace, and the prefixes its Secrets' names must start with (none: all).
type K8sAllow struct {
	Namespace string   `yaml:"namespace"`
	Prefixes  []string `yaml:"prefixes"`
}

// AzKV lets ref+azkv://<vault>/<secret> read Key Vault secrets: only in the vaults and under the name prefixes
// listed, with the service's identity (Key Vault Secrets User).
type AzKV struct {
	Allow []AzKVAllow `yaml:"allow"`
	// CacheTTL keeps a value read for this long (default 0: read at every fetch).
	CacheTTL time.Duration `yaml:"cache_ttl"`
	// DNSSuffix is another cloud's (default .vault.azure.net).
	DNSSuffix string `yaml:"dns_suffix"`
}

// AzKVAllow is one vault, and the prefixes its secrets' names must start with (none: all) - and those of the keys
// an unwrap may use (spec 039: mint+unwrap://azkv/<vault>/<key>; none: no key - reading a vault's secrets never
// implies decrypting with its keys).
type AzKVAllow struct {
	Vault    string   `yaml:"vault"`
	Prefixes []string `yaml:"prefixes"`
	Keys     []string `yaml:"keys"`
	// SignKeys are the keys' name starts sign secrets may reference (spec 046) - apart from unwrap's keys, so a
	// 0.11.0 setting keeps its meaning. An entry of sign_keys only admits no secret.
	SignKeys []string `yaml:"sign_keys"`
}

// azkvKeyPrefix is the start of a Key Vault key's name: letters, digits and dashes
var azkvKeyPrefix = regexp.MustCompile(`^[0-9A-Za-z-]{1,127}$`)

// ServiceKMSKeys are the service's own keys in AWS KMS and Cloud KMS - its KEK and MAC key, the keys it signs its
// client assertions with (client_auth: awskms, gcpkms) - which no sign reference may name (spec 046): a secret
// signing with an assertion key would speak for the service to its identity provider.
func (c *Config) ServiceKMSKeys() (aws, gcp []string) {
	add := func(kind, key string) {
		switch {
		case key == "":
		case kind == "awskms":
			aws = append(aws, key)
		case kind == "gcpkms":
			gcp = append(gcp, key)
		}
	}
	for _, k := range append([]KEK{c.Keys.Current()}, c.Keys.Previous...) {
		add(k.Kind, k.Key)
		add(k.Kind, k.MacKey)
	}
	var clients []*ExchangeClient
	for _, is := range c.Issuers {
		clients = append(clients, is.exchangeClients()...)
	}
	for _, id := range c.Dynamic.Identities {
		clients = append(clients, id.Client)
	}
	for _, ex := range clients {
		if ex != nil {
			add(ex.ClientAuth, ex.Key)
		}
	}
	return aws, gcp
}

// ServiceKeys are the service's own keys in Key Vault - its KEKs (current and previous) and the keys it signs its
// client assertions with - as key URLs: never a key an unwrap or a sign may use (specs 039, 046).
func (c *Config) ServiceKeys() []string {
	var out []string
	for _, k := range append([]KEK{c.Keys.Current()}, c.Keys.Previous...) {
		if k.Kind == "azurekeyvault" && k.Key != "" {
			out = append(out, k.Key)
		}
	}
	var clients []*ExchangeClient
	for _, is := range c.Issuers {
		clients = append(clients, is.exchangeClients()...)
	}
	for _, id := range c.Dynamic.Identities {
		clients = append(clients, id.Client)
	}
	for _, ex := range clients {
		if ex != nil && ex.ClientAuth == "keyvault" && ex.Key != "" {
			out = append(out, ex.Key)
		}
	}
	return out
}

var (
	azkvVault = regexp.MustCompile(`^[0-9A-Za-z-]{3,24}$`)
	dnsSuffix = regexp.MustCompile(`^(\.[a-z0-9-]+)+$`)
)

// Azure is the service's identity on Azure (specs 002, 003): managed (a managed identity; ClientID names a
// user-assigned one), workload (AKS workload identity; ClientID overrides the webhook's) or default
// (DefaultAzureCredential: the az CLI for development).
type Azure struct {
	Identity string `yaml:"identity"`
	ClientID string `yaml:"client_id"`
	// TenantID is another tenant's (workload, in a named source: spec 008); the webhook's otherwise.
	TenantID string `yaml:"tenant_id"`
}

// AWS is the service's identity on AWS (spec 012): the SDK's default chain (EKS Pod Identity, IRSA, an
// instance's or a task's role) in Region; never a static key unless StaticCredentials allows it (tests).
type AWS struct {
	Region string `yaml:"region"`
	// EndpointURL replaces every AWS API's endpoint (LocalStack, a VPC endpoint).
	EndpointURL string `yaml:"endpoint_url"`
	// StaticCredentials: allow takes keys from the environment (AWS_ACCESS_KEY_ID): development and tests only.
	StaticCredentials string `yaml:"static_credentials"`
	// RoleARN is a role assumed with the service's identity: another account (a named source's).
	RoleARN string `yaml:"role_arn"`
}

var (
	awsRegion = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d$`)
	kmsKeyARN = regexp.MustCompile(`^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key/[A-Za-z0-9-]+$`)
	iamRole   = regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$`)
)

// GCP is the service's identity on GCP (spec 012): Application Default Credentials - GKE Workload Identity, a VM's
// service account, workload identity federation; never a key file or a person's login unless StaticCredentials
// allows it (tests).
type GCP struct {
	StaticCredentials string `yaml:"static_credentials"`
}

var (
	gcpCryptoKey    = regexp.MustCompile(`^projects/[a-z][a-z0-9-]{4,28}[a-z0-9]/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]{1,63}/cryptoKeys/[A-Za-z0-9_-]{1,63}$`)
	gcpKeyVersion   = regexp.MustCompile(`^(projects/[a-z][a-z0-9-]{4,28}[a-z0-9]/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]{1,63}/cryptoKeys/[A-Za-z0-9_-]{1,63})/cryptoKeyVersions/[1-9][0-9]*$`)
	gcpSecretPrefix = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`)
	gcpProject      = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`) // an id, never a number (see gcpsm)
)

// kmsRegion is the region a KMS key's ARN names.
func kmsRegion(arn string) string {
	parts := strings.Split(arn, ":")
	if len(parts) < 4 {
		return ""
	}
	return parts[3]
}

// validate checks an AWS identity; where names it in errors.
func (a AWS) validate(where string) error {
	if !awsRegion.MatchString(a.Region) {
		return fmt.Errorf("%s.region is an AWS region (eu-central-1)", where)
	}
	if a.EndpointURL != "" {
		u, err := url.Parse(a.EndpointURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" ||
			(u.Path != "" && u.Path != "/") {
			return fmt.Errorf("%s.endpoint_url is an http(s) URL with no path", where)
		}
	}
	if a.StaticCredentials != "" && a.StaticCredentials != "allow" {
		return fmt.Errorf("%s.static_credentials is allow, or unset", where)
	}
	if a.RoleARN != "" && !iamRole.MatchString(a.RoleARN) {
		return fmt.Errorf("%s.role_arn is an IAM role's ARN", where)
	}
	return nil
}

// validate checks an identity; where names it in errors.
func (a Azure) validate(where string, tenant bool) error {
	if a.Identity != "managed" && a.Identity != "workload" && a.Identity != "default" {
		return fmt.Errorf("%s.identity is managed, workload or default", where)
	}
	if a.ClientID != "" && a.Identity != "managed" && a.Identity != "workload" {
		return fmt.Errorf("%s.client_id names a user-assigned managed identity (managed) or the federated one (workload)", where)
	}
	if a.TenantID != "" && (!tenant || a.Identity != "workload") {
		return fmt.Errorf("%s.tenant_id is a named source's, with identity workload", where)
	}
	return nil
}

// Issuer is one identity provider the server accepts tokens from.
type Issuer struct {
	Issuer       string   `yaml:"issuer"`
	Audience     string   `yaml:"audience"`
	ClientID     string   `yaml:"client_id"`
	Scopes       []string `yaml:"scopes"`
	HumanFlows   []string `yaml:"human_flows"`
	ServiceFlows []string `yaml:"service_flows"`
	// AudienceParameter asks clients to send `audience=<audience>` on the IdP's requests: an IdP that picks a
	// token's audience from that parameter rather than its configuration (Auth0; tresor specs/013).
	AudienceParameter bool   `yaml:"audience_parameter"`
	RolesClaim        string `yaml:"roles_claim"`
	// IgnoreRoles: roles of the roles claim never taken as principals - glob patterns (spec 030): an IdP's own,
	// Keycloak's offline_access, uma_authorization, default-roles-*.
	IgnoreRoles []string `yaml:"ignore_roles"`
	// RoleRules give roles by the token's subject (spec 038): a workload whose IdP carries no roles - SPIRE's
	// JWT-SVIDs, spiffe://corp/query/node/* - gets them from the operator's configuration, never a caller's.
	RoleRules   []RoleRule `yaml:"role_rules"`
	GroupsClaim string     `yaml:"groups_claim"`
	Algorithms  []string   `yaml:"algorithms"`
	// Service says how this issuer's client-credentials tokens are told apart from people's. Without
	// it every caller of the issuer is a person: no claim is a service marker by convention (RFC 9068
	// puts client_id into every access token, a person's included).
	Service *ServiceRule `yaml:"service"`
	// Exchange is the service's own confidential client at this issuer (specs/010): with it the service
	// mints `token_exchange` secrets - a token for the caller - by RFC 8693 token exchange.
	Exchange *ExchangeClient `yaml:"exchange"`
	// Sessions is a second audience, taken only as a delegation's subject token (spec 050).
	Sessions *Sessions `yaml:"sessions"`
	// CAFile: PEM certificates trusted for this issuer's discovery and keys, besides the system's (spec 026) -
	// a cluster's own CA for its ServiceAccount issuer.
	CAFile string `yaml:"ca_file"`
	// DiscoveryTokenFile: a bearer token sent to read this issuer's discovery and keys, read at each request
	// (spec 026) - the service's projected ServiceAccount token, for a Kubernetes API server that serves its
	// issuer's discovery to authenticated accounts only.
	DiscoveryTokenFile string `yaml:"discovery_token_file"`
}

// Sessions: tokens people present to the servers that act for them (the nodes' API), which such a server brings as
// they are (spec 050). With an IdP whose exchange takes a token only from the application it was issued for (Entra's
// On-Behalf-Of), what a grant made from one mints is exchanged by that application's client: Exchange, never the
// issuer's own. Without it nothing is minted under such a grant.
type Sessions struct {
	Audience string          `yaml:"audience"`
	Exchange *ExchangeClient `yaml:"exchange"`
}

// exchangeClients are the service's clients at the issuer: its own, and the sessions audience's.
func (is *Issuer) exchangeClients() []*ExchangeClient {
	out := []*ExchangeClient{is.Exchange}
	if is.Sessions != nil {
		out = append(out, is.Sessions.Exchange)
	}
	return out
}

// SameAudience compares two audiences with one trailing '/' ignored on each: Entra answers https://storage.azure.com
// for https://storage.azure.com/ (spec 050). For what is minted only - a caller's token is checked exactly.
func SameAudience(a, b string) bool {
	return strings.TrimSuffix(a, "/") == strings.TrimSuffix(b, "/")
}

// OwnAudience says whether an audience is an issuer's: a token for it is a login to this service. Nothing is ever
// minted for one.
func (c *Config) OwnAudience(audience string) bool {
	return slices.ContainsFunc(c.Issuers, func(is Issuer) bool { return SameAudience(audience, is.Audience) })
}

// SessionsAudience says whether an audience is an issuer's sessions audience (spec 050): a token for it is minted for
// who reads directly, never under a delegation grant (spec 052).
func (c *Config) SessionsAudience(audience string) bool {
	return slices.ContainsFunc(c.Issuers, func(is Issuer) bool {
		return is.Sessions != nil && SameAudience(audience, is.Sessions.Audience)
	})
}

// ExchangeClient names the service's client at an issuer; its secret comes from the environment, never
// from the file.
type ExchangeClient struct {
	ClientID        string `yaml:"client_id"`
	ClientSecretEnv string `yaml:"client_secret_env"`
	ClientSecret    string `yaml:"-"` // read from ClientSecretEnv at load
	// ClientAuth is how the service logs in (spec 006): secret (the default), azure (its Azure identity's token,
	// for Entra's federated credential), file (AssertionFile: a projected ServiceAccount token), keyvault
	// (a JWT signed with Key in Key Vault), key_file (a JWT signed with KeyFile: ZITADEL's, or a PEM key).
	ClientAuth    string `yaml:"client_auth"`
	AssertionFile string `yaml:"assertion_file"`
	Key           string `yaml:"key"`
	KeyFile       string `yaml:"key_file"`
	KID           string `yaml:"kid"`
	// X5T is the certificate's thumbprint in the JWT's header, for an IdP that knows a key by it (Entra).
	X5T string `yaml:"x5t"`
	// AssertionAudience is a signed JWT's aud: issuer (the default; ZITADEL, Keycloak) or token_endpoint (Entra).
	AssertionAudience string `yaml:"assertion_audience"`
	// OmitClientID leaves client_id out of the token request (a client assertion names the client): Keycloak's
	// federated client authentication refuses a client_id that is not the assertion's sub.
	OmitClientID bool `yaml:"omit_client_id"`
	// Grant is the exchange's grant: token_exchange (RFC 8693; the default) or on_behalf_of (Entra; spec 013).
	Grant string `yaml:"grant"`
}

// ClientAuthKinds are the ways the service logs in at a token endpoint.
var ClientAuthKinds = []string{"secret", "azure", "file", "keyvault", "key_file", "vault", "awskms", "gcpkms"}

// RoleRule: a subject matching Subject (path.Match: * within one segment of a spiffe:// path) holds Roles.
type RoleRule struct {
	Subject string   `yaml:"subject"`
	Roles   []string `yaml:"roles"`
}

// ServiceRule marks a token as a service's: Claim is present (and equals Equals, when set); the
// client's name is ClientClaim (default azp).
type ServiceRule struct {
	Claim       string `yaml:"claim"`
	Equals      string `yaml:"equals"`
	ClientClaim string `yaml:"client_claim"`
}

// Policy is the service-level part of the permissions (specs/009): the admins, who alone manage secrets
// and grant their use, and the servers allowed to act for users.
type Policy struct {
	// Admins manage secrets: every secret, or (spec 042) the secrets of some types only
	Admins []Admin `yaml:"admins"`
	// Actors are the servers allowed to act for users (delegation grants). Under a grant `use` is the user's
	// own (tresor specs/059, spec 043), passed on only by a server whose rule lists `use`; a management verb
	// listed here passes through the server only for a user who is an admin themselves - administration through a
	// server acting for users (specs/009).
	Actors []ActorRule `yaml:"actors"`
	// Create is gone (specs/009): kept only to refuse a config that still has it, with a word on why
	Create any `yaml:"create"`
}

// Admin is one of policy.admins: a principal, written as a text (an administrator of every secret, from any issuer)
// or as a mapping. A mapping pins the principal to its issuer, and with Types (spec 042) makes it an administrator
// of the secrets of those types only: it creates, replaces, annotates and drops them - plain material only - and
// grants nothing; `use` on them comes from grants and the use-by-type rules, which administrators of every secret
// set. No console, no variables, no central revocation.
type Admin struct {
	Principal string `yaml:"principal"`
	// Issuer pins the principal to the issuer whose token carries it; required in a mapping, but for a subject:,
	// which names its issuer
	Issuer string `yaml:"issuer"`
	// Types are secret types, in lower case as clients send them; none: every secret
	Types []string `yaml:"types"`
}

// Scoped says whether the administrator is of some types only (spec 042).
func (a Admin) Scoped() bool { return a.Types != nil }

// UnmarshalYAML reads a text (the principal) or a mapping of principal, issuer and types - no other key.
func (a *Admin) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		var p string
		if err := n.Decode(&p); err != nil {
			return err
		}
		*a = Admin{Principal: p}
		return nil
	}
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: an administrator is a principal, or {principal, issuer, types}", n.Line)
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Value != "principal" && k.Value != "issuer" && k.Value != "types" {
			return fmt.Errorf("line %d: field %s not found in type config.Admin", k.Line, k.Value)
		}
		if k.Value == "types" && v.Tag == "!!null" {
			// null is no list: never read as "no types", which is every secret
			return fmt.Errorf("line %d: %s", v.Line, errNullTypes)
		}
	}
	type plain Admin
	var out plain
	if err := n.Decode(&out); err != nil {
		return err
	}
	*a = Admin(out)
	return nil
}

// MarshalJSON writes an administrator as it was given: a principal alone as a text, otherwise a mapping (the
// console's service view).
func (a Admin) MarshalJSON() ([]byte, error) {
	if a.Issuer == "" && a.Types == nil {
		return json.Marshal(a.Principal)
	}
	out := map[string]any{"principal": a.Principal}
	if a.Issuer != "" {
		out["issuer"] = a.Issuer
	}
	if a.Types != nil {
		out["types"] = a.Types
	}
	return json.Marshal(out)
}

// errNullTypes: a mapping's types present but null (`types:`, `types: ~`) - never read as no types, which would
// make the entry an administrator of every secret.
const errNullTypes = "types is null: list the types, or leave the key out for an administrator of every secret"

// adminHook decodes what stands where an administrator belongs, past viper (a TRESOR_POLICY__ADMINS list, read as
// YAML; the file's, checked as written already): a text is the principal; a mapping takes principal, issuer and
// types as written - no other key, types a list of texts, never null.
func adminHook(_, to reflect.Type, data any) (any, error) {
	if to != reflect.TypeOf(Admin{}) {
		return data, nil
	}
	var m map[string]any
	switch v := data.(type) {
	case string:
		return Admin{Principal: v}, nil
	case map[string]any:
		m = v
	case map[any]any:
		m = make(map[string]any, len(v))
		for k, e := range v {
			key, ok := k.(string)
			if !ok {
				return nil, errors.New("an administrator's key is not a text")
			}
			m[key] = e
		}
	default:
		return data, nil
	}
	var a Admin
	for k, v := range m {
		switch k {
		case "principal", "issuer":
			text, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("an administrator's %s is not a text", k)
			}
			if k == "principal" {
				a.Principal = text
			} else {
				a.Issuer = text
			}
		case "types":
			list, ok := v.([]any)
			if v == nil {
				return nil, errors.New(errNullTypes)
			}
			if !ok {
				return nil, errors.New("an administrator's types is not a list")
			}
			a.Types = make([]string, 0, len(list))
			for _, e := range list {
				text, ok := e.(string)
				if !ok {
					return nil, errors.New("an administrator's type is not a text")
				}
				a.Types = append(a.Types, text)
			}
		default:
			return nil, fmt.Errorf("field %s not found in type config.Admin", k)
		}
	}
	return a, nil
}

// ActorRule lets a service (a client: principal) act for users with the verbs listed: `use` (it passes the user's
// own on, spec 043), and the management verbs and `create` it may pass on for admins. Issuer, when set, pins the
// actor to the issuer its token must come from: a client: name is not issuer-qualified, and a same-named client of
// another configured issuer must not pass for it.
type ActorRule struct {
	Principal string   `yaml:"principal"`
	Issuer    string   `yaml:"issuer"`
	Verbs     []string `yaml:"verbs"`
}

var allowedAlgorithms = map[string]bool{
	"RS256": true, "RS384": true, "RS512": true,
	"PS256": true, "PS384": true, "PS512": true,
	"ES256": true, "ES384": true, "ES512": true, "EdDSA": true,
}

// the per-secret verbs (specs/009): `use`, granted to roles and groups; the rest are the admins'
var knownVerbs = map[string]bool{
	"use": true, "update": true, "delete": true, "annotate": true, "grant": true,
}

// KnownVerb says whether v is one of the protocol's per-secret verbs.
func KnownVerb(v string) bool { return knownVerbs[v] }

func (c *Config) validate() error {
	if c.Listen == "" {
		return errors.New("listen is required")
	}
	if c.Dynamic.Margin < 0 || c.Dynamic.Margin > time.Hour {
		return errors.New("dynamic.margin is 0 to 1h")
	}
	if err := c.validateIdentities(); err != nil {
		return err
	}
	if err := c.Mint.validate(); err != nil {
		return err
	}
	if err := c.validateSign(); err != nil {
		return err
	}
	for _, h := range c.Dynamic.LoginHosts {
		name := strings.TrimPrefix(h, "*.")
		if name == "" || strings.ContainsAny(name, "/:*@ ") || (!strings.Contains(name, ".") && name != "localhost") {
			return fmt.Errorf("dynamic.login_hosts: %q is not a host name (or *.domain)", h)
		}
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return errors.New("listen must be host:port")
	}
	if (c.TLS.Cert == "") != (c.TLS.Key == "") {
		return errors.New("tls needs both cert and key")
	}
	if c.TLS.Offload && c.TLS.Cert != "" {
		return errors.New("tls.offload: TLS ends at the ingress - no cert and key here")
	}
	if c.TLS.Cert == "" && !c.TLS.Offload && !IsLoopback(host) {
		return errors.New("plain http is allowed only on a loopback listen address - configure tls, or tls.offload " +
			"when TLS ends at the platform's ingress")
	}
	u, err := url.Parse(c.PublicURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("public_url must be an absolute http(s) URL")
	}
	if u.Scheme == "http" && !IsLoopback(u.Hostname()) {
		return errors.New("public_url: http only for a loopback host")
	}
	if c.TLS.Offload && u.Scheme != "https" {
		return errors.New("public_url: https with tls.offload - clients reach the service through the ingress's TLS")
	}
	if c.Store != nil {
		return errors.New("store: is the reference server's encrypted file - this service keeps its state as " +
			"state: names it (state: {kind: memory})")
	}
	if c.State.Kind == "" {
		return errors.New("state.kind is required: " + strings.Join(StateKinds, " | "))
	}
	if !slices.Contains(StateKinds, c.State.Kind) {
		return fmt.Errorf("state.kind is none of %s", strings.Join(StateKinds, " | "))
	}
	if c.State.Kind == "sqlite" && c.State.Path == "" {
		return errors.New("state.path is required for sqlite")
	}
	if err := c.State.validateServer(c.Azure.Identity, c.AWS.Region != ""); err != nil {
		return err
	}
	if err := c.validateStateVault(); err != nil {
		return err
	}
	if c.State.MAC != nil && *c.State.MAC && !c.State.SQL() {
		return fmt.Errorf("state.mac is for the SQL stores: %s %s", c.State.Kind,
			map[bool]string{true: "always has one (spec 003)", false: "keeps nothing at rest"}[c.State.Kind == "kubernetes"])
	}
	if c.State.Kind != "kubernetes" && (c.State.Namespace != "" || c.State.Instance != "") {
		return fmt.Errorf("state: namespace and instance are for kubernetes, not %s", c.State.Kind)
	}
	if c.State.Namespace != "" && !dnsLabel.MatchString(c.State.Namespace) {
		return errors.New("state.namespace is a namespace's name (a DNS label)")
	}
	if err := c.Keys.validate(c.State.Kind != "memory"); err != nil {
		return err
	}
	if err := c.Vault.validate(); err != nil {
		return err
	}
	if mv := c.Material.Vault; len(mv.Allow) > 0 || mv.CacheTTL != 0 {
		if err := mv.validate("material.vault", c.Vault.used()); err != nil {
			return err
		}
	}
	if slices.Contains(c.Keys.Kinds(), "vault") && !c.Vault.used() {
		return errors.New("keys: a vault KEK needs vault: (address, auth)")
	}
	if slices.Contains(c.Keys.Kinds(), "azurekeyvault") && c.Azure.Identity == "" {
		return errors.New("keys: azurekeyvault needs azure.identity: managed | workload | default")
	}
	if c.AWS != (AWS{}) {
		if err := c.AWS.validate("aws"); err != nil {
			return err
		}
	}
	if slices.Contains(c.Keys.Kinds(), "awskms") && c.AWS.Region == "" {
		return errors.New("keys: awskms needs aws.region")
	}
	// a key in another region than the one the service calls would fail only at the first call
	for _, k := range append([]KEK{c.Keys.Current()}, c.Keys.Previous...) {
		if k.Kind == "awskms" && (kmsRegion(k.Key) != c.AWS.Region || kmsRegion(k.MacKey) != c.AWS.Region) {
			return fmt.Errorf("keys: the awskms keys are in aws.region (%s): their ARNs name another", c.AWS.Region)
		}
	}
	if c.GCP.StaticCredentials != "" && c.GCP.StaticCredentials != "allow" {
		return errors.New("gcp.static_credentials is allow, or unset")
	}
	if g := c.Material.GCP; len(g.Allow) > 0 || g.CacheTTL != 0 {
		if err := g.validate("material.gcp"); err != nil {
			return err
		}
	}
	if a := c.Material.AWS; len(a.Allow) > 0 || a.CacheTTL != 0 {
		if c.AWS.Region == "" {
			return errors.New("material.aws reads with the service's AWS identity: aws.region is required")
		}
		if err := a.validate("material.aws"); err != nil {
			return err
		}
	}
	if c.Azure != (Azure{}) {
		if err := c.Azure.validate("azure", false); err != nil {
			return err
		}
	}
	if kv := c.Material.AzKV; len(kv.Allow) > 0 || kv.CacheTTL != 0 || kv.DNSSuffix != "" {
		if c.Azure.Identity == "" {
			return errors.New("material.azkv reads with the service's Azure identity: azure.identity is required")
		}
		if err := kv.validate("material.azkv"); err != nil {
			return err
		}
	}
	if err := c.validateSources(); err != nil {
		return err
	}
	for i, a := range c.Material.K8s.Allow {
		if !dnsLabel.MatchString(a.Namespace) {
			return fmt.Errorf("material.k8s.allow[%d].namespace: a namespace's name (a DNS label)", i)
		}
		for _, p := range a.Prefixes {
			if !k8sPrefix.MatchString(p) {
				return fmt.Errorf("material.k8s.allow[%d].prefixes: a Secret's name starts so - lower-case letters, "+
					"digits, dashes and dots", i)
			}
		}
	}
	if ref := c.State.PasswordRef; strings.HasPrefix(ref, "ref+") {
		scheme, _, _ := strings.Cut(strings.TrimPrefix(ref, "ref+"), "://")
		s, ok := c.Source(scheme)
		switch {
		case !ok:
			return fmt.Errorf("state.password_ref: no source is named %s (material.sources)", scheme)
		case s.Kind == "vault" && !s.Vault.used():
			return errors.New("state.password_ref reads Vault: vault: is required")
		case s.Kind == "azkv" && s.Azure.Identity == "":
			return errors.New("state.password_ref reads Key Vault with the service's Azure identity: azure.identity is required")
		case s.Kind == "aws" && s.AWS.Region == "":
			return errors.New("state.password_ref reads Secrets Manager with the service's AWS identity: aws.region is required")
		}
	}
	if c.State.PasswordRef != "" && c.admits(c.State.PasswordRef) {
		return errors.New("state.password_ref is within material's allowlist: an administrator could read the " +
			"database's password through a reference - keep it in a namespace, a vault or a name no allowlist admits")
	}
	if err := c.UI.validate(); err != nil {
		return err
	}
	if err := c.CORS.validate(); err != nil {
		return err
	}
	switch c.Audit.Level {
	case "", "all", "changes", "off":
	default:
		return errors.New("audit.level is all, changes or off")
	}
	if len(c.Issuers) == 0 {
		return errors.New("at least one issuer is required")
	}
	seen := map[string]bool{}
	for i := range c.Issuers {
		is := &c.Issuers[i]
		// kept verbatim: an issuer identifier is compared exactly (RFC 8414), and some end in '/'
		// (Auth0, Entra v1); only the lookup key is normalised (IssuerKey)
		if is.Issuer == "" || is.Audience == "" {
			return fmt.Errorf("issuers[%d]: issuer and audience are required", i)
		}
		iu, err := url.Parse(is.Issuer)
		if err != nil || iu.Host == "" || (iu.Scheme != "https" && !(iu.Scheme == "http" && IsLoopback(iu.Hostname()))) {
			// its discovery and JWKS are fetched from here: over plain http anyone on the path could
			// substitute the signing keys
			return fmt.Errorf("issuers[%d]: issuer must be https (http only for a loopback host)", i)
		}
		if seen[IssuerKey(is.Issuer)] {
			return fmt.Errorf("issuers[%d]: the issuer is listed twice", i)
		}
		seen[IssuerKey(is.Issuer)] = true
		if len(is.HumanFlows) > 0 && is.ClientID == "" {
			return fmt.Errorf("issuers[%d]: human_flows need the public client_id people log in with", i)
		}
		if is.Service != nil {
			if is.Service.Claim == "" {
				return fmt.Errorf("issuers[%d]: service.claim is required", i)
			}
			if is.Service.ClientClaim == "" {
				is.Service.ClientClaim = "azp"
			}
		}
		if err := c.validateExchange(is.Issuer, is.Exchange); err != nil {
			return fmt.Errorf("issuers[%d]: %w", i, err)
		}
		if is.Sessions != nil {
			if strings.TrimSpace(is.Sessions.Audience) == "" {
				return fmt.Errorf("issuers[%d].sessions.audience is required", i)
			}
			if err := c.validateExchange(is.Issuer, is.Sessions.Exchange); err != nil {
				return fmt.Errorf("issuers[%d].sessions: %w", i, err)
			}
		}
		if len(is.Algorithms) == 0 {
			is.Algorithms = []string{"RS256", "ES256"}
		}
		for j, p := range is.IgnoreRoles {
			if _, err := path.Match(p, ""); err != nil || strings.TrimSpace(p) == "" {
				return fmt.Errorf("issuers[%d].ignore_roles[%d] is not a pattern", i, j)
			}
		}
		for j, r := range is.RoleRules {
			if _, err := path.Match(r.Subject, ""); err != nil || strings.TrimSpace(r.Subject) == "" {
				return fmt.Errorf("issuers[%d].role_rules[%d].subject is not a pattern", i, j)
			}
			if len(r.Roles) == 0 {
				return fmt.Errorf("issuers[%d].role_rules[%d] gives no roles", i, j)
			}
			for k, role := range r.Roles {
				if role == "" || strings.ContainsAny(role, ":|") || strings.IndexFunc(role, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
					return fmt.Errorf("issuers[%d].role_rules[%d].roles[%d] is a role's name, as the roles claim has it (no prefix)", i, j, k)
				}
			}
		}
		for name, path := range map[string]string{"ca_file": is.CAFile, "discovery_token_file": is.DiscoveryTokenFile} {
			if path != "" && !filepath.IsAbs(path) {
				return fmt.Errorf("issuers[%d].%s must be an absolute path", i, name)
			}
		}
		if is.DiscoveryTokenFile != "" && !strings.HasPrefix(is.Issuer, "https://") {
			return fmt.Errorf("issuers[%d].discovery_token_file: a token goes to an https issuer only", i)
		}
		if is.DiscoveryTokenFile != "" && is.CAFile == "" {
			// the token is the service's own Kubernetes credential: it goes only where the cluster's CA vouches
			return fmt.Errorf("issuers[%d].discovery_token_file needs ca_file: the token goes only to hosts the cluster's CA certifies", i)
		}
		for j, alg := range is.Algorithms {
			if !allowedAlgorithms[alg] {
				return fmt.Errorf("issuers[%d].algorithms[%d] is not allowed (asymmetric only)", i, j)
			}
		}
	}
	// a sessions audience is never one the service takes as a login, whichever issuer's: a token for it must stay a
	// subject token only
	for i, is := range c.Issuers {
		for _, other := range c.Issuers {
			if is.Sessions != nil && SameAudience(is.Sessions.Audience, other.Audience) {
				return fmt.Errorf("issuers[%d].sessions.audience is another than the service's own (an issuer's audience)", i)
			}
		}
	}
	if c.Policy.Create != nil {
		return errors.New("policy.create is gone (tresor specs/009): only admins create secrets - list them in " +
			"policy.admins")
	}
	for i, a := range c.Policy.Admins {
		if err := checkAdmin(a, c.Policy.Admins[:i], c.Issuers); err != nil {
			return fmt.Errorf("policy.admins[%d]: %w", i, err)
		}
	}
	for i, a := range c.Policy.Actors {
		client := strings.HasPrefix(a.Principal, "client:") && len(a.Principal) > len("client:")
		role := strings.HasPrefix(a.Principal, "role:") && len(a.Principal) > len("role:")
		if !client && !role {
			return fmt.Errorf("policy.actors[%d]: an actor is a service: client:<id>, or role:<name> (spec 031)", i)
		}
		if role && a.Issuer == "" {
			// a role is the issuer's to give: pinned, so another issuer's same-named role does not pass for it
			return fmt.Errorf("policy.actors[%d]: an actor by role names its issuer", i)
		}
		if role && !slices.ContainsFunc(c.Issuers, func(is Issuer) bool { return IssuerKey(is.Issuer) == IssuerKey(a.Issuer) }) {
			return fmt.Errorf("policy.actors[%d]: the issuer is not one of issuers", i)
		}
		if len(a.Verbs) == 0 {
			return fmt.Errorf("policy.actors[%d] lists no verbs - leave it out instead", i)
		}
		for j, v := range a.Verbs {
			if !KnownVerb(v) && v != "create" {
				return fmt.Errorf("policy.actors[%d].verbs[%d] is not a verb", i, j)
			}
		}
	}
	return nil
}

// validateStateVault: auth vault reads through a vault connection - the top-level one, or a named vault source's.
func (c *Config) validateStateVault() error {
	if c.State.Auth != "vault" || c.State.Vault == nil {
		return nil
	}
	if name := c.State.Vault.Source; name != "" {
		if src, ok := c.Source(name); !ok || src.Kind != "vault" {
			return fmt.Errorf("state.vault.source: no vault source is named %s", name)
		}
		return nil
	}
	if !c.Vault.used() {
		return errors.New("state.auth: vault reads through vault: (its address and login) - or name a source")
	}
	return nil
}

// pgRole is a PostgreSQL role's name, as state.vault.set_role takes it.
var pgRole = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$-]{0,62}$`)

// StateVault is a database secrets engine's role (spec 027): <mount>/creds/<role> gives a user and a password.
type StateVault struct {
	Mount  string `yaml:"mount"`  // the engine's mount (database)
	Role   string `yaml:"role"`   // the role whose credentials the service logs in with
	Source string `yaml:"source"` // a named vault source's connection; empty - the top-level vault:
	// SetRole (PostgreSQL): the group role every lease's user is granted, set on each connection - it owns what
	// the migrations make, so the next lease's user reads and writes it, and an expired user drops cleanly.
	SetRole string `yaml:"set_role"`
}

// validateServer checks a database server's settings (postgres, sqlserver).
func (s *State) validateServer(identity string, aws bool) error {
	if s.Kind != "postgres" && s.Kind != "sqlserver" {
		if s.DSN != "" || s.Auth != "" || s.PasswordEnv != "" || s.PasswordFile != "" || s.PasswordRef != "" || s.MaxOpenConns != 0 ||
			s.Vault != nil {
			return fmt.Errorf("state: dsn, auth, password_env, password_file, password_ref, max_open_conns are for a database server, not %s", s.Kind)
		}
		return nil
	}
	switch {
	case s.DSN == "":
		return errors.New("state.dsn is required: the server, the database and the user")
	case DSNHasPassword(s.DSN):
		return errors.New("state.dsn carries no password: it comes from state.auth")
	case s.MaxOpenConns < 0:
		return errors.New("state.max_open_conns is positive")
	}
	switch s.Auth {
	case "entra":
		if identity == "" {
			return errors.New("state.auth: entra logs in with the service's Azure identity: azure.identity is required")
		}
		if s.PasswordEnv != "" || s.PasswordFile != "" || s.PasswordRef != "" {
			return errors.New("state.auth: entra takes no password")
		}
	case "gcp":
		if s.Kind != "postgres" {
			return errors.New("state.auth: gcp is Cloud SQL IAM database authentication, for postgres")
		}
		if s.PasswordEnv != "" || s.PasswordFile != "" || s.PasswordRef != "" {
			return errors.New("state.auth: gcp takes no password")
		}
	case "aws":
		if s.Kind != "postgres" {
			return errors.New("state.auth: aws is RDS IAM authentication, for postgres (SQL Server on RDS has none: a password_ref)")
		}
		if !aws {
			return errors.New("state.auth: aws logs in with the service's AWS identity: aws.region is required")
		}
		if s.PasswordEnv != "" || s.PasswordFile != "" || s.PasswordRef != "" {
			return errors.New("state.auth: aws takes no password")
		}
	case "vault":
		if s.Vault == nil || !vaultMount.MatchString(s.Vault.Mount) || !vaultMount.MatchString(s.Vault.Role) {
			return errors.New("state.auth: vault names state.vault.mount and state.vault.role (a database secrets engine's role)")
		}
		if s.Kind == "postgres" && s.Vault.SetRole == "" {
			return errors.New("state.vault.set_role is required on PostgreSQL: the group role every lease's user is granted, " +
				"which owns the tables (each lease is another user)")
		}
		if s.Kind != "postgres" && s.Vault.SetRole != "" {
			return errors.New("state.vault.set_role is PostgreSQL's (SQL Server: the users' database role owns the schema)")
		}
		if s.Vault.SetRole != "" && !pgRole.MatchString(s.Vault.SetRole) {
			return errors.New("state.vault.set_role is a role's name")
		}
		if s.PasswordEnv != "" || s.PasswordFile != "" || s.PasswordRef != "" {
			return errors.New("state.auth: vault takes no password: the engine gives a user and a password")
		}
	case "password":
		n := 0
		for _, v := range []string{s.PasswordEnv, s.PasswordFile, s.PasswordRef} {
			if v != "" {
				n++
			}
		}
		if n != 1 {
			return errors.New("state.auth: password comes from password_env, password_file or password_ref - one of them")
		}
		if s.PasswordRef != "" {
			scheme, _, ok := strings.Cut(strings.TrimPrefix(s.PasswordRef, "ref+"), "://")
			if !ok || !strings.HasPrefix(s.PasswordRef, "ref+") || !material.SchemeName(scheme) {
				return errors.New("state.password_ref is a reference: ref+k8s://, ref+azkv://, ref+vault://, ref+aws://, ref+gcp:// or a named source's")
			}
		}
		if s.PasswordEnv != "" && IsSettingVariable(s.PasswordEnv) {
			return fmt.Errorf("state.password_env names %s, which is read as configuration - give the password a "+
				"variable of its own", s.PasswordEnv)
		}
	default:
		return errors.New("state.auth is entra, aws, gcp, vault or password")
	}
	if s.Vault != nil && s.Auth != "vault" {
		return errors.New("state.vault is for state.auth: vault")
	}
	return nil
}

// dsnPasswordKey is a password in a keyword DSN (key=value pairs, spaces allowed around =).
var dsnPasswordKey = regexp.MustCompile(`(?i)(^|[\s;&])(password|pwd)\s*=`)

// DSNHasPassword says whether a DSN carries a password - a URL's user info or query, or a keyword - never
// allowed: the password comes from state.auth. A name that merely contains the word does not count.
func DSNHasPassword(dsn string) bool {
	if u, err := url.Parse(dsn); err == nil && u.Scheme != "" && u.Host != "" {
		if u.User != nil {
			if _, set := u.User.Password(); set {
				return true
			}
		}
		// a query's parameters, split at & or ; (SQL Server's URLs use both)
		return dsnPasswordKey.MatchString(u.RawQuery)
	}
	return dsnPasswordKey.MatchString(dsn)
}

func (k *Keys) validate(required bool) error {
	if k.Kind == "" {
		if required {
			return errors.New("keys: is required with a state store on disk - material is sealed at rest " +
				"(keys: {kind: local, key_env: ...})")
		}
		if len(k.Previous) > 0 {
			return errors.New("keys.previous: needs keys, the KEK they are moved to")
		}
		return nil
	}
	current := k.Current()
	if err := current.validate("keys"); err != nil {
		return err
	}
	k.Mount = current.Mount
	for i := range k.Previous {
		where := fmt.Sprintf("keys.previous[%d]", i)
		if err := k.Previous[i].validate(where); err != nil {
			return err
		}
		if k.Previous[i] == current {
			return fmt.Errorf("%s is keys, the current KEK: a previous KEK is another one", where)
		}
		for j := range i {
			if k.Previous[j] == k.Previous[i] {
				return fmt.Errorf("%s repeats keys.previous[%d]", where, j)
			}
		}
	}
	if k.DataKeyMaxAge < 0 || k.CacheTTL < 0 {
		return errors.New("keys: data_key_max_age and cache_ttl are positive")
	}
	return nil
}

// validate checks one KEK's settings; where names it in an error (keys, keys.previous[0]).
func (k *KEK) validate(where string) error {
	if !slices.Contains(KeyKinds, k.Kind) {
		return fmt.Errorf("%s.kind is none of %s", where, strings.Join(KeyKinds, " | "))
	}
	if k.MacKey != "" && k.Kind != "awskms" && k.Kind != "gcpkms" {
		return fmt.Errorf("%s.mac_key is an awskms or a gcpkms KEK's", where)
	}
	switch k.Kind {
	case "awskms":
		if !kmsKeyARN.MatchString(k.Key) || !kmsKeyARN.MatchString(k.MacKey) || k.Key == k.MacKey || k.KeyEnv != "" ||
			k.KeyFile != "" || k.Mount != "" {
			return fmt.Errorf("%s: an awskms KEK is key (a symmetric encryption key) and mac_key (an HMAC key): two KMS "+
				"keys' ARNs, arn:aws:kms:<region>:<account>:key/<id>", where)
		}
	case "gcpkms":
		m := gcpKeyVersion.FindStringSubmatch(k.MacKey)
		if !gcpCryptoKey.MatchString(k.Key) || m == nil || m[1] == k.Key || k.KeyEnv != "" || k.KeyFile != "" || k.Mount != "" {
			return fmt.Errorf("%s: a gcpkms KEK is key (an ENCRYPT_DECRYPT key: projects/<p>/locations/<l>/keyRings/<r>/"+
				"cryptoKeys/<k>) and mac_key (another key's version, a MAC key: …/cryptoKeys/<m>/cryptoKeyVersions/<n>)", where)
		}
	case "local":
		if (k.KeyEnv == "") == (k.KeyFile == "") || k.Key != "" || k.Mount != "" {
			return fmt.Errorf("%s: a local KEK comes from key_env or key_file - one of them", where)
		}
	case "vault":
		if k.Key == "" || k.KeyEnv != "" || k.KeyFile != "" || strings.Contains(k.Key, "/") {
			return fmt.Errorf("%s: a vault KEK is key, a Transit key's name (and mount, default transit)", where)
		}
		if k.Mount == "" {
			k.Mount = "transit"
		}
	case "azurekeyvault":
		if k.Mount != "" {
			return fmt.Errorf("%s.mount is a vault KEK's", where)
		}
		if k.Key == "" || k.KeyEnv != "" || k.KeyFile != "" {
			return fmt.Errorf("%s: an azurekeyvault KEK is key, https://<vault>/keys/<name> - nothing else", where)
		}
		if !strings.HasPrefix(k.Key, "https://") {
			return fmt.Errorf("%s.key: an https key URL", where)
		}
	}
	if k.KeyEnv != "" && IsSettingVariable(k.KeyEnv) {
		return fmt.Errorf("%s.key_env names %s, which is read as configuration - give the KEK a variable of "+
			"its own", where, k.KeyEnv)
	}
	return nil
}

// checkAdmin checks one of policy.admins against those before it: a principal; in a mapping, pinned to one of the
// issuers (a subject: names its own); types (spec 042) that are secret types in lower case, none of the service's
// own; never the same principal twice for one issuer.
func checkAdmin(a Admin, before []Admin, issuers []Issuer) error {
	if err := checkPrincipal(a.Principal); err != nil {
		return err
	}
	mapping := a.Issuer != "" || a.Types != nil
	if mapping && a.Issuer == "" && !strings.HasPrefix(a.Principal, "subject:") {
		// a role, a group or a client id is the issuer's to give: pinned, so another issuer's same-named one does
		// not pass for it
		return errors.New("names its issuer (only a subject: names its own)")
	}
	if a.Issuer != "" && !slices.ContainsFunc(issuers, func(is Issuer) bool { return IssuerKey(is.Issuer) == IssuerKey(a.Issuer) }) {
		return errors.New("the issuer is not one of issuers")
	}
	if a.Types != nil && len(a.Types) == 0 {
		return errors.New("lists no types: leave types out for an administrator of every secret")
	}
	for j, t := range a.Types {
		switch {
		case t == "" || strings.TrimSpace(t) != t || strings.IndexFunc(t, unicode.IsSpace) >= 0:
			return fmt.Errorf("types[%d] is empty or holds whitespace", j)
		case strings.IndexFunc(t, unicode.IsControl) >= 0 || !utf8.ValidString(t) || utf8.RuneCountInString(t) > 200:
			return fmt.Errorf("types[%d] is not a secret type", j)
		case strings.ToLower(t) != t:
			return fmt.Errorf("types[%d] is not in lower case: clients send a secret's type in lower case", j)
		case t == login.Type || t == unwrap.Type || t == sign.Type:
			return fmt.Errorf("types[%d] is one of the service's own types: an administrator of every secret's", j)
		case slices.Contains(a.Types[:j], t):
			return fmt.Errorf("types[%d] is listed twice", j)
		}
	}
	for _, b := range before {
		if b.Principal != a.Principal {
			continue
		}
		// one issuer's principal is listed once: an unpinned entry is every issuer's
		if b.Issuer == "" || a.Issuer == "" || IssuerKey(b.Issuer) == IssuerKey(a.Issuer) {
			return errors.New("the principal is listed already, for the same issuer: one entry each")
		}
	}
	return nil
}

func checkPrincipal(p string) error {
	for _, prefix := range []string{"role:", "group:", "subject:", "client:"} {
		if strings.HasPrefix(p, prefix) && len(p) > len(prefix) {
			return nil
		}
	}
	return errors.New("role:, group:, subject: or client: expected")
}

// IssuerKey is how an issuer is looked up by a token's iss: without a trailing '/'.
func IssuerKey(issuer string) string { return strings.TrimRight(issuer, "/") }

// IsLoopback says whether host (a name or an IP) is this machine.
func IsLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// validate checks a vault allowlist; where names it in errors.
func (mv VaultAllow) validate(where string, vaultUsed bool) error {
	if len(mv.Allow) == 0 || !vaultUsed {
		return fmt.Errorf("%s: allow lists the KV mounts references may read, with vault: configured", where)
	}
	for i, a := range mv.Allow {
		if !vaultMount.MatchString(a.Mount) || slices.Contains([]string{"sys", "auth", "identity", "cubbyhole"}, a.Mount) {
			return fmt.Errorf("%s.allow[%d].mount: a KV v2 mount's name, one segment", where, i)
		}
	}
	if mv.CacheTTL < 0 || mv.CacheTTL > 5*time.Minute {
		return fmt.Errorf("%s.cache_ttl is 0 to 5m: the longest a value may be read stale", where)
	}
	return nil
}

// validate checks a Key Vault allowlist; where names it in errors.
func (kv AzKV) validate(where string) error {
	if len(kv.Allow) == 0 {
		return fmt.Errorf("%s: allow lists the vaults references may read - none, no references", where)
	}
	for i, a := range kv.Allow {
		if !azkvVault.MatchString(a.Vault) {
			return fmt.Errorf("%s.allow[%d].vault: a vault's name, 3 to 24 letters, digits or dashes", where, i)
		}
		for _, p := range a.Keys {
			if !azkvKeyPrefix.MatchString(p) {
				return fmt.Errorf("%s.allow[%d].keys: the start of a key's name, 1 to 127 letters, digits or dashes", where, i)
			}
		}
		for _, p := range a.SignKeys {
			if !azkvKeyPrefix.MatchString(p) {
				return fmt.Errorf("%s.allow[%d].sign_keys: the start of a key's name, 1 to 127 letters, digits or dashes", where, i)
			}
		}
	}
	if kv.CacheTTL < 0 || kv.CacheTTL > 5*time.Minute {
		return fmt.Errorf("%s.cache_ttl is 0 to 5m: the longest a value may be read stale", where)
	}
	if kv.DNSSuffix != "" && !dnsSuffix.MatchString(kv.DNSSuffix) {
		return fmt.Errorf("%s.dns_suffix is a domain's suffix (.vault.azure.net)", where)
	}
	return nil
}

// validateSources checks the named sources (spec 008): a name of their own, a kind, a connection, an allowlist.
func (c *Config) validateSources() error {
	seen := map[string]bool{}
	for i, n := range c.Material.Sources {
		where := fmt.Sprintf("material.sources[%d]", i)
		switch {
		case !material.SchemeName(n.Name):
			return fmt.Errorf("%s.name: the references' scheme - a lower-case letter, then letters, digits or dashes, 16 at most", where)
		case seen[n.Name]:
			return fmt.Errorf("%s.name: %s is named twice", where, n.Name)
		case slices.Contains(ReservedSourceNames, n.Name):
			return fmt.Errorf("%s.name: %s is a kind's own name (%s) - name the source otherwise", where, n.Name,
				strings.Join(ReservedSourceNames, ", "))
		case n.Kind == "k8s":
			return fmt.Errorf("%s.kind: k8s reads this cluster only (material.k8s): another would need a kubeconfig's credentials", where)
		case !slices.Contains(NamedSourceKinds, n.Kind):
			return fmt.Errorf("%s.kind is %s", where, strings.Join(NamedSourceKinds, " | "))
		}
		seen[n.Name] = true
		where = "material.sources[" + n.Name + "]"
		if n.Kind != "azkv" && slices.ContainsFunc(n.Allow, func(a SourceAllow) bool { return len(a.Keys) > 0 }) {
			return fmt.Errorf("%s.allow[].keys: the keys an unwrap may use are an azkv source's (spec 039)", where)
		}
		if slices.ContainsFunc(n.Allow, func(a SourceAllow) bool { return len(a.SignKeys) > 0 }) {
			switch {
			case n.Kind == "vault":
				return fmt.Errorf("%s.allow[].sign_keys: a sign secret's Transit keys are sign.transit.allow's (spec 045)", where)
			case slices.Contains(signReservedSchemes, n.Name):
				return fmt.Errorf("%s.allow[].sign_keys: mint+sign://%s is sign's own - name the source otherwise to sign with its keys", where, n.Name)
			}
		}
		s, _ := c.Source(n.Name)
		for i, a := range n.Allow {
			if n.Kind == "aws" {
				if a.Mount != "" || a.Vault != "" || a.Project != "" {
					return fmt.Errorf("%s.allow[%d]: an aws source's entries are prefixes only", where, i)
				}
				continue
			}
			if (n.Kind == "vault") != (a.Mount != "") || (n.Kind == "azkv") != (a.Vault != "") || (n.Kind == "gcp") != (a.Project != "") {
				return fmt.Errorf("%s.allow[%d]: a %s source's entries name a %s", where, i, n.Kind,
					map[string]string{"vault": "mount", "azkv": "vault", "gcp": "project"}[n.Kind])
			}
		}
		if n.AWS != nil && n.Kind != "aws" {
			return fmt.Errorf("%s: aws is an aws source's", where)
		}
		switch n.Kind {
		case "vault":
			if n.Azure != nil || n.DNSSuffix != "" {
				return fmt.Errorf("%s: azure and dns_suffix are an azkv source's", where)
			}
			if n.Vault != nil {
				if !n.Vault.used() {
					return fmt.Errorf("%s.vault.address is required", where)
				}
				if err := n.Vault.validate(); err != nil {
					return fmt.Errorf("%s.%w", where, err)
				}
			}
			if err := s.VaultAllow.validate(where, s.Vault.used()); err != nil {
				return err
			}
		case "azkv":
			if n.Vault != nil {
				return fmt.Errorf("%s: vault is a vault source's", where)
			}
			if n.Azure != nil {
				if err := n.Azure.validate(where+".azure", true); err != nil {
					return err
				}
				// its own: managed with no client_id is the system-assigned identity, workload the webhook's -
				// the top-level one's, likely
				if n.Azure.Identity != "default" && n.Azure.ClientID == "" {
					return fmt.Errorf("%s.azure.client_id: a source's own identity names its client id", where)
				}
			} else if c.Azure.Identity == "" {
				return fmt.Errorf("%s reads with the service's Azure identity: azure.identity (or its own azure:) is required", where)
			}
			if err := s.AzKV.validate(where); err != nil {
				return err
			}
		case "aws":
			if n.Vault != nil || n.Azure != nil || n.DNSSuffix != "" {
				return fmt.Errorf("%s: vault, azure and dns_suffix are other kinds'", where)
			}
			if n.AWS != nil {
				if err := n.AWS.validate(where + ".aws"); err != nil {
					return err
				}
			} else if c.AWS.Region == "" {
				return fmt.Errorf("%s reads with the service's AWS identity: aws.region (or its own aws:) is required", where)
			}
			if err := s.AWSAllow.validate(where); err != nil {
				return err
			}
		case "gcp":
			if n.Vault != nil || n.Azure != nil || n.AWS != nil || n.DNSSuffix != "" {
				return fmt.Errorf("%s: a gcp source reads with the service's GCP identity: vault, azure, aws and dns_suffix are other kinds'", where)
			}
			if err := s.GCPAllow.validate(where); err != nil {
				return err
			}
		}
	}
	return nil
}

// vaultMount is a Vault mount's name: one segment.
var vaultMount = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}$`)

// admits says whether a reference's place is within an allowlist - of any source of its source's kind, not only
// the one its scheme names - as the sources compare: Kubernetes and Vault
// names exactly, Key Vault names without case. It errs toward admitting: a reference that does not parse may be
// said admitted, and the service refuses it at start anyway.
func (c *Config) admits(ref string) bool {
	scheme, rest, ok := strings.Cut(strings.TrimPrefix(ref, "ref+"), "://")
	if !ok || !strings.HasPrefix(ref, "ref+") {
		return false
	}
	named, ok := c.Source(scheme)
	if !ok {
		return false
	}
	// every source of the kind: another may admit the same place, on the same server or vault (spec 008)
	sources := c.Sources()
	if !named.allows() {
		sources = append(sources, named)
	}
	for _, s := range sources {
		if s.Kind == named.Kind && s.admits(rest) {
			return true
		}
	}
	return false
}

// admits says whether the source's allowlist admits the place a reference names after its scheme.
func (s Source) admits(rest string) bool {
	switch s.Kind {
	case "k8s":
		parts := strings.Split(rest, "/")
		for _, a := range s.K8s.Allow {
			if len(parts) == 3 && a.Namespace == parts[0] && (len(a.Prefixes) == 0 ||
				slices.ContainsFunc(a.Prefixes, func(p string) bool { return strings.HasPrefix(parts[1], p) })) {
				return true
			}
		}
	case "vault":
		where, _, _ := strings.Cut(rest, "#")
		mount, path, _ := strings.Cut(where, "/")
		for _, a := range s.VaultAllow.Allow {
			if a.Mount == mount && (len(a.Prefixes) == 0 ||
				slices.ContainsFunc(a.Prefixes, func(p string) bool { return strings.HasPrefix(path, p) })) {
				return true
			}
		}
	case "gcp":
		parts := strings.Split(rest, "/")
		for _, a := range s.GCPAllow.Allow {
			if len(parts) >= 2 && a.Project == parts[0] && (len(a.Prefixes) == 0 ||
				slices.ContainsFunc(a.Prefixes, func(p string) bool { return strings.HasPrefix(parts[1], p) })) {
				return true
			}
		}
	case "aws":
		name, _, _ := strings.Cut(rest, "?")
		name, _, _ = strings.Cut(name, "#")
		prefixes, all := s.AWSAllow.Prefixes()
		if all || slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(name, p) }) {
			return true
		}
	case "azkv":
		parts := strings.Split(rest, "/")
		for _, a := range s.AzKV.Allow {
			if len(parts) >= 2 && strings.EqualFold(a.Vault, parts[0]) && (len(a.Prefixes) == 0 ||
				slices.ContainsFunc(a.Prefixes, func(p string) bool {
					return strings.HasPrefix(strings.ToLower(parts[1]), strings.ToLower(p))
				})) {
				return true
			}
		}
	}
	return false
}

// validateIdentities checks dynamic.identities: each named once, of a kind, bounded to what it may be asked for.
func (c *Config) validateIdentities() error {
	seen := map[string]bool{}
	for i := range c.Dynamic.Identities {
		id := &c.Dynamic.Identities[i]
		where := fmt.Sprintf("dynamic.identities[%d]", i)
		if id.Name == "" || seen[id.Name] {
			return fmt.Errorf("%s: a name, once", where)
		}
		seen[id.Name] = true
		set := map[string]bool{"client_id": id.ClientID != "", "service_account": id.ServiceAccount != "",
			"scopes": len(id.Scopes) > 0, "role_arn": id.RoleARN != "", "endpoints": len(id.Endpoints) > 0,
			"users": len(id.Users) > 0, "duration": id.Duration != 0, "client": id.Client != nil,
			"audience": id.Audience != "", "token_urls": len(id.TokenURLs) > 0, "destinations": len(id.Destinations) > 0,
			"account": id.Account != "", "user": id.User != "", "public_key_fp": id.PublicKeyFP != ""}
		allowed, ok := map[string][]string{
			"azure":     {"client_id", "scopes", "destinations"},
			"gcp":       {"service_account", "scopes", "destinations"},
			"aws_rds":   {"role_arn", "endpoints", "users", "destinations"},
			"aws_sts":   {"role_arn", "duration", "destinations"},
			"jwt":       {"client", "audience", "token_urls"},
			"snowflake": {"client", "token_urls", "account", "user", "public_key_fp"},
		}[id.Kind]
		if !ok {
			return fmt.Errorf("%s.kind is %s", where, strings.Join(IdentityKinds, " | "))
		}
		for name, on := range set {
			if on && !slices.Contains(allowed, name) {
				return fmt.Errorf("%s.%s is not for kind %s", where, name, id.Kind)
			}
		}
		if id.Kind != "jwt" && id.Kind != "snowflake" && len(id.Destinations) == 0 {
			return fmt.Errorf("%s: a rule's identity lists its destinations (where its credentials may go)", where)
		}
		own := (id.Kind == "azure" && id.ClientID == "") || (id.Kind == "gcp" && id.ServiceAccount == "")
		for _, sc := range id.Scopes {
			if own && slices.Contains(ownScopes, strings.TrimRight(sc, "/")) {
				return fmt.Errorf("%s: the service's own identity never mints %s (it opens the KEK or the secrets) - "+
					"use an identity of its own", where, sc)
			}
		}
		switch id.Kind {
		case "azure":
			if len(id.Scopes) == 0 {
				return fmt.Errorf("%s: an azure identity lists the scopes it may be asked for", where)
			}
			if c.Azure.Identity == "" {
				return fmt.Errorf("%s: an azure identity needs azure.identity", where)
			}
		case "gcp":
			if len(id.Scopes) == 0 {
				return fmt.Errorf("%s: a gcp identity lists the scopes it may be asked for", where)
			}
		case "aws_rds":
			if len(id.Endpoints) == 0 || len(id.Users) == 0 {
				return fmt.Errorf("%s: an aws_rds identity lists its endpoints (host:port) and users", where)
			}
			if c.AWS.Region == "" {
				return fmt.Errorf("%s: aws_rds needs aws.region", where)
			}
		case "aws_sts":
			if id.RoleARN == "" {
				return fmt.Errorf("%s: an aws_sts identity names the role_arn it assumes", where)
			}
			if id.Duration == 0 {
				id.Duration = time.Hour
			}
			if id.Duration < 15*time.Minute || id.Duration > 12*time.Hour {
				return fmt.Errorf("%s.duration is 15m to 12h", where)
			}
			if c.AWS.Region == "" {
				return fmt.Errorf("%s: aws_sts needs aws.region", where)
			}
		case "snowflake":
			if strings.Contains(id.Account, ".") {
				return fmt.Errorf("%s.account is the org-account identifier, or the locator without its region", where)
			}
			if id.Account == "" || id.User == "" || !snowflakeFP.MatchString(id.PublicKeyFP) {
				return fmt.Errorf("%s: a snowflake identity has an account, a user and the public key's public_key_fp "+
					"(SHA256:..., as DESC USER shows it)", where)
			}
			if len(id.TokenURLs) == 0 {
				return fmt.Errorf("%s: a snowflake identity lists its token_urls (where its assertions may go)", where)
			}
			ex := id.Client
			if ex == nil {
				return fmt.Errorf("%s: a snowflake identity has a client (client_auth and its key)", where)
			}
			if ex.ClientID != "" || ex.ClientSecretEnv != "" || ex.AssertionFile != "" || ex.KID != "" || ex.X5T != "" ||
				ex.AssertionAudience != "" || ex.Grant != "" || ex.OmitClientID {
				return fmt.Errorf("%s.client: a snowflake key names no client_id, kid, x5t or audience - only client_auth "+
					"and key (or key_file)", where)
			}
			switch ex.ClientAuth {
			case "keyvault", "vault", "awskms", "gcpkms", "key_file":
			default:
				return fmt.Errorf("%s.client.client_auth is keyvault, vault, awskms, gcpkms or key_file", where)
			}
			// the key's checks are a signed client's: a placeholder id and kid stand for what Snowflake needs not
			probe := *ex
			probe.ClientID, probe.KID = "snowflake", "snowflake"
			if err := probe.validate(c.Azure.Identity, c.Vault.used(), c.AWS.Region != ""); err != nil {
				return fmt.Errorf("%s.client: %w", where, err)
			}
		case "jwt":
			if id.Client == nil {
				return fmt.Errorf("%s: a jwt identity has a client (client_id, client_auth, key)", where)
			}
			if len(id.TokenURLs) == 0 {
				return fmt.Errorf("%s: a jwt identity lists its token_urls (where its assertions may go)", where)
			}
			if id.Client.AssertionAudience != "" || id.Client.Grant != "" || id.Client.OmitClientID {
				return fmt.Errorf("%s.client: assertion_audience, grant and omit_client_id are exchange's - "+
					"a jwt identity's aud is its audience", where)
			}
			switch id.Client.ClientAuth {
			case "keyvault", "vault", "awskms", "gcpkms", "key_file":
			default:
				return fmt.Errorf("%s.client.client_auth is keyvault, vault, awskms, gcpkms or key_file", where)
			}
			if err := id.Client.validate(c.Azure.Identity, c.Vault.used(), c.AWS.Region != ""); err != nil {
				return fmt.Errorf("%s.client: %w", where, err)
			}
		}
	}
	return nil
}

// validateExchange checks a client the service exchanges tokens with at an issuer (nil: none).
func (c *Config) validateExchange(issuer string, ex *ExchangeClient) error {
	if ex == nil {
		return nil
	}
	if err := ex.validate(c.Azure.Identity, c.Vault.used(), c.AWS.Region != ""); err != nil {
		return err
	}
	// a v1 issuer's token endpoint (/oauth2/token) takes resource, not scope: OBO would be refused for
	// every caller, looking like the callers' fault
	if ex.Grant == "on_behalf_of" && strings.Contains(issuer, "sts.windows.net") {
		return errors.New("exchange.grant on_behalf_of needs Entra's v2 issuer (https://login.microsoftonline.com/<tenant>/v2.0): " +
			"set the app to v2 tokens (requestedAccessTokenVersion: 2)")
	}
	if ex.ClientAuth == "awskms" && kmsRegion(ex.Key) != c.AWS.Region {
		return fmt.Errorf("exchange.key is in aws.region (%s): its ARN names another", c.AWS.Region)
	}
	return nil
}

// validate checks an exchange client's login: one way, and what that way needs - nothing of another.
func (ex *ExchangeClient) validate(identity string, vaultUsed, awsUsed bool) error {
	if ex.ClientAuth == "" {
		ex.ClientAuth = "secret"
	}
	if !slices.Contains(ClientAuthKinds, ex.ClientAuth) {
		return fmt.Errorf("exchange.client_auth is %s", strings.Join(ClientAuthKinds, " | "))
	}
	if ex.ClientID == "" && ex.ClientAuth != "key_file" {
		return errors.New("exchange needs client_id")
	}
	set := map[string]bool{"client_secret_env": ex.ClientSecretEnv != "", "assertion_file": ex.AssertionFile != "",
		"key": ex.Key != "", "key_file": ex.KeyFile != "", "kid": ex.KID != "", "x5t": ex.X5T != "",
		"assertion_audience": ex.AssertionAudience != ""}
	allowed := map[string][]string{
		"secret":   {"client_secret_env"},
		"azure":    {},
		"file":     {"assertion_file"},
		"keyvault": {"key", "kid", "x5t", "assertion_audience"},
		"key_file": {"key_file", "kid", "x5t", "assertion_audience"},
		"vault":    {"key", "kid", "x5t", "assertion_audience"},
		"awskms":   {"key", "kid", "x5t", "assertion_audience"},
		"gcpkms":   {"key", "kid", "x5t", "assertion_audience"},
	}[ex.ClientAuth]
	switch ex.Grant {
	case "":
		ex.Grant = "token_exchange"
	case "token_exchange", "on_behalf_of":
	default:
		return errors.New("exchange.grant is token_exchange (RFC 8693) or on_behalf_of (Entra)")
	}
	if ex.Grant == "on_behalf_of" && ex.OmitClientID {
		return errors.New("exchange: on_behalf_of needs client_id in the request - not omit_client_id")
	}
	if ex.OmitClientID && ex.ClientAuth != "file" {
		return errors.New("exchange.omit_client_id is for client_auth: file (Keycloak's federated client authentication); " +
			"Entra and the signed assertions name the client by client_id")
	}
	for name, on := range set {
		if on && !slices.Contains(allowed, name) {
			return fmt.Errorf("exchange.%s is not for client_auth: %s", name, ex.ClientAuth)
		}
	}
	switch ex.ClientAuth {
	case "secret":
		if ex.ClientSecretEnv == "" {
			return errors.New("exchange needs client_secret_env, or another client_auth (spec 006)")
		}
		if IsSettingVariable(ex.ClientSecretEnv) {
			return fmt.Errorf("exchange.client_secret_env names %s, which is read as configuration - "+
				"give the secret a variable of its own", ex.ClientSecretEnv)
		}
		if ex.ClientSecret = os.Getenv(ex.ClientSecretEnv); ex.ClientSecret == "" {
			return fmt.Errorf("exchange: the environment variable %s is empty", ex.ClientSecretEnv)
		}
	case "azure":
		if identity != "managed" && identity != "workload" {
			return errors.New("exchange.client_auth: azure is the service's managed or workload identity (azure.identity)")
		}
	case "file":
		if ex.AssertionFile == "" {
			return errors.New("exchange.client_auth: file reads assertion_file (a projected ServiceAccount token)")
		}
	case "keyvault":
		if ex.Key == "" || (ex.KID == "" && ex.X5T == "") {
			return errors.New("exchange.client_auth: keyvault signs with key (a Key Vault key URL), named by kid or x5t")
		}
		if identity == "" {
			return errors.New("exchange.client_auth: keyvault signs with the service's Azure identity: azure.identity is required")
		}
	case "vault":
		if mount, key, ok := strings.Cut(ex.Key, "/"); !ok || !vaultMount.MatchString(mount) || !vaultMount.MatchString(key) ||
			(ex.KID == "" && ex.X5T == "") {
			return errors.New("exchange.client_auth: vault signs with key (<mount>/<key>: a Transit key, each one segment), named by kid or x5t")
		}
		if !vaultUsed {
			return errors.New("exchange.client_auth: vault signs in Vault: vault: is required")
		}
	case "awskms":
		if !kmsKeyARN.MatchString(ex.Key) || (ex.KID == "" && ex.X5T == "") {
			return errors.New("exchange.client_auth: awskms signs with key (an asymmetric KMS key's ARN), named by kid or x5t")
		}
		if !awsUsed {
			return errors.New("exchange.client_auth: awskms signs with the service's AWS identity: aws.region is required")
		}
	case "gcpkms":
		if !gcpKeyVersion.MatchString(ex.Key) || (ex.KID == "" && ex.X5T == "") {
			return errors.New("exchange.client_auth: gcpkms signs with key (an asymmetric key's version: …/cryptoKeys/<k>/cryptoKeyVersions/<n>), named by kid or x5t")
		}
	case "key_file":
		if ex.KeyFile == "" {
			return errors.New("exchange.client_auth: key_file signs with key_file (ZITADEL's key file, or a PEM key)")
		}
	}
	switch ex.AssertionAudience {
	case "", "issuer", "token_endpoint":
	default:
		return errors.New("exchange.assertion_audience is issuer or token_endpoint")
	}
	return nil
}
