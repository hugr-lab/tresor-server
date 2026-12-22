// tresor-server is the production duckdb-secrets/1 service (spec 001, spec 002). It started from tresor's
// reference server (tresor specs/003, MIT, the same owner).
//
//	tresor-server -config server.yaml
//	TRESOR_LISTEN=0.0.0.0:8080 TRESOR_STATE__KIND=memory ... tresor-server
package main

import (
	"context"
	"crypto"
	"crypto/fips140"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	gcpkmsapi "cloud.google.com/go/kms/apiv1"
	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/oauth2"
	"google.golang.org/api/impersonate"
	"google.golang.org/api/option"

	"github.com/hugr-lab/tresor-server/internal/api"
	"github.com/hugr-lab/tresor-server/internal/audit"
	"github.com/hugr-lab/tresor-server/internal/auth"
	"github.com/hugr-lab/tresor-server/internal/awsid"
	"github.com/hugr-lab/tresor-server/internal/azure"
	"github.com/hugr-lab/tresor-server/internal/clientauth"
	"github.com/hugr-lab/tresor-server/internal/config"
	"github.com/hugr-lab/tresor-server/internal/gcpid"
	"github.com/hugr-lab/tresor-server/internal/health"
	"github.com/hugr-lab/tresor-server/internal/keys"
	"github.com/hugr-lab/tresor-server/internal/keys/awskms"
	"github.com/hugr-lab/tresor-server/internal/keys/azurekeyvault"
	"github.com/hugr-lab/tresor-server/internal/keys/gcpkms"
	"github.com/hugr-lab/tresor-server/internal/keys/local"
	"github.com/hugr-lab/tresor-server/internal/keys/vaultkek"
	"github.com/hugr-lab/tresor-server/internal/kube"
	"github.com/hugr-lab/tresor-server/internal/login"
	"github.com/hugr-lab/tresor-server/internal/material"
	"github.com/hugr-lab/tresor-server/internal/material/awssm"
	azkvsource "github.com/hugr-lab/tresor-server/internal/material/azurekeyvault"
	"github.com/hugr-lab/tresor-server/internal/material/gcpsm"
	k8ssource "github.com/hugr-lab/tresor-server/internal/material/k8s"
	"github.com/hugr-lab/tresor-server/internal/material/vaultkv"
	"github.com/hugr-lab/tresor-server/internal/mint"
	"github.com/hugr-lab/tresor-server/internal/rules"
	"github.com/hugr-lab/tresor-server/internal/sign"
	"github.com/hugr-lab/tresor-server/internal/state"
	"github.com/hugr-lab/tresor-server/internal/state/kubestore"
	"github.com/hugr-lab/tresor-server/internal/state/memory"
	"github.com/hugr-lab/tresor-server/internal/state/sqlstore"
	"github.com/hugr-lab/tresor-server/internal/telemetry"
	"github.com/hugr-lab/tresor-server/internal/tlsreload"
	"github.com/hugr-lab/tresor-server/internal/traced"
	"github.com/hugr-lab/tresor-server/internal/vault"
	"github.com/hugr-lab/tresor-server/web/console"
)

// version is the build's (-ldflags -X main.version=...): the image's tag.
var version = "dev"

// readyInterval is how often the readiness checks run (spec 002).
const readyInterval = 30 * time.Second

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	inv, err := parseArgs(os.Args[1:])
	if err != nil {
		log.Error("tresor-server: " + err.Error())
		os.Exit(2)
	}
	run := serve
	switch inv.command {
	case "rewrap":
		run = func(configPath string, log *slog.Logger) error { return rewrap(configPath, inv.tagUntagged, log) }
	case "refs":
		run = func(configPath string, log *slog.Logger) error { return refs(configPath, inv.resolve, os.Stdout, log) }
	case "mac":
		run = fillMACs
	case "reseal":
		run = func(configPath string, log *slog.Logger) error {
			return reseal(configPath, inv.rotate, inv.retire, log)
		}
	case "seed":
		run = func(_ string, log *slog.Logger) error { return runSeed(inv.seed, log) }
	}
	if err := run(inv.configPath, log); err != nil {
		if errors.Is(err, errFindings) {
			log.Warn("tresor-server refs: " + err.Error())
			os.Exit(3)
		}
		command := inv.command
		log.Error("tresor-server "+command+" stopped", "error", err.Error())
		os.Exit(1)
	}
}

// invocation is a command line, parsed.
type invocation struct {
	command, configPath  string
	tagUntagged, resolve bool
	rotate, retire       bool
	seed                 seedArgs
}

// parseArgs reads [rewrap | refs | mac | reseal | seed] and the flags; an error is a usage error (exit 2).
func parseArgs(args []string) (invocation, error) {
	inv := invocation{command: "serve"}
	if len(args) > 0 && args[0] == "seed" { // a client of the service's API: no configuration of its own
		inv.command = "seed"
		var err error
		inv.seed, err = parseSeedArgs(args[1:])
		return inv, err
	}
	if len(args) > 0 && (args[0] == "rewrap" || args[0] == "refs" || args[0] == "mac" || args[0] == "reseal") {
		inv.command, args = args[0], args[1:]
	}
	name := "tresor-server " + inv.command
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.StringVar(&inv.configPath, "config", "", "the configuration file (optional: TRESOR_CONFIG and "+
		"TRESOR_<SETTING> variables are read over it)")
	switch inv.command {
	case "rewrap":
		flags.BoolVar(&inv.tagUntagged, "tag-untagged", false, "rewrap: tag the data keys that have no tag (made "+
			"before spec 003) - once, at the upgrade: you vouch for the store as it is")
	case "reseal":
		flags.BoolVar(&inv.rotate, "rotate", false, "reseal: a new active data key first (one that leaked: the rows "+
			"leave it too)")
		flags.BoolVar(&inv.retire, "retire", false, "reseal: then delete the data keys no row uses, superseded longer "+
			"than keys.cache_ttl ago")
	case "refs":
		flags.BoolVar(&inv.resolve, "resolve", false, "refs: read each admitted reference too, and list those that "+
			"do not resolve (the value is never printed)")
	}
	if err := flags.Parse(args); err != nil {
		return inv, err
	}
	if flags.NArg() > 0 {
		// `tresor-server -config x rewrap` must not start the service: the command comes first
		return inv, fmt.Errorf("unexpected arguments %q (usage: tresor-server [rewrap | refs | mac | reseal] -config <file>, or tresor-server seed -url ...)", flags.Args())
	}
	return inv, nil
}

// rewrap wraps every data key under the KEK's current version (spec 002): after a rotation of the KEK, its
// old versions can then be retired. No sealed value is touched. It runs next to the service, whose data keys
// it changes compare-and-set.
func rewrap(configPath string, tagUntagged bool, log *slog.Logger) error {
	cfg, _, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if cfg.State.Kind == "sqlite" {
		// a wrong path must not create an empty database
		if _, err := os.Stat(cfg.State.Path); err != nil {
			return fmt.Errorf("state.path: %w", err)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, _, err := openState(ctx, cfg, log, false)
	if err != nil {
		return err
	}
	defer st.Close()
	sealed, ok := st.(interface{ Envelope() *keys.Envelope })
	if !ok {
		return fmt.Errorf("state.kind %s keeps nothing at rest: nothing to rewrap", cfg.State.Kind)
	}
	n, err := sealed.Envelope().Rewrap(ctx, tagUntagged, func(id string) {
		log.Warn("a data key with no tag was tagged (--tag-untagged)", "data_key", id)
	})
	if err != nil {
		return err // SQLite: rewrap needs no lease - the data keys are compare-and-set
	}
	log.Info("data keys rewrapped under the KEK's current version", "count", n)
	return nil
}

// fillMACs gives every row of a SQL store with no MAC one (spec 014: tresor-server mac), once, after the
// upgrade and before state.mac is turned on: the operator vouches for the database as it is.
func fillMACs(configPath string, log *slog.Logger) error {
	cfg, _, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if cfg.State.Kind != "sqlite" && cfg.State.Kind != "postgres" && cfg.State.Kind != "sqlserver" {
		return fmt.Errorf("state.kind %s: tresor-server mac is for the SQL stores", cfg.State.Kind)
	}
	if cfg.State.Kind == "sqlite" {
		if _, err := os.Stat(cfg.State.Path); err != nil {
			return fmt.Errorf("state.path: %w", err)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	off := false
	cfg.State.MAC = &off // the rows with none are read, to be filled
	st, _, err := openState(ctx, cfg, log, false)
	if err != nil {
		return err
	}
	defer st.Close()
	filled, skipped, err := st.(*sqlstore.Store).FillMACs(ctx)
	if errors.Is(err, state.ErrUnavailable) && cfg.State.Kind == "sqlite" {
		return errors.New("the SQLite database is held by a serving replica: stop the service, run tresor-server mac, start it")
	}
	if err != nil {
		return err
	}
	log.Info("rows given a MAC", "filled", filled, "skipped", skipped)
	if skipped > 0 {
		return fmt.Errorf("%d rows could not be given a MAC (named above): with the checks on (the default), the start is refused", skipped)
	}
	log.Info("start the service: the checks are on by default (state.mac)")
	return nil
}

// reseal moves every row to the active data key (spec 018: tresor-server reseal), a new one first with rotate,
// and with retire deletes the data keys nothing uses any more. It runs next to the service (every change is
// compare-and-set); on SQLite with the service stopped.
func reseal(configPath string, rotate, retire bool, log *slog.Logger) error {
	cfg, _, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if cfg.State.Kind == "sqlite" {
		if _, err := os.Stat(cfg.State.Path); err != nil {
			return fmt.Errorf("state.path: %w", err)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, _, err := openState(ctx, cfg, log, false)
	if err != nil {
		return err
	}
	defer st.Close()
	rs, ok := st.(state.Resealer)
	sealed, enveloped := st.(interface{ Envelope() *keys.Envelope })
	if !ok || !enveloped {
		return fmt.Errorf("state.kind %s keeps nothing at rest: nothing to reseal", cfg.State.Kind)
	}
	env := sealed.Envelope()
	// the store first, before anything is written (SQLite: a serving replica's lease)
	if _, err := rs.DataKeysInUse(ctx); err != nil {
		return unheld(cfg, err)
	}
	if rotate {
		id, err := env.Rotate(ctx)
		if err != nil {
			return unheld(cfg, err)
		}
		log.Info("a new active data key", "data_key", id)
	}
	moved, skipped, err := rs.Reseal(ctx)
	if err != nil {
		return unheld(cfg, err)
	}
	log.Info("rows moved to the active data key", "moved", moved, "skipped", skipped)
	if retire {
		inUse, err := rs.DataKeysInUse(ctx)
		if err != nil {
			return err
		}
		kept, err := env.Retire(ctx, inUse)
		n, left := 0, 0
		for _, k := range kept { // what was done, even when a delete then failed
			if k.Reason == "" {
				n++
				log.Info("a data key retired", "data_key", k.ID)
			} else {
				left++
				log.Warn("a data key kept", "data_key", k.ID, "reason", k.Reason)
			}
		}
		if err != nil {
			return err
		}
		log.Info("data keys retired", "count", n, "kept", left)
		if left > 0 {
			log.Warn("data keys are still stored: run tresor-server reseal -retire again once their reasons are past")
		}
	}
	if skipped > 0 {
		return fmt.Errorf("%d rows could not be moved (named above): their data keys are kept", skipped)
	}
	return nil
}

// keysView is the data keys' state (spec 019): how many, how old, the rows behind the active one and the keys
// no row uses.
func keysView(ctx context.Context, env *keys.Envelope, rs state.Resealer) (*api.KeysView, error) {
	st, err := env.Status(ctx)
	if err != nil {
		return nil, err
	}
	inUse, err := rs.DataKeysInUse(ctx)
	if err != nil {
		return nil, err
	}
	behind, err := rs.RowsBehind(ctx, st.ActiveID)
	if err != nil {
		return nil, err
	}
	v := &api.KeysView{Stored: len(st.IDs), RowsBehind: behind}
	now := time.Now()
	if !st.Active.IsZero() {
		v.ActiveAge = int64(now.Sub(st.Active).Seconds())
	}
	if !st.Oldest.IsZero() {
		v.OldestAge = int64(now.Sub(st.Oldest).Seconds())
	}
	for _, id := range st.IDs {
		if id != st.ActiveID && !inUse[id] {
			v.Unused++
		}
	}
	return v, nil
}

// unheld says what a SQLite store held by a serving replica means for a command.
func unheld(cfg *config.Config, err error) error {
	if errors.Is(err, state.ErrUnavailable) && cfg.State.Kind == "sqlite" {
		return errors.New("the SQLite database is held by a serving replica: stop the service, run the command, start it")
	}
	return err
}

// openState opens the configured store, and the readiness checks it brings (the KEK's). readOnly (refs, spec
// 009): a SQL store neither migrated nor leased; the Kubernetes store writes nothing at its open anyway.
func openState(ctx context.Context, cfg *config.Config, log *slog.Logger, readOnly bool) (state.Store, []health.Check, error) {
	switch cfg.State.Kind {
	case "memory":
		return memory.New(), nil, nil
	case "sqlite":
		wrapper, previous, err := keyWrapper(ctx, cfg)
		if err != nil {
			return nil, nil, err
		}
		st, err := sqlstore.OpenSQLite(ctx, cfg.State.Path, wrapper, sqlstore.Options{Log: log,
			Keys: keys.Options{DataKeyMaxAge: cfg.Keys.DataKeyMaxAge, CacheTTL: cfg.Keys.CacheTTL}, ReadOnly: readOnly, MAC: cfg.State.MACOn()})
		if err != nil {
			return nil, nil, err
		}
		return st, append([]health.Check{{Name: "keys", Run: st.Envelope().Check}}, previous...), nil
	case "postgres", "sqlserver":
		wrapper, previous, err := keyWrapper(ctx, cfg)
		if err != nil {
			return nil, nil, err
		}
		open, scope := sqlstore.OpenPostgres, sqlstore.ScopePostgres
		if cfg.State.Kind == "sqlserver" {
			open, scope = sqlstore.OpenSQLServer, sqlstore.ScopeSQLServer
		}
		login, err := databaseLogin(cfg, scope)
		if err != nil {
			return nil, nil, err
		}
		st, err := open(ctx, cfg.State.DSN, login, cfg.State.MaxOpenConns, wrapper, sqlstore.Options{
			Log: log, Keys: keys.Options{DataKeyMaxAge: cfg.Keys.DataKeyMaxAge, CacheTTL: cfg.Keys.CacheTTL}, ReadOnly: readOnly, MAC: cfg.State.MACOn(),
			SetRole: stateSetRole(cfg)})
		if err != nil {
			return nil, nil, err
		}
		return st, append([]health.Check{{Name: "keys", Run: st.Envelope().Check}}, previous...), nil
	case "kubernetes":
		wrapper, previous, err := keyWrapper(ctx, cfg)
		if err != nil {
			return nil, nil, err
		}
		rc, err := kube.Config()
		if err != nil {
			return nil, nil, err
		}
		ns, err := kube.Namespace(cfg.State.Namespace)
		if err != nil {
			return nil, nil, err
		}
		st, err := kubestore.Open(ctx, rc, wrapper, kubestore.Options{Namespace: ns, Instance: cfg.State.Instance, Log: log,
			Keys: keys.Options{DataKeyMaxAge: cfg.Keys.DataKeyMaxAge, CacheTTL: cfg.Keys.CacheTTL}})
		if err != nil {
			return nil, nil, err
		}
		log.Info("state in the Kubernetes API", "namespace", ns)
		return st, append([]health.Check{{Name: "keys", Run: st.Envelope().Check}}, previous...), nil
	}
	return nil, nil, fmt.Errorf("state.kind %s is not built in", cfg.State.Kind)
}

// purgeGrants removes expired delegation grants, with their sealed tokens, every minute: nothing of a grant
// stays at rest past its expiry.
func purgeGrants(ctx context.Context, st state.Store, log *slog.Logger) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := st.Delegations().Purge(ctx, time.Now()); err != nil && !errors.Is(err, state.ErrUnavailable) {
				log.Warn("expired delegation grants were not purged", "error", err.Error())
			}
		}
	}
}

// databaseLogin is how the service logs in to its database server: an Entra token, or a password.
func databaseLogin(cfg *config.Config, scope string) (sqlstore.Login, error) {
	if cfg.State.Auth == "gcp" {
		creds, err := gcpid.Credentials(context.Background(), cfg.GCP.StaticCredentials == "allow", sqlstore.ScopeCloudSQL)
		if err != nil {
			return nil, err
		}
		return sqlstore.GCPLogin{Tokens: creds.TokenSource}, nil
	}
	if cfg.State.Auth == "aws" {
		pc, err := pgconn.ParseConfig(cfg.State.DSN)
		if err != nil {
			return nil, errors.New("state.dsn does not parse") // pgconn's error may quote the DSN
		}
		if pc.TLSConfig == nil {
			return nil, errors.New("state.auth: aws needs TLS (sslmode=verify-full and the RDS CA): RDS takes an IAM token over TLS only")
		}
		ac, err := awsOf(cfg.AWS)
		if err != nil {
			return nil, err
		}
		return sqlstore.AWSLogin{Endpoint: net.JoinHostPort(pc.Host, strconv.Itoa(int(pc.Port))), Region: cfg.AWS.Region,
			User: pc.User, Credentials: ac.Credentials}, nil
	}
	if cfg.State.Auth == "vault" {
		return vaultDatabaseLogin(cfg)
	}
	if cfg.State.Auth == "entra" {
		cred, err := azure.Credential(azure.Identity{Kind: cfg.Azure.Identity, ClientID: cfg.Azure.ClientID})
		if err != nil {
			return nil, err
		}
		return sqlstore.EntraLogin{Credential: cred, Scope: scope}, nil
	}
	if ref := cfg.State.PasswordRef; ref != "" {
		r, err := passwordResolver(cfg, ref)
		if err != nil {
			return nil, err
		}
		return sqlstore.RefLogin{Resolve: func(ctx context.Context) (string, error) { return r.ResolveOne(ctx, ref) }}, nil
	}
	return sqlstore.PasswordLogin{Env: cfg.State.PasswordEnv, File: cfg.State.PasswordFile}, nil
}

// stateSetRole is the group role each connection sets (state.vault.set_role, spec 027), or "".
func stateSetRole(cfg *config.Config) string {
	if cfg.State.Vault == nil {
		return ""
	}
	return cfg.State.Vault.SetRole
}

// vaultDatabaseLogin is a database secrets engine's credentials (spec 027): <mount>/creds/<role> through the vault:
// connection, or a named vault source's.
func vaultDatabaseLogin(cfg *config.Config) (sqlstore.Login, error) {
	sv := cfg.State.Vault
	var client *vault.Client
	var err error
	if sv.Source != "" {
		src, _ := cfg.Source(sv.Source)
		client, err = vaultOf(cfg, src)
	} else {
		client, err = vaultClient(cfg)
	}
	if err != nil {
		return nil, err
	}
	path := sv.Mount + "/creds/" + sv.Role
	return &sqlstore.VaultLogin{Now: time.Now, Fetch: func(ctx context.Context) (sqlstore.VaultCredentials, error) {
		var out struct {
			LeaseDuration int64 `json:"lease_duration"`
			Data          struct {
				Username string `json:"username"`
				Password string `json:"password"`
			} `json:"data"`
		}
		if err := client.Do(ctx, http.MethodGet, path, nil, &out); err != nil {
			return sqlstore.VaultCredentials{}, fmt.Errorf("%s: %w", path, err)
		}
		slog.Info("database credentials from Vault", "path", path, "lease", (time.Duration(out.LeaseDuration) * time.Second).String())
		return sqlstore.VaultCredentials{User: out.Data.Username, Password: out.Data.Password,
			Lease: time.Duration(out.LeaseDuration) * time.Second}, nil
	}}, nil
}

// passwordResolver reads the database's password reference, and nothing else: its source's allowlist is that
// one place (outside material's, config checks). Its source may be a named one (spec 008): that one's connection.
func passwordResolver(cfg *config.Config, ref string) (*material.Resolver, error) {
	scheme, rest, _ := strings.Cut(strings.TrimPrefix(ref, material.Prefix), "://")
	s, ok := cfg.Source(scheme)
	if !ok {
		return nil, fmt.Errorf("state.password_ref: no source is named %s", scheme)
	}
	switch s.Kind {
	case "k8s":
		parts := strings.Split(rest, "/")
		if len(parts) != 3 {
			return nil, errors.New("state.password_ref: ref+k8s://<namespace>/<secret>/<key>")
		}
		allow := []k8ssource.Allow{{Namespace: parts[0], Prefixes: []string{parts[1]}}}
		if _, err := checkedPassword(material.New(k8ssource.NewWithGetter(allow, nil)), ref); err != nil {
			return nil, err // before reaching for the API
		}
		rc, err := kube.Config()
		if err != nil {
			return nil, err
		}
		src, err := k8ssource.New(allow, rc)
		if err != nil {
			return nil, err
		}
		return material.New(src), nil
	case "vault":
		where, _, _ := strings.Cut(rest, "#")
		mount, path, _ := strings.Cut(where, "/")
		v, err := vaultOf(cfg, s)
		if err != nil {
			return nil, err
		}
		return checkedPassword(material.New(vaultkv.New(v, []vaultkv.Allow{{Mount: mount, Prefixes: []string{path}}}, 0).Named(s.Name)), ref)
	case "azkv":
		parts := strings.Split(rest, "/")
		if len(parts) < 2 {
			return nil, fmt.Errorf("state.password_ref: ref+%s://<vault>/<secret>[/<version>]", s.Name)
		}
		cred, err := azureOf(s.Azure)
		if err != nil {
			return nil, err
		}
		return checkedPassword(material.New(azkvsource.New([]azkvsource.Allow{{Vault: parts[0], Prefixes: []string{parts[1]}}}, cred,
			azkvsource.Options{DNSSuffix: s.AzKV.DNSSuffix}).Named(s.Name)), ref)
	case "aws":
		name, _, _ := strings.Cut(rest, "?")
		name, _, _ = strings.Cut(name, "#")
		if name == "" {
			return nil, fmt.Errorf("state.password_ref: ref+%s://<secret>[#<field>]", s.Name)
		}
		ac, err := awsOf(s.AWS)
		if err != nil {
			return nil, err
		}
		// that one reference only: the allowlist is its name, and the resolver resolves nothing else
		return checkedPassword(material.New(awssm.New(secretsmanager.NewFromConfig(ac), []string{name}, false, 0).Named(s.Name)), ref)
	case "gcp":
		parts := strings.Split(rest, "/")
		if len(parts) < 2 {
			return nil, fmt.Errorf("state.password_ref: ref+%s://<project>/<secret>[/<version>]", s.Name)
		}
		if _, err := checkedPassword(material.New(gcpsm.New(nil, []gcpsm.Allow{{Project: parts[0], Prefixes: []string{parts[1]}}}, 0).Named(s.Name)), ref); err != nil {
			return nil, err // before reaching for the API
		}
		sm, err := gcpSecrets(cfg)
		if err != nil {
			return nil, err
		}
		return material.New(gcpsm.New(sm, []gcpsm.Allow{{Project: parts[0], Prefixes: []string{parts[1]}}}, 0).Named(s.Name)), nil
	}
	return nil, fmt.Errorf("state.password_ref: a %s source", s.Kind)
}

// checkedPassword: the password reference parses, at start - not at the first connection.
func checkedPassword(r *material.Resolver, ref string) (*material.Resolver, error) {
	if !r.Admits(ref) {
		return nil, errors.New("state.password_ref does not parse: ref+k8s://<namespace>/<secret>/<key>, " +
			"ref+azkv://<vault>/<secret>[/<version>], ref+vault://<mount>/<path>#<field>, ref+aws://<secret>[#<field>] or ref+gcp://<project>/<secret>[/<version>] (or a named source's)")
	}
	return r, nil
}

// azureOf is an identity's credential.
func azureOf(a config.Azure) (azcore.TokenCredential, error) {
	return azure.Credential(azure.Identity{Kind: a.Identity, ClientID: a.ClientID, TenantID: a.TenantID})
}

// vaultOf is a source's Vault client: the process's own for the top-level vault:, one of its own for a named
// source's vault: block (spec 008).
func vaultOf(cfg *config.Config, s config.Source) (*vault.Client, error) {
	if !s.OwnConnection {
		return vaultClient(cfg)
	}
	return newVaultClient(s.Vault)
}

// materialResolver is where references may read (material:), or nil: then every reference is refused.
func materialResolver(cfg *config.Config) (*material.Resolver, error) {
	var sources []material.Source
	for _, s := range cfg.Sources() {
		switch s.Kind {
		case "azkv":
			cred, err := azureOf(s.Azure)
			if err != nil {
				return nil, fmt.Errorf("material (%s): %w", s.Name, err)
			}
			var allow []azkvsource.Allow
			for _, a := range s.AzKV.Allow {
				if len(a.Prefixes) == 0 && len(a.Keys) == 0 && len(a.SignKeys) > 0 {
					continue // an entry of sign_keys only (spec 046) admits no secret
				}
				allow = append(allow, azkvsource.Allow{Vault: a.Vault, Prefixes: a.Prefixes, Keys: a.Keys})
			}
			sources = append(sources, traced.Source(azkvsource.New(allow, cred,
				azkvsource.Options{DNSSuffix: s.AzKV.DNSSuffix, CacheTTL: s.AzKV.CacheTTL,
					ReservedKeys: cfg.ServiceKeys()}).Named(s.Name)))
		case "k8s":
			// the service's own namespace holds its own credentials (a local KEK, a password, a client secret):
			// never readable by a reference
			if own, err := kube.Namespace(cfg.State.Namespace); err == nil {
				for _, a := range s.K8s.Allow {
					if a.Namespace == own {
						return nil, fmt.Errorf("material.k8s.allow names %s, the service's own namespace: its credentials are "+
							"there - keep the Secrets references read in another", own)
					}
				}
			}
			rc, err := kube.Config()
			if err != nil {
				return nil, err
			}
			allow := make([]k8ssource.Allow, len(s.K8s.Allow))
			for i, a := range s.K8s.Allow {
				allow[i] = k8ssource.Allow{Namespace: a.Namespace, Prefixes: a.Prefixes}
			}
			src, err := k8ssource.New(allow, rc)
			if err != nil {
				return nil, err
			}
			sources = append(sources, traced.Source(src))
		case "vault":
			v, err := vaultOf(cfg, s)
			if err != nil {
				return nil, fmt.Errorf("material (%s): %w", s.Name, err)
			}
			allow := make([]vaultkv.Allow, len(s.VaultAllow.Allow))
			for i, a := range s.VaultAllow.Allow {
				allow[i] = vaultkv.Allow{Mount: a.Mount, Prefixes: a.Prefixes}
			}
			sources = append(sources, traced.Source(vaultkv.New(v, allow, s.VaultAllow.CacheTTL).Named(s.Name)))
		case "aws":
			ac, err := awsOf(s.AWS)
			if err != nil {
				return nil, fmt.Errorf("material (%s): %w", s.Name, err)
			}
			prefixes, all := s.AWSAllow.Prefixes()
			sources = append(sources, traced.Source(awssm.New(secretsmanager.NewFromConfig(ac), prefixes, all, s.AWSAllow.CacheTTL).Named(s.Name)))
		case "gcp":
			sm, err := gcpSecrets(cfg)
			if err != nil {
				return nil, fmt.Errorf("material (%s): %w", s.Name, err)
			}
			var allow []gcpsm.Allow
			for _, a := range s.GCPAllow.Allow {
				if len(a.Prefixes) == 0 && len(a.SignKeys) > 0 {
					continue // an entry of sign_keys only (spec 046) admits no secret
				}
				allow = append(allow, gcpsm.Allow{Project: a.Project, Prefixes: a.Prefixes})
			}
			sources = append(sources, traced.Source(gcpsm.New(sm, allow, s.GCPAllow.CacheTTL).Named(s.Name)))
		}
	}
	if len(sources) == 0 {
		return nil, nil
	}
	return material.New(sources...), nil
}

// signStores are the cloud key stores sign uses (spec 046): the place each kind's made keys are in (configured
// whether or not sign.keys names it now: keys made there keep signing), and each source whose allowlist names keys.
func signStores(cfg *config.Config) ([]api.Option, error) {
	var opts []api.Option
	if v := cfg.Sign.AzKV; v.Vault != "" {
		cred, err := azureOf(cfg.Azure)
		if err != nil {
			return nil, fmt.Errorf("sign.azkv: %w", err)
		}
		ops, err := sign.AzKVClient(azkvURL(v.Vault, cfg.Material.AzKV.DNSSuffix), cred)
		if err != nil {
			return nil, fmt.Errorf("sign.azkv: %w", err)
		}
		opts = append(opts, api.WithSignMaker(config.SignKeysAzKV, sign.AzKVMaker{Ops: ops, HSM: v.HSM}))
	}
	// Cloud KMS: made keys in the key ring given whole
	if g := cfg.Sign.GCP; g.KeyRing != "" {
		c, err := gcpKMS(cfg)
		if err != nil {
			return nil, fmt.Errorf("sign.gcp: %w", err)
		}
		opts = append(opts, api.WithSignMaker(config.SignKeysGCP, sign.GCPMaker{KMS: sign.GCPClient{KeyManagementClient: c},
			KeyRing: g.KeyRingName(), HSM: g.HSM}))
	}
	// AWS KMS: made keys found by their tag, in sign.aws.region - wired whenever it is set, so keys made there keep
	// signing whatever sign.keys names; the account they are in, for the sources' tag check
	madeAccount := ""
	if cfg.Sign.AWS.Region != "" {
		a := cfg.AWS
		a.Region = cfg.Sign.AWS.Region
		ac, err := awsOf(a)
		if err != nil {
			return nil, fmt.Errorf("sign.aws: %w", err)
		}
		id, err := sts.NewFromConfig(ac).GetCallerIdentity(context.Background(), &sts.GetCallerIdentityInput{})
		if err != nil {
			return nil, fmt.Errorf("sign.aws: the service's AWS account: %w", err)
		}
		madeAccount = aws.ToString(id.Account)
		opts = append(opts, api.WithSignMaker(config.SignKeysAWS, sign.AWSMaker{KMS: kms.NewFromConfig(ac), Tag: cfg.Sign.AWS.TagOr()}))
	}
	for _, s := range cfg.Sources() {
		if s.Kind == "aws" {
			if keys := s.AWSAllow.SignKeyPrefixes(); len(keys) > 0 {
				ac, err := awsOf(s.AWS)
				if err != nil {
					return nil, fmt.Errorf("material (%s): %w", s.Name, err)
				}
				reserved, _ := cfg.ServiceKMSKeys()
				opts = append(opts, api.WithSignSource(s.Name, sign.AWSSource{KMS: kms.NewFromConfig(ac), Allow: keys, Reserved: reserved,
					MadeAccount: madeAccount, Tag: cfg.Sign.AWS.TagOr()}))
			}
			continue
		}
		if s.Kind == "gcp" {
			var allow []sign.GCPAllow
			for _, a := range s.GCPAllow.Allow {
				if len(a.SignKeys) > 0 {
					allow = append(allow, sign.GCPAllow{Project: a.Project, Keys: a.SignKeys})
				}
			}
			if len(allow) > 0 {
				c, err := gcpKMS(cfg)
				if err != nil {
					return nil, fmt.Errorf("material (%s): %w", s.Name, err)
				}
				_, reserved := cfg.ServiceKMSKeys()
				made := ""
				if cfg.Sign.GCP.KeyRing != "" {
					made = cfg.Sign.GCP.KeyRingName()
				}
				opts = append(opts, api.WithSignSource(s.Name, sign.GCPSource{KMS: sign.GCPClient{KeyManagementClient: c},
					Allow: allow, Made: made, Reserved: reserved}))
			}
			continue
		}
		if s.Kind != "azkv" {
			continue
		}
		var allow []sign.AzKVAllow
		for _, a := range s.AzKV.Allow {
			if len(a.SignKeys) > 0 { // sign's own keys, apart from unwrap's (a 0.11.0 setting keeps its meaning)
				allow = append(allow, sign.AzKVAllow{Vault: a.Vault, Keys: a.SignKeys})
			}
		}
		if len(allow) == 0 {
			continue
		}
		cred, err := azureOf(s.Azure)
		if err != nil {
			return nil, fmt.Errorf("material (%s): %w", s.Name, err)
		}
		suffix := s.AzKV.DNSSuffix
		var mu sync.Mutex
		clients := map[string]sign.AzKVOps{} // one client a vault, kept: its challenge answered once
		opts = append(opts, api.WithSignSource(s.Name, sign.AzKVSource{
			Ops: func(vault string) (sign.AzKVOps, error) {
				mu.Lock()
				defer mu.Unlock()
				if c := clients[vault]; c != nil {
					return c, nil
				}
				c, err := sign.AzKVClient(azkvURL(vault, suffix), cred)
				if err == nil {
					clients[vault] = c
				}
				return c, err
			},
			Allow:    allow,
			Reserved: sign.AzKVReserved(cfg.ServiceKeys()),
			Made:     cfg.Sign.AzKV.VaultName(),
		}))
	}
	return opts, nil
}

// azkvURL is a vault's URL: as given when it is one, else https://<name><suffix> (default .vault.azure.net).
func azkvURL(vault, suffix string) string {
	if strings.HasPrefix(vault, "https://") {
		return strings.TrimSuffix(vault, "/")
	}
	if suffix == "" {
		suffix = ".vault.azure.net"
	}
	if !strings.HasPrefix(suffix, ".") {
		suffix = "." + suffix
	}
	return "https://" + strings.ToLower(vault) + suffix
}

// keyWrapper is the configured KEK, traced (spec 005).
// keyWrapper is the configured KEK, chained with the previous ones (spec 011: they unwrap, never wrap), traced;
// and a readiness check per previous KEK - values under it would not open while it does not answer.
func keyWrapper(ctx context.Context, cfg *config.Config) (keys.KeyWrapper, []health.Check, error) {
	current, err := kekOf(cfg, cfg.Keys.Current())
	if err != nil {
		return nil, nil, err
	}
	var previous []keys.KeyWrapper
	var checks []health.Check
	for i, p := range cfg.Keys.Previous {
		w, err := kekOf(cfg, p)
		if err != nil {
			return nil, nil, fmt.Errorf("keys.previous[%d]: %w", i, err)
		}
		previous = append(previous, w)
		// a round trip, not a cached id: the root needs the operation data keys under it are checked with
		// (Transit's hmac, Key Vault's sign), so a previous KEK the service may not use is not ready
		checks = append(checks, health.Check{Name: fmt.Sprintf("keys.previous[%d]", i), Run: func(ctx context.Context) error {
			id, err := w.Current(ctx)
			if err == nil {
				_, err = w.Root(ctx, id)
			}
			return err
		}})
	}
	// bounded: a KEK that does not answer is not judged here (readiness reports it), and must not hold the start
	// past the liveness probe; a duplicate missed then is still refused at its first unwrap (two owners)
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := keys.Distinct(dctx, current, previous...); err != nil {
		return nil, nil, err
	}
	return traced.Wrapper(keys.Chain(current, previous...)), checks, nil
}

func kekOf(cfg *config.Config, k config.KEK) (keys.KeyWrapper, error) {
	switch {
	case k.Kind == "local" && k.KeyEnv != "":
		return local.FromEnv(k.KeyEnv)
	case k.Kind == "local":
		return local.FromFile(k.KeyFile)
	case k.Kind == "vault":
		v, err := vaultClient(cfg)
		if err != nil {
			return nil, err
		}
		return vaultkek.New(v, k.Mount, k.Key)
	case k.Kind == "azurekeyvault":
		cred, err := azure.Credential(azure.Identity{Kind: cfg.Azure.Identity, ClientID: cfg.Azure.ClientID})
		if err != nil {
			return nil, err
		}
		return azurekeyvault.New(k.Key, cred)
	case k.Kind == "awskms":
		ac, err := awsOf(cfg.AWS)
		if err != nil {
			return nil, err
		}
		return awskms.New(kms.NewFromConfig(ac), k.Key, k.MacKey)
	case k.Kind == "gcpkms":
		c, err := gcpKMS(cfg)
		if err != nil {
			return nil, err
		}
		return gcpkms.New(c, k.Key, k.MacKey)
	}
	return nil, fmt.Errorf("keys.kind %s is not built in", k.Kind)
}

// previousKEKs names the previous KEKs for the console: their kind and where they are, never key material.
func previousKEKs(cfg *config.Config) []map[string]string {
	out := []map[string]string{}
	for _, p := range cfg.Keys.Previous {
		where := p.Key
		switch {
		case p.Kind == "vault":
			where = p.Mount + "/" + p.Key
		case p.KeyFile != "":
			where = "file " + p.KeyFile
		case p.KeyEnv != "":
			where = "variable " + p.KeyEnv
		}
		out = append(out, map[string]string{"kind": p.Kind, "key": where})
	}
	return out
}

func serve(configPath string, log *slog.Logger) error {
	if err := fipsOnly(fips140.Enforced()); err != nil {
		return err
	}
	cfg, fromEnv, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if len(fromEnv) > 0 {
		log.Info("configuration from the environment", "variables", fromEnv) // names, never values
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// spec 005: OpenTelemetry from the environment (nothing exported without an endpoint); flushed at the end
	flush, err := telemetry.Setup(ctx, telemetry.Options{Version: version, Traces: cfg.Telemetry.TracesOn()})
	if err != nil {
		return err
	}
	defer func() {
		done, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := flush(done); err != nil {
			log.Warn("telemetry was not flushed", "error", err.Error())
		}
	}()

	st, stateChecks, err := openState(ctx, cfg, log, false)
	if err != nil {
		return err
	}
	if cfg.State.MAC != nil && !*cfg.State.MAC && cfg.State.SQL() {
		log.Warn("state.mac is false: the rows' MACs are not checked - a database writer can change who may use what unseen (spec 014)")
	}
	defer st.Close()
	verifier := auth.NewVerifier(cfg.Issuers)
	resolver, err := materialResolver(cfg)
	if err != nil {
		return err
	}
	// the sources' own parse, beside config's: the database's password is no administrator's to read
	// every source of the kind: another may admit the same place, on the same server or vault (spec 008)
	if ref := cfg.State.PasswordRef; ref != "" {
		scheme, where, _ := strings.Cut(strings.TrimPrefix(ref, material.Prefix), "://")
		s, ok := cfg.Source(scheme)
		if !ok {
			return fmt.Errorf("state.password_ref: no source is named %s", scheme)
		}
		if resolver.AdmitsPlace(s.Kind, where) {
			return errors.New("state.password_ref is within material's allowlist: an administrator could read the database's password")
		}
	}
	level, err := audit.ParseLevel(cfg.Audit.Level)
	if err != nil {
		return err
	}
	exchange, exchangeChecks, err := exchangeAuth(ctx, cfg)
	if err != nil {
		return err
	}
	ids, err := identities(ctx, cfg)
	if err != nil {
		return err
	}
	opts := []api.Option{api.WithMaterial(resolver), api.WithAudit(audit.New(level, os.Stdout)),
		api.WithExchangeAuth(exchange), api.WithIdentities(ids)}
	// spec 045: Transit for the signing keys the service makes there, and those an operator made it may use
	if cfg.Sign.KeysOr() == config.SignKeysTransit || len(cfg.Sign.Transit.Allow) > 0 {
		v, err := vaultClient(cfg)
		if err != nil {
			return fmt.Errorf("sign: %w", err)
		}
		opts = append(opts, api.WithSignTransit(v))
	}
	// spec 046: the cloud stores - the places of the keys the service makes, and the sources' keys made outside
	signOpts, err := signStores(cfg)
	if err != nil {
		return err
	}
	opts = append(opts, signOpts...)
	var checker *health.Checker // made below: the console asks it at each request
	if cfg.UI.On() {
		c := api.Console{UI: consoleHandler(cfg), Version: version,
			Ready: func() (bool, map[string]string) { return checker.Ready() }}
		if sealed, ok := st.(interface{ Envelope() *keys.Envelope }); ok {
			c.KEK = sealed.Envelope().Current
			c.PreviousKEKs = previousKEKs(cfg)
			if rs, ok := st.(state.Resealer); ok {
				c.Keys = func(ctx context.Context) (*api.KeysView, error) { return keysView(ctx, sealed.Envelope(), rs) }
			}
		}
		opts = append(opts, api.WithConsole(c))
	}
	srv, err := api.New(ctx, cfg, verifier, traced.Store(st), log, opts...)
	if err != nil {
		return err
	}
	// spec 019: the data keys' state as gauges, counted every 10 minutes, when metrics are exported
	if sealed, ok := st.(interface{ Envelope() *keys.Envelope }); ok && telemetry.MetricsOn() {
		if rs, ok := st.(state.Resealer); ok {
			if err := telemetry.ObserveKeys(ctx, 10*time.Minute, func(ctx context.Context) (telemetry.KeysSample, error) {
				v, err := keysView(ctx, sealed.Envelope(), rs)
				if err != nil {
					return telemetry.KeysSample{}, err
				}
				return telemetry.KeysSample{Stored: v.Stored, RowsBehind: v.RowsBehind,
					OldestAge: time.Duration(v.OldestAge) * time.Second}, nil
			}, func(err error) { log.Warn("the data keys' gauges: not read", "error", err.Error()) }); err != nil {
				return err
			}
		}
	}
	checks := append([]health.Check{{Name: "state", Run: st.Ping}}, stateChecks...)
	checks = append(checks, exchangeChecks...)
	for _, iss := range verifier.Issuers() {
		checks = append(checks, health.Check{
			Name: "issuer " + iss,
			Run:  func(ctx context.Context) error { return verifier.CheckIssuer(ctx, iss) },
			Soft: func() bool { return verifier.Answered(iss) },
		})
	}
	// spec 029: the certificate and key read again when they change (a renewal in place); a bad new pair leaves the
	// old one serving, and readiness says so (degraded: restarting would not help)
	var certs *tlsreload.Reloader
	if cfg.TLS.Cert != "" {
		if certs, err = tlsreload.New(cfg.TLS.Cert, cfg.TLS.Key, log); err != nil {
			return err
		}
		go certs.Watch(ctx, 30*time.Second)
		checks = append(checks, health.Check{Name: "tls", Run: certs.Check, Soft: func() bool { return true }})
	}
	checker = health.New(log, readyInterval, checks...)
	checker.Start(ctx)
	go purgeGrants(ctx, st, log)

	mux := http.NewServeMux()
	checker.Register(mux) // outside the protocol's routes, and outside public_url's path
	mux.Handle("/", srv.Handler())
	server := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	if certs != nil {
		server.TLSConfig = &tls.Config{GetCertificate: certs.GetCertificate, MinVersion: tls.VersionTLS12}
	}
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	log.Info("tresor-server listening", "version", version, "listen", listener.Addr().String(), "api", cfg.PublicURL,
		"tls", cfg.TLS.Cert != "", "tls_offload", cfg.TLS.Offload, "state", cfg.State.Kind)

	errs := make(chan error, 1)
	go func() {
		if cfg.TLS.Cert != "" {
			errs <- server.ServeTLS(listener, "", "") // the reloader's pair (spec 029)
		} else {
			errs <- server.Serve(listener)
		}
	}()
	select {
	case err := <-errs:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		checker.Drain() // unready first: the platform stops sending requests here
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
}

// consoleHandler serves the console's build (spec 010), told how people sign in: the issuers with a public client.
func consoleHandler(cfg *config.Config) http.Handler {
	c := console.Config{API: strings.TrimRight(cfg.PublicURL, "/"), Environment: cfg.UI.Environment,
		FrameAncestors: cfg.UI.FrameAncestors, ConnectSrc: cfg.UI.ConnectSrc}
	if u, err := url.Parse(cfg.PublicURL); err == nil {
		c.BasePath = strings.TrimRight(u.Path, "/")
	}
	for _, is := range cfg.Issuers {
		if is.ClientID != "" {
			c.Issuers = append(c.Issuers, console.Issuer{Issuer: is.Issuer, ClientID: is.ClientID, Scopes: is.Scopes,
				Audience: is.Audience, AudienceParameter: is.AudienceParameter})
		}
	}
	return console.Handler(c)
}

// exchangeAuth is how the service logs in at each issuer's token endpoint with no client secret (spec 006),
// by issuer and client (its own, its sessions audience's: spec 050), and a readiness check per client that makes
// an assertion - degraded, not unready, when it fails: only what is minted there depends on it. A client with
// client_auth: secret is not in it.
func exchangeAuth(ctx context.Context, cfg *config.Config) (map[api.ExchangeKey]mint.ClientAuth, []health.Check, error) {
	out := map[api.ExchangeKey]mint.ClientAuth{}
	var checks []health.Check
	add := func(is config.Issuer, ex *config.ExchangeClient, sessions bool, check string) error {
		if ex == nil || ex.ClientAuth == "secret" {
			return nil
		}
		aud := clientauth.Audience{Issuer: is.Issuer, TokenEndpoint: ex.AssertionAudience == "token_endpoint"}
		clientID, source, err := clientAssertion(ctx, cfg, ex, aud)
		if err != nil {
			return err
		}
		out[api.ExchangeKey{Issuer: config.IssuerKey(is.Issuer), Sessions: sessions}] =
			mint.AssertionAuth{ID: clientID, Assertion: source, OmitID: ex.OmitClientID}
		checks = append(checks, health.Check{
			Name: check + " " + is.Issuer,
			Run: func(ctx context.Context) error {
				_, err := source(ctx, "")
				return err
			},
			Soft: func() bool { return true },
		})
		return nil
	}
	for _, is := range cfg.Issuers {
		if err := add(is, is.Exchange, false, "exchange"); err != nil {
			return nil, nil, err
		}
		if is.Sessions == nil {
			continue
		}
		if err := add(is, is.Sessions.Exchange, true, "sessions exchange"); err != nil { // spec 050
			return nil, nil, fmt.Errorf("sessions: %w", err)
		}
	}
	return out, checks, nil
}

// identities are dynamic.identities, made (spec 023): the workload identities and client keys service logins
// may use, each bounded to what the operator lists.
func identities(ctx context.Context, cfg *config.Config) (map[string]login.Identity, error) {
	out := map[string]login.Identity{}
	for _, id := range cfg.Dynamic.Identities {
		where := "dynamic.identities " + id.Name
		switch id.Kind {
		case "azure":
			clientID := cfg.Azure.ClientID
			if id.ClientID != "" {
				clientID = id.ClientID
			}
			cred, err := azure.Credential(azure.Identity{Kind: cfg.Azure.Identity, ClientID: clientID, TenantID: cfg.Azure.TenantID})
			if err != nil {
				return nil, fmt.Errorf("%s: %w", where, err)
			}
			out[id.Name] = rules.Azure{Cred: cred, Scopes: id.Scopes, Dest: id.Destinations}
		case "gcp":
			allowStatic := cfg.GCP.StaticCredentials == "allow"
			sa := id.ServiceAccount
			out[id.Name] = rules.GCP{Scopes: id.Scopes, Source: gcpTokenSource(allowStatic, sa), Dest: id.Destinations}
		case "aws_rds":
			ac, err := awsOf(config.AWS{Region: cfg.AWS.Region, EndpointURL: cfg.AWS.EndpointURL,
				StaticCredentials: cfg.AWS.StaticCredentials, RoleARN: firstNonEmpty(id.RoleARN, cfg.AWS.RoleARN)})
			if err != nil {
				return nil, fmt.Errorf("%s: %w", where, err)
			}
			out[id.Name] = rules.RDS{Creds: ac.Credentials, Region: ac.Region, Endpoints: id.Endpoints, Users: id.Users,
				Dest: id.Destinations, Now: time.Now}
		case "aws_sts":
			ac, err := awsOf(cfg.AWS)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", where, err)
			}
			out[id.Name] = rules.STS{Client: sts.NewFromConfig(ac), RoleARN: id.RoleARN, Duration: id.Duration,
				Dest: id.Destinations}
		case "jwt":
			aud := clientauth.Audience{Issuer: id.Audience, TokenEndpoint: id.Audience == ""}
			clientID, source, err := clientAssertion(ctx, cfg, id.Client, aud)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", where, err)
			}
			out[id.Name] = rules.JWT{ID: clientID, Source: source, TokenURLs: id.TokenURLs}
		case "snowflake":
			// a key-pair login (spec 032): the JWT goes as the client's secret, with no client id
			var signer clientauth.Signer
			var err error
			if id.Client.ClientAuth == "key_file" {
				signer, _, _, err = clientauth.KeyFile(id.Client.KeyFile)
			} else {
				signer, err = kmsSigner(ctx, cfg, id.Client)
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", where, err)
			}
			// a key whose public half is at hand (a file) is checked against the fingerprint now, not at Snowflake
			if p, ok := signer.(interface{ Public() crypto.PublicKey }); ok {
				if fp, err := clientauth.Fingerprint(p.Public()); err != nil || fp != id.PublicKeyFP {
					return nil, fmt.Errorf("%s: public_key_fp is not the key's", where)
				}
			}
			source, err := clientauth.Snowflake(id.Account, id.User, id.PublicKeyFP, signer)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", where, err)
			}
			out[id.Name] = rules.JWT{Source: source, TokenURLs: id.TokenURLs, AsSecret: true}
		}
	}
	return out, nil
}

// gcpTokenSource makes a token source per scope: the service's own identity, or a service account it
// impersonates (IAM Credentials: the service's identity holds roles/iam.serviceAccountTokenCreator on it).
func gcpTokenSource(allowStatic bool, serviceAccount string) func(context.Context, string) (oauth2.TokenSource, error) {
	var mu sync.Mutex
	made := map[string]oauth2.TokenSource{}
	return func(ctx context.Context, scope string) (oauth2.TokenSource, error) {
		mu.Lock()
		defer mu.Unlock()
		if ts, ok := made[scope]; ok {
			return ts, nil
		}
		var ts oauth2.TokenSource
		if serviceAccount == "" {
			creds, err := gcpid.Credentials(context.WithoutCancel(ctx), allowStatic, scope)
			if err != nil {
				return nil, err
			}
			ts = creds.TokenSource
		} else {
			base, err := gcpid.Credentials(context.WithoutCancel(ctx), allowStatic)
			if err != nil {
				return nil, err
			}
			ts, err = impersonate.CredentialsTokenSource(context.WithoutCancel(ctx), impersonate.CredentialsConfig{
				TargetPrincipal: serviceAccount, Scopes: []string{scope}}, option.WithCredentials(base),
				option.WithUniverseDomain(gcpid.Universe))
			if err != nil {
				return nil, err
			}
		}
		made[scope] = ts
		return ts, nil
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// clientAssertion is how a client logs in at a token endpoint with what it holds (spec 006): its Azure identity's
// token, a projected token, or a JWT signed with a key - in Key Vault, Transit, a KMS or a file. It gives the
// client's id (a key file may name it).
func clientAssertion(ctx context.Context, cfg *config.Config, ex *config.ExchangeClient, aud clientauth.Audience) (string, clientauth.Source, error) {
	clientID := ex.ClientID
	var source clientauth.Source
	switch ex.ClientAuth {
	case "azure":
		cred, err := azure.Credential(azure.Identity{Kind: cfg.Azure.Identity, ClientID: cfg.Azure.ClientID})
		if err != nil {
			return "", nil, err
		}
		source = clientauth.Azure(cred)
	case "file":
		source = clientauth.File(ex.AssertionFile)
	case "key_file":
		signer, kid, fileClient, err := clientauth.KeyFile(ex.KeyFile)
		if err != nil {
			return "", nil, err
		}
		if ex.KID != "" {
			if kid != "" && kid != ex.KID {
				return "", nil, fmt.Errorf("exchange.kid is not the key file's keyId")
			}
			kid = ex.KID
		}
		if kid == "" && ex.X5T == "" {
			return "", nil, fmt.Errorf("exchange.kid: the key file names no keyId - set kid (or x5t)")
		}
		if fileClient != "" {
			if clientID != "" && clientID != fileClient {
				return "", nil, fmt.Errorf("exchange.client_id is not the key file's clientId")
			}
			clientID = fileClient
		}
		if clientID == "" {
			return "", nil, fmt.Errorf("exchange.client_id: the key file names no clientId - set client_id")
		}
		source = clientauth.JWT(clientID, clientauth.Header{KID: kid, X5T: ex.X5T}, aud, signer)
	case "keyvault", "vault", "awskms", "gcpkms":
		signer, err := kmsSigner(ctx, cfg, ex)
		if err != nil {
			return "", nil, err
		}
		source = clientauth.JWT(clientID, clientauth.Header{KID: ex.KID, X5T: ex.X5T}, aud, signer)
	}
	return clientID, source, nil
}

// kmsSigner is a key that signs where it is kept: Key Vault, Transit, AWS KMS or GCP Cloud KMS.
func kmsSigner(ctx context.Context, cfg *config.Config, ex *config.ExchangeClient) (clientauth.Signer, error) {
	switch ex.ClientAuth {
	case "keyvault":
		cred, err := azure.Credential(azure.Identity{Kind: cfg.Azure.Identity, ClientID: cfg.Azure.ClientID})
		if err != nil {
			return nil, err
		}
		return azurekeyvault.NewSigner(ctx, ex.Key, cred)
	case "vault":
		v, err := vaultClient(cfg)
		if err != nil {
			return nil, err
		}
		mount, key, _ := strings.Cut(ex.Key, "/")
		return vaultkek.NewSigner(ctx, v, mount, key)
	case "awskms":
		ac, err := awsOf(cfg.AWS)
		if err != nil {
			return nil, err
		}
		return awskms.NewSigner(ctx, kms.NewFromConfig(ac), ex.Key)
	case "gcpkms":
		c, err := gcpKMS(cfg)
		if err != nil {
			return nil, err
		}
		return gcpkms.NewSigner(ctx, c, ex.Key)
	}
	return nil, fmt.Errorf("client_auth %s signs nothing", ex.ClientAuth)
}

// awsConfigs are the SDK configurations made, one per identity (the top-level aws:, a named source's own): one
// credentials cache each, shared by the KEK, references, the database and signing.
var awsConfigs struct {
	sync.Mutex
	made map[config.AWS]aws.Config
}

// awsOf is an identity's SDK configuration (spec 012): the platform's identity, never a static key unless allowed.
func awsOf(a config.AWS) (aws.Config, error) {
	awsConfigs.Lock()
	defer awsConfigs.Unlock()
	if c, ok := awsConfigs.made[a]; ok {
		return c, nil
	}
	c, err := awsid.Config(context.Background(), awsid.Identity{Region: a.Region, EndpointURL: a.EndpointURL,
		StaticCredentials: a.StaticCredentials == "allow", RoleARN: a.RoleARN}, slog.Default())
	if err != nil {
		return aws.Config{}, err
	}
	if awsConfigs.made == nil {
		awsConfigs.made = map[config.AWS]aws.Config{}
	}
	awsConfigs.made[a] = c
	return c, nil
}

// gcpClients are the process's Cloud KMS and Secret Manager clients (spec 012): one each, with the service's GCP
// identity (Application Default Credentials, found for each), shared by the KEK, signing and references.
var gcpClients struct {
	sync.Mutex
	kms *gcpkmsapi.KeyManagementClient
	sm  *secretmanager.Client
}

func gcpOptions(cfg *config.Config) ([]option.ClientOption, error) {
	creds, err := gcpid.Credentials(context.Background(), cfg.GCP.StaticCredentials == "allow")
	if err != nil {
		return nil, err
	}
	// pinned: the universe never comes from the environment
	return []option.ClientOption{option.WithCredentials(creds), option.WithUniverseDomain(gcpid.Universe)}, nil
}

func gcpKMS(cfg *config.Config) (*gcpkmsapi.KeyManagementClient, error) {
	gcpClients.Lock()
	defer gcpClients.Unlock()
	if gcpClients.kms == nil {
		opts, err := gcpOptions(cfg)
		if err != nil {
			return nil, err
		}
		if gcpClients.kms, err = gcpkmsapi.NewKeyManagementClient(context.Background(), opts...); err != nil {
			return nil, fmt.Errorf("the Cloud KMS client: %w", err)
		}
	}
	return gcpClients.kms, nil
}

func gcpSecrets(cfg *config.Config) (*secretmanager.Client, error) {
	gcpClients.Lock()
	defer gcpClients.Unlock()
	if gcpClients.sm == nil {
		opts, err := gcpOptions(cfg)
		if err != nil {
			return nil, err
		}
		if gcpClients.sm, err = secretmanager.NewClient(context.Background(), opts...); err != nil {
			return nil, fmt.Errorf("the Secret Manager client: %w", err)
		}
	}
	return gcpClients.sm, nil
}

// vaultOnce is the process's one Vault client (spec 007): one login, shared by the KEK, references and signing.
var vaultOnce struct {
	sync.Mutex
	client *vault.Client
}

func vaultClient(cfg *config.Config) (*vault.Client, error) {
	vaultOnce.Lock()
	defer vaultOnce.Unlock()
	if vaultOnce.client != nil {
		return vaultOnce.client, nil
	}
	c, err := newVaultClient(cfg.Vault)
	if err != nil {
		return nil, err
	}
	vaultOnce.client = c
	return c, nil
}

func newVaultClient(v config.Vault) (*vault.Client, error) {
	return vault.New(vault.Config{Address: v.Address, Namespace: v.Namespace, CAFile: v.CAFile,
		Auth: vault.Auth{Method: v.Auth.Method, Mount: v.Auth.Mount, Role: v.Auth.Role, JWTFile: v.Auth.JWTFile,
			TokenFile: v.Auth.TokenFile}})
}

// fipsOnly refuses to serve under GODEBUG=fips140=only (spec 039, tresor specs/050): the mint's unwrap needs what
// FIPS 140-3 mode refuses - PKCS#1 v1.5 decryption (SQL Server 2017-2022), RSA keys under 2048 bits (older
// certificates) and RSA-OAEP with SHA-1 (EKM keys) - so it would serve them broken; the service does not start.
func fipsOnly(enforced bool) error {
	if enforced {
		return errors.New("GODEBUG=fips140=only is set: the mint's unwrap needs PKCS#1 v1.5 decryption, RSA keys " +
			"under 2048 bits and RSA-OAEP with SHA-1, which FIPS 140-3 mode refuses - run without fips140=only " +
			"(fips140=on keeps the FIPS module without refusing them)")
	}
	return nil
}
