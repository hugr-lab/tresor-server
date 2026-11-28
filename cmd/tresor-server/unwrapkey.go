package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hugr-lab/tresor-server/internal/audit"
	"github.com/hugr-lab/tresor-server/internal/config"
	"github.com/hugr-lab/tresor-server/internal/state"
	"github.com/hugr-lab/tresor-server/internal/unwrap"
)

// unwrapKeyArgs are `tresor-server unwrap-key <import | list | delete | delete-version>`'s (spec 039).
type unwrapKeyArgs struct {
	sub, name, certificate, key, passwordFile string
	version                                   int
	force                                     bool
}

// unwrapKeyCommands are its subcommands.
var unwrapKeyCommands = []string{"import", "list", "delete", "delete-version"}

// unwrapKey runs a sealed key's command next to the service, on its store (spec 039): the key and its password are
// read from local files and never pass through a DuckDB; the key reaches the store sealed. Every change is compare-and-set; on SQLite with the service
// stopped. What it changes is audited on stdout, the operating system's user named; never a key or a password.
func unwrapKey(configPath string, a unwrapKeyArgs, log *slog.Logger) error {
	cfg, _, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if cfg.State.Kind == "memory" {
		return errors.New("state.kind memory keeps nothing: a sealed key is imported into the service's own store")
	}
	if cfg.State.Kind == "sqlite" {
		if _, err := os.Stat(cfg.State.Path); err != nil {
			return fmt.Errorf("state.path: %w", err)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, _, err := openState(ctx, cfg, log, a.sub == "list")
	if err != nil {
		return unheld(cfg, err)
	}
	defer st.Close()
	level, _ := audit.ParseLevel(cfg.Audit.Level)
	return unheld(cfg, runUnwrapKey(ctx, st, a, os.Stdout, audit.New(level, os.Stdout), log, "host:"+osUser(), time.Now()))
}

// osUser names who runs the command, for the audit.
func osUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	if name := os.Getenv("USER"); name != "" {
		return name
	}
	return "unknown"
}

// readPassword reads a password file: its content, one trailing newline dropped.
func readPassword(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("-password-file: %w", err)
	}
	data = bytes.TrimSuffix(data, []byte("\n"))
	return bytes.TrimSuffix(data, []byte("\r")), nil
}

// runUnwrapKey is a sealed key's command on an open store: list on out, every change - and every refusal, by its
// reason (invalid_key, exists, not_a_key, not_found, no_version, in_use, last_version, error) - audited as by who.
func runUnwrapKey(ctx context.Context, st state.Store, a unwrapKeyArgs, out io.Writer, aud *audit.Auditor,
	log *slog.Logger, who string, now time.Time) error {
	event := audit.Event{Principal: who, Entry: "unwrap_key", Name: a.name, RequestID: "cli", Outcome: "ok"}
	emit := func(kind, reason string) {
		event.Kind = kind
		if reason != "" {
			event.Outcome, event.Reason, event.Detail = "invalid", reason, ""
		}
		aud.Emit(ctx, event)
	}
	refused := func(kind, reason string, err error) error {
		emit(kind, reason)
		return err
	}
	if a.sub != "list" && a.name == "" {
		return errors.New("-name is required")
	}
	switch a.sub {
	case "list":
		records, err := unwrap.List(ctx, st)
		if err != nil {
			return err
		}
		fmt.Fprintln(out, "name\tversion\tthumbprint\tbits\tcreated")
		for _, r := range records {
			for _, v := range r.Versions {
				fmt.Fprintf(out, "%s\t%d\t%s\t%d\t%s\n", r.Name, v.Version, v.Thumbprint, v.Bits, v.CreatedAt.UTC().Format(time.RFC3339))
			}
		}
		return nil
	case "import":
		if a.certificate == "" || a.key == "" {
			return errors.New("-certificate and -key are required")
		}
		cert, err := os.ReadFile(a.certificate)
		if err != nil {
			return fmt.Errorf("-certificate: %w", err)
		}
		container, err := os.ReadFile(a.key)
		if err != nil {
			return fmt.Errorf("-key: %w", err)
		}
		defer clear(container)
		password, err := readPassword(a.passwordFile)
		if err != nil {
			return err
		}
		defer clear(password)
		k, err := unwrap.Import(cert, container, password)
		if err != nil {
			return refused(audit.KindWrite, "invalid_key", err)
		}
		event.Thumbprint = k.Thumbprint
		version, created, err := unwrap.Add(ctx, st, a.name, k, who, now)
		switch {
		case errors.Is(err, unwrap.ErrExists):
			return refused(audit.KindWrite, "exists", err)
		case errors.Is(err, unwrap.ErrNotAKey):
			return refused(audit.KindWrite, "not_a_key", err)
		case err != nil:
			return refused(audit.KindWrite, "error", err)
		}
		event.Detail = "version " + strconv.Itoa(version) + " added"
		if created {
			event.Detail = "created"
		}
		emit(audit.KindWrite, "")
		log.Info("a sealed key imported", "key", a.name, "version", version, "thumbprint", k.Thumbprint, "bits", k.Bits)
		return nil
	case "delete", "delete-version":
		_, versions, err := unwrap.Read(ctx, st, a.name)
		if errors.Is(err, state.ErrNotFound) {
			return refused(audit.KindDelete, "not_found", fmt.Errorf("no sealed key %q", a.name))
		}
		if err != nil && !(a.force && a.sub == "delete") {
			return refused(audit.KindDelete, "error", err)
		}
		var cert []byte
		if a.sub == "delete-version" {
			for _, v := range versions {
				if v.Version == a.version {
					cert, event.Thumbprint = v.Certificate, v.Thumbprint
				}
			}
			if cert == nil {
				return refused(audit.KindDelete, "no_version", fmt.Errorf("the sealed key %q has no version %d", a.name, a.version))
			}
		}
		if !a.force {
			refs, err := unwrap.References(ctx, st)
			if err != nil {
				return refused(audit.KindDelete, "in_use", fmt.Errorf("the secrets that use the key could not all be read "+
					"(-force deletes it anyway): %w", err))
			}
			if users := unwrap.SecretsOf(refs[a.name], cert); len(users) > 0 {
				return refused(audit.KindDelete, "in_use", fmt.Errorf("the key is used by %s (-force deletes it anyway)",
					strings.Join(users, ", ")))
			}
		}
		if a.sub == "delete-version" {
			err = unwrap.DeleteVersion(ctx, st, a.name, a.version, now)
			event.Detail = "version " + strconv.Itoa(a.version) + " deleted"
		} else {
			err = unwrap.Delete(ctx, st, a.name)
		}
		switch {
		case errors.Is(err, unwrap.ErrLastVersion):
			return refused(audit.KindDelete, "last_version", err)
		case errors.Is(err, state.ErrNotFound):
			return refused(audit.KindDelete, "not_found", err)
		case err != nil:
			return refused(audit.KindDelete, "error", err)
		}
		// the in-use check is best-effort: an administrator's write may have named it meanwhile - said, not undone
		if !a.force {
			if refs, err := unwrap.References(ctx, st); err == nil {
				if users := unwrap.SecretsOf(refs[a.name], cert); len(users) > 0 {
					log.Warn("a sealed key deleted while a secret was written to use it", "key", a.name, "secrets", strings.Join(users, ", "))
					event.Detail = strings.TrimSpace(event.Detail + " (meanwhile used by " + strings.Join(users, ", ") + ")")
				}
			}
		}
		emit(audit.KindDelete, "")
		log.Info("a sealed key deleted", "key", a.name, "version", a.version, "forced", a.force)
		return nil
	}
	return fmt.Errorf("unwrap-key %s: the subcommands are %s", a.sub, strings.Join(unwrapKeyCommands, ", "))
}
