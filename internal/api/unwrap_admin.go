package api

// The console's sealed keys (spec 039): /admin/v1/unwrap-keys - a list (versions, the secrets that use each, never
// a key), an import from the administrator's browser (the same checks as `tresor-server unwrap-key import`), and
// the deletes of a key or of one version, refused while a secret uses it unless forced. The key and its password
// are never logged, stored as sent or answered.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hugr-lab/tresor-server/internal/keys"
	"github.com/hugr-lab/tresor-server/internal/state"
	"github.com/hugr-lab/tresor-server/internal/unwrap"
)

// maxImportBody bounds an import: a certificate and a key container, base64 (an RSA-4096 PFX is under 8 KiB).
const maxImportBody = 64 << 10

// unwrapVersionView is a version as the console shows it.
type unwrapVersionView struct {
	Version      int       `json:"version"`
	Thumbprint   string    `json:"thumbprint"`
	Bits         int       `json:"bits"`
	CreatedAt    time.Time `json:"created_at"`
	ReferencedBy []string  `json:"referenced_by"` // the secrets whose certificates allow it
}

type unwrapKeyView struct {
	Name         string              `json:"name"`
	Owner        string              `json:"owner"`
	CreatedAt    time.Time           `json:"created_at"`
	UpdatedAt    time.Time           `json:"updated_at"`
	Versions     []unwrapVersionView `json:"versions"`
	ReferencedBy []string            `json:"referenced_by"`
}

func (s *Server) adminUnwrapKeys(w http.ResponseWriter, r *http.Request) {
	records, err := unwrap.List(r.Context(), s.store)
	if err != nil {
		s.unavailable(w, "read", "", err)
		return
	}
	refs, err := unwrap.References(r.Context(), s.store)
	if err != nil {
		s.unavailable(w, "read", "", err)
		return
	}
	out := []unwrapKeyView{}
	for _, rec := range records {
		v := unwrapKeyView{Name: rec.Name, Owner: rec.Owner, CreatedAt: rec.CreatedAt.UTC(), UpdatedAt: rec.UpdatedAt.UTC(),
			ReferencedBy: unwrap.SecretsOf(refs[rec.Name], nil), Versions: []unwrapVersionView{}}
		for _, ver := range rec.Versions {
			v.Versions = append(v.Versions, unwrapVersionView{Version: ver.Version, Thumbprint: ver.Thumbprint, Bits: ver.Bits,
				CreatedAt: ver.CreatedAt.UTC(), ReferencedBy: unwrap.SecretsOf(refs[rec.Name], ver.Certificate)})
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

// importBody is an import: the certificate (base64 DER, or PEM text), the key's file (base64 of a PVK, PFX or
// PEM) and its password.
type importBody struct {
	Name        string `json:"name"`
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
	Password    string `json:"password"`
}

func (s *Server) adminImportUnwrapKey(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r)
	o := observed(r)
	o.event.Entry = "unwrap_key"
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxImportBody+1))
	defer clear(raw)
	var body importBody
	// the decoder's error may quote the body: never answered
	if err != nil || len(raw) > maxImportBody || json.Unmarshal(raw, &body) != nil {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret",
			"an import is {name, certificate, key, password?} of at most 64 KiB")
		return
	}
	if err := unwrap.ValidName(body.Name); err != nil {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", err.Error())
		return
	}
	o.event.Name = body.Name
	cert := []byte(body.Certificate)
	if !bytes.Contains(cert, []byte("-----BEGIN")) {
		if cert, err = base64.StdEncoding.DecodeString(body.Certificate); err != nil {
			problem(w, http.StatusUnprocessableEntity, "invalid_secret", "the certificate is neither base64 DER nor PEM")
			return
		}
	}
	container, err := base64.StdEncoding.DecodeString(body.Key)
	if err != nil {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", "the key is not base64 (of the .pvk, .pfx or .pem file)")
		return
	}
	defer clear(container)
	password := []byte(body.Password)
	defer clear(password)
	k, err := unwrap.Import(cert, container, password)
	if err != nil {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", err.Error()) // what, never a value
		return
	}
	o.event.Thumbprint = k.Thumbprint
	version, created, err := unwrap.Add(r.Context(), s.store, body.Name, k, c.Owner(), s.now())
	switch {
	case errors.Is(err, unwrap.ErrExists) || errors.Is(err, unwrap.ErrNotAKey):
		problem(w, http.StatusConflict, "conflict", err.Error())
		return
	case errors.Is(err, unwrap.ErrRecord):
		s.log.Error("a sealed key does not read", "key", body.Name, "error", err.Error())
		problem(w, http.StatusInternalServerError, "service_error", "the sealed key does not read")
		return
	case err != nil:
		s.unavailable(w, "written", body.Name, err)
		return
	}
	o.event.Detail = "version " + strconv.Itoa(version) + " added"
	if created {
		o.event.Detail = "created"
	}
	s.log.Info("a sealed key imported", "key", body.Name, "version", version, "thumbprint", k.Thumbprint)
	writeJSON(w, http.StatusCreated, map[string]any{"name": body.Name, "version": version, "created": created,
		"thumbprint": k.Thumbprint, "bits": k.Bits})
}

// adminDeleteUnwrapKey deletes a sealed key, or one version of it (…/versions/{version}): refused while a secret
// uses it, unless force=true.
func (s *Server) adminDeleteUnwrapKey(w http.ResponseWriter, r *http.Request) {
	o := observed(r)
	o.event.Entry = "unwrap_key"
	name := r.PathValue("name")
	force := r.URL.Query().Get("force") == "true"
	version := 0
	if v := r.PathValue("version"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			problem(w, http.StatusNotFound, "not_found", "no such version")
			return
		}
		version = n
	}
	_, versions, err := unwrap.Read(r.Context(), s.store, name)
	if errors.Is(err, state.ErrNotFound) {
		problem(w, http.StatusNotFound, "not_found", "no sealed key "+strconv.Quote(name))
		return
	}
	// one that does not read or open: deleted by force
	if err != nil && !(force && version == 0 && (errors.Is(err, unwrap.ErrRecord) || errors.Is(err, keys.ErrSealed))) {
		s.unavailable(w, "read", name, err)
		return
	}
	var cert []byte
	if version > 0 {
		found := false
		for _, v := range versions {
			if v.Version == version {
				cert, found = v.Certificate, true
				o.event.Thumbprint = v.Thumbprint
			}
		}
		if !found {
			problem(w, http.StatusNotFound, "not_found", "no such version")
			return
		}
	}
	if !force {
		refs, err := unwrap.References(r.Context(), s.store)
		if err != nil {
			s.log.Error("the secrets that use a sealed key could not be read", "key", name, "error", err.Error())
			problem(w, http.StatusConflict, "conflict", "the secrets that use the key could not all be read: force=true deletes it anyway")
			return
		}
		if users := unwrap.SecretsOf(refs[name], cert); len(users) > 0 {
			problem(w, http.StatusConflict, "conflict", "the key is used by "+strings.Join(users, ", ")+
				": force=true deletes it anyway")
			return
		}
	}
	if version > 0 {
		err = unwrap.DeleteVersion(r.Context(), s.store, name, version, s.now())
		o.event.Detail = "version " + strconv.Itoa(version) + " deleted"
	} else {
		err = unwrap.Delete(r.Context(), s.store, name)
	}
	switch {
	case errors.Is(err, unwrap.ErrLastVersion):
		problem(w, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, state.ErrNotFound):
		problem(w, http.StatusNotFound, "not_found", "no sealed key "+strconv.Quote(name))
	case err != nil:
		s.unavailable(w, "written", name, err)
	default:
		s.log.Info("a sealed key deleted", "key", name, "version", version, "forced", force)
		// the in-use check is best-effort: an administrator's write may have named it meanwhile - said, not undone
		if !force {
			if refs, err := unwrap.References(r.Context(), s.store); err == nil {
				if users := unwrap.SecretsOf(refs[name], cert); len(users) > 0 {
					s.log.Warn("a sealed key deleted while a secret was written to use it", "key", name, "version", version,
						"secrets", strings.Join(users, ", "))
					o.event.Detail = strings.TrimSpace(o.event.Detail + " (meanwhile used by " + strings.Join(users, ", ") + ")")
				}
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
