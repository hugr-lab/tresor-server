// Package refscheck finds the stored references the configuration would not resolve (spec 009): every
// secret's and variable's ref+... parameters against the sources, as at a fetch - and, asked to, a read of each.
// The command (tresor-server refs) and the console (spec 010) run it. No value is kept or reported.
package refscheck

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/hugr-lab/tresor-server/internal/keys"
	"github.com/hugr-lab/tresor-server/internal/material"
	"github.com/hugr-lab/tresor-server/internal/state"
	"github.com/hugr-lab/tresor-server/internal/unwrap"
)

// Finding is one reference that would not resolve, or an entry that does not open: Param "-" then.
type Finding struct {
	Kind   string `json:"kind"` // secret, variable
	Name   string `json:"name"`
	Param  string `json:"param"`
	Reason string `json:"reason"` // the source's error: it names a reference only once it parsed
}

// Run checks every secret and variable in st against r, reporting each finding to found as it comes; the number
// of entries read. A secret's mint+unwrap:// (spec 039) is checked too: a key record that is none, a reference or
// a KMS key the configuration does not admit - and, with resolve, the key read: each certificate one of its keys'
// (an enabled version's, in a KMS); a key record's own references, as a secret's. Only a sealed entry is a
// finding: any other error of the store or the KEK, or the context's end, stops the run - an outage is no finding.
func Run(ctx context.Context, st state.Store, r *material.Resolver, resolve bool, found func(Finding)) (int, error) {
	checked := 0
	reader := &unwrap.Reader{Store: st, Material: r}
	held := map[string]heldRead{}   // the keys the service reads, once a run each (spec 039)
	kmsKeys := map[string]kmsRead{} // the keys in a KMS read, once a run each
	for _, ns := range []struct {
		kind  string
		store state.Store
	}{{"secret", st}, {"variable", st.Variables()}} {
		list, err := ns.store.List(ctx)
		if err != nil {
			return checked, fmt.Errorf("%ss: %w", ns.kind, err)
		}
		for _, d := range list {
			sec, err := ns.store.Get(ctx, d.Name)
			if errors.Is(err, state.ErrNotFound) {
				continue // deleted meanwhile
			}
			if ctx.Err() != nil {
				return checked, ctx.Err() // stopped: what is left is unread, not a finding
			}
			checked++
			if errors.Is(err, keys.ErrSealed) {
				// this one's value does not open: a finding, not a stop - the others are still worth reading
				found(Finding{Kind: ns.kind, Name: d.Name, Param: "-", Reason: "does not open: " + err.Error()})
				continue
			}
			if err != nil {
				return checked, fmt.Errorf("%s %s: %w", ns.kind, d.Name, err) // the store or the KEK: an error
			}
			findings := r.Check(ctx, sec.Params, resolve)
			if ctx.Err() != nil {
				return checked, ctx.Err()
			}
			for _, f := range findings {
				found(Finding{Kind: ns.kind, Name: d.Name, Param: f.Param, Reason: f.Err.Error()})
			}
			if ns.kind == "secret" && unwrap.IsType(sec.Type) {
				// a key record's keys may be references in a list, which the check above does not read
				err := unwrap.CheckRecordShape(sec.Params, r.Admits)
				if err == nil && resolve {
					rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
					err = reader.ResolveRecord(rctx, sec.Params)
					cancel()
				}
				if err != nil {
					found(Finding{Kind: ns.kind, Name: d.Name, Param: unwrap.ParamKeys, Reason: err.Error()})
				}
			}
			if ns.kind == "secret" && !unwrap.IsType(sec.Type) {
				for _, f := range operations(ctx, reader, r, resolve, sec, held, kmsKeys) {
					found(Finding{Kind: ns.kind, Name: d.Name, Param: f[0], Reason: f[1]})
				}
			}
		}
	}
	return checked, nil
}

// kmsRead is a KMS key's versions as one run read them.
type kmsRead struct {
	versions []material.KeyVersion
	err      error
}

// heldRead is a held key's keys as one run read them.
type heldRead struct {
	keys []*rsa.PrivateKey
	err  error
}

// operations are a secret's mint+unwrap:// params that would not serve (spec 039): a reference this version does
// not serve; a key record that is none, a reference or a key in a source the configuration does not admit; with
// resolve, a key that does not read, or a certificate of the secret none of its keys (no enabled version) holds.
func operations(ctx context.Context, keys *unwrap.Reader, r *material.Resolver, resolve bool, sec *state.Secret,
	held map[string]heldRead, kmsKeys map[string]kmsRead) [][2]string {
	var out [][2]string
	ops := unwrap.Operations(sec.Params)
	params := make([]string, 0, len(ops))
	for k := range ops {
		params = append(params, k)
	}
	slices.Sort(params)
	for _, param := range params {
		ref, err := unwrap.ParseRef(ops[param])
		if err != nil {
			out = append(out, [2]string{param, "the reference " + err.Error()})
			continue
		}
		if ref.Held() {
			switch {
			case ref.Record != "" && !resolve:
				_, err = keys.Record(ctx, ref.Record)
			case ref.Material != "" && !r.Admits(ref.Material):
				err = errors.New("the reference names a key by a reference the configuration does not admit (material:)")
			case resolve:
				k := ref.String()
				got, ok := held[k]
				if !ok {
					rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
					got.keys, got.err = keys.Keys(rctx, ref)
					cancel()
					held[k] = got
				}
				if err = got.err; err == nil {
					err = unwrap.CheckSecretBy(sec.Params, func(c []byte) bool { return unwrap.KeyFor(got.keys, c) != nil }, k)
				}
			}
			if err != nil {
				out = append(out, [2]string{param, err.Error()})
			}
			continue
		}
		src, kref, err := unwrap.KMSKey(r, ref)
		if err != nil {
			out = append(out, [2]string{param, "the reference " + err.Error()})
			continue
		}
		if !resolve {
			continue
		}
		k := strings.ToLower(kref.String())
		got, ok := kmsKeys[k]
		if !ok {
			rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			got.versions, got.err = unwrap.KMSKeyVersions(rctx, src, kref)
			cancel()
			kmsKeys[k] = got
		}
		certs, _ := unwrap.CertificatesOf(sec.Params)
		switch {
		case got.err != nil:
			err = got.err
		case len(certs) == 0 && len(unwrap.ThumbprintsOf(sec.Params)) > 0: // an EKM key's: by its thumbprints
			if len(got.versions) == 0 {
				err = fmt.Errorf("%s has no enabled version", kref)
			}
		default:
			err = unwrap.CheckKMSCertificates(sec.Params, kref, got.versions)
		}
		if err != nil {
			out = append(out, [2]string{param, err.Error()})
		}
	}
	return out
}
