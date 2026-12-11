package state

import (
	"context"
	"encoding/json"
	"strings"
)

// HiddenPrefix begins the name of a param the service keeps in a secret for itself (spec 045: the key it made for
// a sign secret) - sealed with the other params, in the same row and the same compare-and-set, never served. A
// written param name holds no control character (the API refuses one), so no client can write, read or replace
// one.
const HiddenPrefix = "\x00tresor/"

// Hiding is st with every secret's hidden params moved out of Params into Hidden as it is read, and back as it is
// written: whatever the API serves from Params can never hold one. Its Variables and Types are st's, which hold
// none. Optional interfaces of st (a Resealer) are not carried: the API needs none of them.
func Hiding(st Store) Store { return &hiding{Store: st} }

type hiding struct{ Store }

// split moves the hidden params of sec (a copy the store handed out) into Hidden.
func split(sec *Secret) *Secret {
	if sec == nil {
		return nil
	}
	for k, v := range sec.Params {
		if strings.HasPrefix(k, HiddenPrefix) {
			if sec.Hidden == nil {
				sec.Hidden = map[string]json.RawMessage{}
			}
			sec.Hidden[k] = v
			delete(sec.Params, k)
		}
	}
	return sec
}

// join puts Hidden back into Params, for the store to seal; a nil Params with something hidden becomes a map.
func join(sec *Secret) *Secret {
	if sec == nil || len(sec.Hidden) == 0 {
		return sec
	}
	out := Clone(sec)
	if out.Params == nil {
		out.Params = map[string]json.RawMessage{}
	}
	for k, v := range sec.Hidden {
		if strings.HasPrefix(k, HiddenPrefix) {
			out.Params[k] = v
		}
	}
	out.Hidden = nil
	return out
}

func (h *hiding) Get(ctx context.Context, name string) (*Secret, error) {
	sec, err := h.Store.Get(ctx, name)
	return split(sec), err
}

func (h *hiding) Update(ctx context.Context, name string, fn func(current *Secret) (*Secret, error)) (*Secret, error) {
	saved, err := h.Store.Update(ctx, name, func(current *Secret) (*Secret, error) {
		next, err := fn(split(current))
		return join(next), err
	})
	return split(saved), err
}
