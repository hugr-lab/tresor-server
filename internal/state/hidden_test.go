package state_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hugr-lab/tresor-server/internal/state"
	"github.com/hugr-lab/tresor-server/internal/state/memory"
)

// a hidden param is kept in the row with the others, and never seen in Params through Hiding
func TestHiding(t *testing.T) {
	raw := memory.New()
	st := state.Hiding(raw)
	ctx := context.Background()
	key := state.HiddenPrefix + "sign"
	saved, err := st.Update(ctx, "s", func(*state.Secret) (*state.Secret, error) {
		return &state.Secret{Type: "x", Version: 1, Params: map[string]json.RawMessage{"algorithm": json.RawMessage(`"ed25519"`)},
			Hidden: map[string]json.RawMessage{key: json.RawMessage(`"k"`)}}, nil
	})
	if err != nil || saved.Params[key] != nil || string(saved.Hidden[key]) != `"k"` {
		t.Fatalf("%+v %v", saved, err)
	}
	got, _ := st.Get(ctx, "s")
	if got.Params[key] != nil || string(got.Hidden[key]) != `"k"` || len(got.Params) != 1 {
		t.Fatalf("through Hiding: %+v", got)
	}
	under, _ := raw.Get(ctx, "s")
	if string(under.Params[key]) != `"k"` {
		t.Fatalf("the store keeps it in the row: %+v", under.Params)
	}
	// a replace that keeps Hidden keeps it; one that drops it drops it
	if _, err := st.Update(ctx, "s", func(cur *state.Secret) (*state.Secret, error) {
		if cur.Params[key] != nil || cur.Hidden[key] == nil {
			t.Fatal("fn sees it in Params")
		}
		cur.Version++
		return cur, nil
	}); err != nil {
		t.Fatal(err)
	}
	if under, _ := raw.Get(ctx, "s"); string(under.Params[key]) != `"k"` {
		t.Fatal("dropped on a replace that kept it")
	}
	if _, err := st.Update(ctx, "s", func(cur *state.Secret) (*state.Secret, error) {
		cur.Hidden, cur.Version = nil, cur.Version+1
		return cur, nil
	}); err != nil {
		t.Fatal(err)
	}
	if under, _ := raw.Get(ctx, "s"); under.Params[key] != nil {
		t.Fatal("kept on a replace that dropped it")
	}
	// never serialized
	b, _ := json.Marshal(&state.Secret{Hidden: map[string]json.RawMessage{key: json.RawMessage(`"k"`)}})
	if strings.Contains(string(b), "tresor/") {
		t.Fatalf("serialized: %s", b)
	}
}
