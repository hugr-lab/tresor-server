//go:build live

package api

// A live run of the EKM unwrap (spec 039, tresor specs/050) against the Key Vault SQL Server Connector wrapped with:
// mssql-extension's vectors (SQL Server 2022 + Connector), each a backup's wrapped key by an ASYMMETRIC KEY in the
// vault - its thumbprint as SQL Server shows it, the vault's key, the blob as the backup stores it. The service as
// it runs (a memory store, the test IdP), an azkv source over the vault with the developer's az CLI login
// (DefaultAzureCredential), one secret per vault key (its thumbprints, no certificate). There is no plaintext in
// the vectors: a mint passes when it answers a well-formed PLAINTEXTKEYBLOB. Nothing of an input or a value is
// printed.
//
//	TRESOR_LIVE_EKM_VAULT=tresor-ekm-94665000 \
//	TRESOR_LIVE_EKM_VECTORS=~/projects/hugr-lab/mssql-extension/build/ekm/vectors/ekm_vectors.json \
//	  go test -tags live -count=1 -run TestLiveMintEKM -v ./internal/api

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/hugr-lab/tresor-server/internal/azure"
	"github.com/hugr-lab/tresor-server/internal/material"
	azkv "github.com/hugr-lab/tresor-server/internal/material/azurekeyvault"
	"github.com/hugr-lab/tresor-server/internal/traced"
)

type ekmLiveVector struct {
	File       string `json:"file"`
	Layer      string `json:"layer"`
	Thumbprint string `json:"thumbprint"`
	KVKey      string `json:"kv_key"`
	Wrapped    string `json:"wrapped_b64"`
}

func TestLiveMintEKM(t *testing.T) {
	vault, path := os.Getenv("TRESOR_LIVE_EKM_VAULT"), os.Getenv("TRESOR_LIVE_EKM_VECTORS")
	if vault == "" || path == "" {
		t.Skip("TRESOR_LIVE_EKM_VAULT / TRESOR_LIVE_EKM_VECTORS name no vault")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []ekmLiveVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Vectors) == 0 {
		t.Fatalf("the vectors: %v", err)
	}
	step := func(name string, ok bool, detail ...any) {
		t.Helper()
		if ok {
			t.Logf("PASS: %s", name)
			return
		}
		t.Errorf("FAIL: %s %v", name, detail)
	}
	// the vault's keys, each with the thumbprints SQL Server shows for it
	byKey := map[string][]string{}
	for _, v := range doc.Vectors {
		if !slices.Contains(byKey[v.KVKey], v.Thumbprint) {
			byKey[v.KVKey] = append(byKey[v.KVKey], v.Thumbprint)
		}
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	f := newFixture(t, "")
	cred, err := azure.Credential(azure.Identity{Kind: "default"})
	if err != nil {
		t.Fatal(err)
	}
	f.srv.material = material.New(traced.Source(azkv.New([]azkv.Allow{{Vault: vault, Keys: keys}}, cred, azkv.Options{})))
	for _, k := range keys {
		r := f.do("PUT", "/v1/secrets/ekm-"+k, f.admin, ekmSecret("mint+unwrap://azkv/"+vault+"/"+k, byKey[k]...))
		step("the EKM secret over "+k+" written", r.status == 201, r.status, string(r.body))
		f.do("PUT", "/v1/secrets/ekm-"+k+"/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	}
	wellFormed := func(value string) bool {
		b, err := base64.StdEncoding.DecodeString(value)
		if err != nil || len(b) != 44 || b[0] != 0x08 || b[1] != 0x02 {
			return false
		}
		alg, size := binary.LittleEndian.Uint32(b[4:8]), binary.LittleEndian.Uint32(b[8:12])
		return map[uint32]uint32{0x660E: 16, 0x660F: 24, 0x6610: 32, 0x6603: 24}[alg] == size && size != 0
	}
	var values []string
	for _, v := range doc.Vectors {
		f.srv.mintLimit = mintLimiter{}
		r := f.do("POST", "/v1/secrets/ekm-"+v.KVKey+"/mint", f.alice, mintBodyOf("unwrap", v.Wrapped, v.Thumbprint))
		value, _ := r.json(t)["value"].(string)
		problem := "" // a success's body holds the value: never printed, so its problem type only on a failure
		if r.status != 200 {
			problem = r.problemType(t)
		}
		step("mint "+v.File+" ("+v.Layer+", "+v.KVKey+")", r.status == 200 && wellFormed(value), r.status, problem)
		values = append(values, value)
		// the same wrapped key reversed (as a certificate's would be): the one 422
		b, _ := base64.StdEncoding.DecodeString(v.Wrapped)
		r = f.do("POST", "/v1/secrets/ekm-"+v.KVKey+"/mint", f.alice, mintBodyOf("unwrap",
			base64.StdEncoding.EncodeToString(reversedBytes(b)), v.Thumbprint))
		step("  reversed: the one 422", r.status == 422 && r.problemType(t) == "invalid_input", r.status) // never a 200 printed: problemType only reached on a 422
	}
	for _, v := range doc.Vectors {
		if strings.Contains(f.logs.String(), v.Wrapped) {
			t.Fatal("FAIL: an input reached the log")
		}
	}
	for _, value := range values {
		if value != "" && strings.Contains(f.logs.String(), value) {
			t.Fatal("FAIL: a value reached the log")
		}
	}
	t.Log("PASS: nothing of an input or a value in the service's log")
}
