package audit

import (
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// the OTLP record carries the event's correlation id (spec 040) as an attribute, and none when there is none
func TestRecordCorrelationID(t *testing.T) {
	attrs := func(e Event) map[string]string {
		out := map[string]string{}
		r := record(e)
		r.WalkAttributes(func(kv attribute.KeyValue) bool {
			out[string(kv.Key)] = kv.Value.AsString()
			return true
		})
		return out
	}
	if got := attrs(Event{Kind: KindWrite, Outcome: "ok", CorrelationID: "stmt-42"})["tresor.correlation_id"]; got != "stmt-42" {
		t.Fatalf("the record's correlation id: %q", got)
	}
	if _, ok := attrs(Event{Kind: KindWrite, Outcome: "ok"})["tresor.correlation_id"]; ok {
		t.Fatal("a correlation id on a record with none")
	}
}

// a list's record (spec 048) carries its count - 0 too - and its type filter; other events carry neither
func TestRecordList(t *testing.T) {
	attrs := func(e Event) map[string]attribute.Value {
		out := map[string]attribute.Value{}
		r := record(e)
		r.WalkAttributes(func(kv attribute.KeyValue) bool {
			out[string(kv.Key)] = kv.Value
			return true
		})
		return out
	}
	zero, two := 0, 2
	got := attrs(Event{Kind: KindList, Outcome: "ok", Entry: "secret", Count: &zero})
	if c, ok := got["tresor.count"]; !ok || c.AsInt64() != 0 {
		t.Fatalf("a list of none: %v", got)
	}
	if _, ok := got["tresor.type"]; ok {
		t.Fatal("a type on a list with no filter")
	}
	got = attrs(Event{Kind: KindList, Outcome: "ok", Entry: "secret", Type: "http", Count: &two})
	if got["tresor.count"].AsInt64() != 2 || got["tresor.type"].AsString() != "http" {
		t.Fatalf("a list by type: %v", got)
	}
	if _, ok := attrs(Event{Kind: KindWhoami, Outcome: "ok"})["tresor.count"]; ok {
		t.Fatal("a count on whoami")
	}
}
