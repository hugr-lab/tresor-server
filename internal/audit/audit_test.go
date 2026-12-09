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
