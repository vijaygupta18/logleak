package scan

import (
	"testing"

	"github.com/vijaygupta18/logleak/internal/detect"
)

func findingsByKey(s *Scanner) map[Key]*Finding {
	out := map[Key]*Finding{}
	for _, f := range s.Findings() {
		out[f.Key] = f
	}
	return out
}

func TestJSONFieldsServiceAndTime(t *testing.T) {
	s := New()
	o := Origin{Source: "f.jsonl", DefaultService: "fallback"}
	s.Line(o, []byte(`{"@timestamp":"2026-12-01T10:00:00Z","service":{"name":"payments"},"customer":{"phone":"+919845012345"}}`))
	s.Line(o, []byte(`{"@timestamp":"2026-12-03T10:00:00Z","service":{"name":"payments"},"customer":{"phone":"+919845012345"}}`))

	f := findingsByKey(s)[Key{Service: "payments", Field: "customer.phone", Type: detect.Phone}]
	if f == nil {
		t.Fatalf("missing finding, got %+v", s.Findings())
	}
	if f.Hits != 2 || f.Distinct() != 1 {
		t.Fatalf("hits=%d distinct=%d, want 2/1", f.Hits, f.Distinct())
	}
	if f.First.Day() != 1 || f.Last.Day() != 3 {
		t.Fatalf("first/last = %v / %v", f.First, f.Last)
	}
}

func TestEmbeddedJSONAndTextKeys(t *testing.T) {
	s := New()
	o := Origin{Source: "x.log", DefaultService: "notify"}
	s.Line(o, []byte(`{"payload":"{\"to\":\"9845012345\",\"email\":\"a.b@example.com\"}"}`))
	s.Line(o, []byte(`2026-12-01 10:00:00 WARN pan=ABCPE1234F mismatch`))

	got := findingsByKey(s)
	for _, k := range []Key{
		{Service: "notify", Field: "payload.to", Type: detect.Phone},
		{Service: "notify", Field: "payload.email", Type: detect.Email},
		{Service: "notify", Field: "pan", Type: detect.PAN},
	} {
		if got[k] == nil {
			t.Errorf("missing %+v; got %v", k, keys(got))
		}
	}
	if f := got[Key{Service: "notify", Field: "payload.to", Type: detect.Phone}]; f != nil && f.Confidence != detect.High {
		t.Errorf("phone under 'to' should be high confidence, got %s", f.Confidence)
	}
}

func TestIDsAreLowConfidence(t *testing.T) {
	s := New()
	o := Origin{Source: "gw.log", DefaultService: "gw"}
	// 4111111111111111 passes Luhn; under "trace" it is an ID, not a card.
	s.Line(o, []byte(`{"trace":"4111111111111111","request_id":"919845012345"}`))
	s.Line(o, []byte(`GET /v1/orders/919845012345 200`))
	for _, f := range s.Findings() {
		if f.Confidence != detect.Low {
			t.Errorf("%s/%s/%s should be low confidence, got %s", f.Service, f.Field, f.Type, f.Confidence)
		}
	}
}

func TestMergeUnionsDistinct(t *testing.T) {
	a, b := New(), New()
	o := Origin{Source: "a", DefaultService: "svc"}
	a.Line(o, []byte(`{"phone":"9845012345"}`))
	b.Line(Origin{Source: "b", DefaultService: "svc"}, []byte(`{"phone":"9845012345"}`))
	b.Line(Origin{Source: "b", DefaultService: "svc"}, []byte(`{"phone":"9845012346"}`))
	a.Merge(b)
	f := a.Findings()[0]
	if f.Hits != 3 || f.Distinct() != 2 || len(f.Sources()) != 2 {
		t.Fatalf("hits=%d distinct=%d sources=%v", f.Hits, f.Distinct(), f.Sources())
	}
}

func keys(m map[Key]*Finding) []Key {
	var out []Key
	for k := range m {
		out = append(out, k)
	}
	return out
}
