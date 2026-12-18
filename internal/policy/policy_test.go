package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vijaygupta18/logleak/internal/detect"
	"github.com/vijaygupta18/logleak/internal/scan"
)

func f(svc, field string, t detect.Type) *scan.Finding {
	return &scan.Finding{Key: scan.Key{Service: svc, Field: field, Type: t}}
}

func TestIgnore(t *testing.T) {
	ig, err := ParseIgnore(strings.NewReader(`
# known and accepted
api-gateway
*:request_id:*        # ids
payments-api:payer.name:name
*:message:phone:phone
`))
	if err != nil {
		t.Fatal(err)
	}
	all := []*scan.Finding{
		f("api-gateway", "trace", detect.Card),
		f("kyc", "request_id", detect.Aadhaar),
		f("payments-api", "payer.name", detect.Name),
		f("payments-api", "payer.vpa", detect.UPI),
		f("notify", "message:phone", detect.Phone),
	}
	kept, ignored := ig.Filter(all)
	if ignored != 4 || len(kept) != 1 || kept[0].Type != detect.UPI {
		t.Fatalf("kept=%v ignored=%d", kept, ignored)
	}
}

func TestIgnoreBadPattern(t *testing.T) {
	if _, err := ParseIgnore(strings.NewReader("svc:[bad")); err == nil {
		t.Fatal("expected error for malformed glob")
	}
}

func TestBaseline(t *testing.T) {
	p := filepath.Join(t.TempDir(), "old.json")
	os.WriteFile(p, []byte(`{"findings":[{"service":"kyc","field":"pan","type":"pan"}]}`), 0o644)
	b, err := LoadBaseline(p)
	if err != nil {
		t.Fatal(err)
	}
	nw := b.New([]*scan.Finding{f("kyc", "pan", detect.PAN), f("kyc", "dob", detect.DOB)})
	if len(nw) != 1 || !nw[scan.Key{Service: "kyc", Field: "dob", Type: detect.DOB}] {
		t.Fatalf("new = %v", nw)
	}
}
