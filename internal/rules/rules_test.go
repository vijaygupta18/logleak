package rules

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

// The generated patterns must be RE2 (what the OTel Collector uses) and must
// actually redact the values the scanner finds.
func TestPatternsRedact(t *testing.T) {
	in := "mail ravi.k@example.co.in upi ravi.k@okaxis gst 29ABCPE1234F1Z5 pan ABCPE1234F " +
		"card 4111 1111 1111 1111 aadhaar 5234 5678 9012 phone +91 98450 12345 alt 9845012345"
	out := in
	for _, p := range Patterns() {
		re, err := regexp.Compile(p.Regex)
		if err != nil {
			t.Fatalf("%s: %v", p.Type, err)
		}
		out = re.ReplaceAllString(out, p.Replacement)
	}
	for _, leak := range []string{"ravi.k@", "29ABCPE", "ABCPE1234F", "4111 1111", "5234 5678", "98450", "9845012345"} {
		if strings.Contains(out, leak) {
			t.Fatalf("still leaks %q in %q", leak, out)
		}
	}
	for _, kept := range []string{"XXXX-XXXX-XXXX-1111", "XXXX-XXXX-9012", "XXXXXX2345"} {
		if !strings.Contains(out, kept) {
			t.Fatalf("expected %q in %q", kept, out)
		}
	}
}

func TestWriters(t *testing.T) {
	p := Plan{Patterns: Patterns(), Fields: []string{"bank.account_number", "kyc.passport-no"}}
	var otel, vec bytes.Buffer
	WriteOTel(&otel, p)
	WriteVector(&vec, p)
	if !strings.Contains(otel.String(), `"XXXX-XXXX-$$1"`) {
		t.Fatal("otel replacement must escape $ for collector env interpolation")
	}
	if !strings.Contains(otel.String(), `body["bank"]["account_number"]`) {
		t.Fatal("otel field path")
	}
	if !strings.Contains(vec.String(), `."passport-no"`) {
		t.Fatal("vector path quoting")
	}
}
