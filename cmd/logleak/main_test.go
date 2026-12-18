package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The sample logs have exactly eight planted leaks and a clean gateway full
// of decoy IDs. This is the end-to-end precision/recall check.
func TestSampleLogsEndToEnd(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "report.json")
	rulesOut := filepath.Join(dir, "rules.yaml")
	code, err := runScan([]string{"../../examples/sample-logs", "--format", "json", "--out", out,
		"--rules", "otel", "--rules-out", rulesOut, "--fail-on", "critical"})
	if err != nil {
		t.Fatal(err)
	}
	if code != 1 {
		t.Fatalf("--fail-on critical should exit 1 when critical leaks exist, got %d", code)
	}

	var rep struct {
		Records  int64 `json:"records_scanned"`
		Hidden   int   `json:"hidden_low_confidence"`
		Findings []struct {
			Service, Field, Type, Confidence string
			Hits                             int64
		} `json:"findings"`
	}
	b, _ := os.ReadFile(out)
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range rep.Findings {
		got = append(got, f.Service+"|"+f.Field+"|"+f.Type)
		if f.Confidence != "high" {
			t.Errorf("%s/%s/%s: confidence %s", f.Service, f.Field, f.Type, f.Confidence)
		}
	}
	sort.Strings(got)
	want := []string{
		"kyc-service|(text)|aadhaar",
		"kyc-service|pan|pan",
		"notification-worker|payload.to|email",
		"notification-worker|payload.to|phone",
		"payments-api|customer.phone|phone",
		"payments-api|message:card_number|card",
		"payments-api|payer.vpa|upi_id",
		"payouts|beneficiary.account_number|bank_account",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if rep.Hidden == 0 {
		t.Error("expected decoy IDs to show up as hidden low-confidence findings")
	}

	rules, _ := os.ReadFile(rulesOut)
	for _, s := range []string{"transform/logleak_redact_pii", "# aadhaar", `body["beneficiary"]["account_number"]`} {
		if !strings.Contains(string(rules), s) {
			t.Errorf("rules missing %q", s)
		}
	}
}

func TestFlagErrors(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"--es", "http://x"},
		{"../../examples/sample-logs", "--format", "pdf"},
		{"../../examples/sample-logs", "--fail-on", "sometimes"},
		{"../../examples/sample-logs", "--rules", "splunk"},
		{"../../examples/sample-logs", "--min-confidence", "very"},
		{"does-not-exist"},
	} {
		if code, _ := runScan(args); code != 2 {
			t.Errorf("runScan(%v) = %d, want 2", args, code)
		}
	}
}
