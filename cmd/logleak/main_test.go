package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The sample logs have exactly fourteen planted leaks and a clean gateway full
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
		wantConf := "high"
		if f.Service == "kyc-service" && f.Field == "name" {
			wantConf = "medium" // bare "name" key in text: no parent object to vouch for it
		}
		if f.Confidence != wantConf {
			t.Errorf("%s/%s/%s: confidence %s, want %s", f.Service, f.Field, f.Type, f.Confidence, wantConf)
		}
	}
	sort.Strings(got)
	want := []string{
		"kyc-service|(text)|aadhaar",
		"kyc-service|dl_no|driving_licence",
		"kyc-service|dob|date_of_birth",
		"kyc-service|epic_no|voter_id",
		"kyc-service|name|name",
		"kyc-service|pan|pan",
		"notification-worker|payload.to|email",
		"notification-worker|payload.to|phone",
		"payments-api|customer.phone|phone",
		"payments-api|message:card_number|card",
		"payments-api|message:cvv|cvv",
		"payments-api|payer.name|name",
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

func TestBaselineIgnoreAndHTML(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.json")
	if code, err := runScan([]string{"../../examples/sample-logs", "--format", "json", "--out", base}); err != nil || code != 0 {
		t.Fatalf("baseline scan: %d %v", code, err)
	}
	// Same logs against their own baseline: nothing new, so CI passes.
	if code, err := runScan([]string{"../../examples/sample-logs", "--baseline", base, "--fail-on", "critical", "--format", "json", "--out", filepath.Join(dir, "again.json")}); err != nil || code != 0 {
		t.Fatalf("rescan with baseline should pass, got %d %v", code, err)
	}
	// Ignore one service, render HTML.
	html := filepath.Join(dir, "r.html")
	code, err := runScan([]string{"../../examples/sample-logs", "--ignore", "payouts", "--ignore", "*:*:name", "--format", "html", "--out", html})
	if err != nil || code != 0 {
		t.Fatalf("html scan: %d %v", code, err)
	}
	b, _ := os.ReadFile(html)
	s := string(b)
	for _, want := range []string{"<!DOCTYPE html>", "kyc-service", "3 finding(s) ignored", "driving_licence"} {
		if !strings.Contains(s, want) {
			t.Errorf("html missing %q", want)
		}
	}
	if strings.Contains(s, "beneficiary.account_number") {
		t.Error("ignored service still in report")
	}
	if strings.Contains(s, "http://") || strings.Contains(s, "https://") {
		t.Error("html report must be self-contained (no external URLs)")
	}
}
