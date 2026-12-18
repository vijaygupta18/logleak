package source

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestServiceFromPath(t *testing.T) {
	for in, want := range map[string]string{
		"/logs/payments-api-2026-12-01.log.gz": "payments-api",
		"/logs/kyc-service.log":                "kyc-service",
		"/var/log/checkout/app.log":            "checkout",
		"/x/notification-worker.20261201.json": "notification-worker",
	} {
		if got := ServiceFromPath(in); got != want {
			t.Errorf("ServiceFromPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestServiceFromIndex(t *testing.T) {
	for in, want := range map[string]string{
		"logs-payments-2026.12.18":               "logs-payments",
		".ds-logs-kyc-default-2026.12.18-000001": "logs-kyc-default",
		"app-logs":                               "app-logs",
	} {
		if got := ServiceFromIndex(in); got != want {
			t.Errorf("ServiceFromIndex(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReadLinesGzipAndLimit(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.log.gz")
	f, _ := os.Create(p)
	gz := gzip.NewWriter(f)
	io.WriteString(gz, "one\ntwo\nthree\n")
	gz.Close()
	f.Close()

	var got []string
	if err := ReadLines(p, 2, func(l []byte) { got = append(got, string(l)) }); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "one,two" {
		t.Fatalf("got %v", got)
	}
}

func TestExpandPathsSkipsBinaryAndHidden(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "ok.log"), []byte("hello\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "blob.bin"), []byte{0, 1, 2}, 0o644)
	os.Mkdir(filepath.Join(dir, ".git"), 0o755)
	os.WriteFile(filepath.Join(dir, ".git", "x.log"), []byte("x\n"), 0o644)
	files, err := ExpandPaths([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || filepath.Base(files[0].Path) != "ok.log" {
		t.Fatalf("got %+v", files)
	}
}

// A fake Elasticsearch: two scroll pages, then empty. Checks that only
// read endpoints are used and the scroll is cleared.
func TestScanElasticScrolls(t *testing.T) {
	var cleared atomic.Bool
	var page atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "ApiKey k" {
			http.Error(w, "no auth", 401)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/logs-*/_search":
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			if body["query"].(map[string]any)["range"] == nil {
				t.Errorf("--since should become a range query, got %v", body["query"])
			}
			io.WriteString(w, `{"_scroll_id":"s1","hits":{"hits":[{"_index":"logs-a","_source":{"phone":"9845012345"}},{"_index":"logs-a","_source":{"x":1}}]}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/_search/scroll":
			if page.Add(1) == 1 {
				io.WriteString(w, `{"_scroll_id":"s2","hits":{"hits":[{"_index":"logs-b","_source":{"y":2}}]}}`)
				return
			}
			io.WriteString(w, `{"_scroll_id":"s2","hits":{"hits":[]}}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/_search/scroll":
			cleared.Store(true)
			io.WriteString(w, `{}`)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			http.Error(w, "nope", 400)
		}
	}))
	defer srv.Close()

	var docs []string
	err := ScanElastic(context.Background(), ElasticConfig{URL: srv.URL, Index: "logs-*", APIKey: "k", Since: "7d"},
		func(index string, doc map[string]any) { docs = append(docs, index) })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(docs, ",") != "logs-a,logs-a,logs-b" {
		t.Fatalf("docs = %v", docs)
	}
	if !cleared.Load() {
		t.Fatal("scroll was not cleared")
	}
}

func TestScanElasticRejectsBadIndex(t *testing.T) {
	err := ScanElastic(context.Background(), ElasticConfig{URL: "http://x", Index: "logs/../_delete_by_query"}, nil)
	if err == nil {
		t.Fatal("expected invalid index error")
	}
}
