package source

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// isolateAWS makes the SDK use dummy static credentials and never read the
// developer's ~/.aws or call the instance metadata service.
func isolateAWS(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_CONFIG_FILE", "/dev/null")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
}

func TestS3ListSampleAndRead(t *testing.T) {
	isolateAWS(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("S3 must be read-only, got %s %s", r.Method, r.URL)
		}
		switch {
		case r.URL.Path == "/logs-bucket" && r.URL.Query().Get("list-type") == "2":
			w.Header().Set("Content-Type", "application/xml")
			io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>logs-bucket</Name><Prefix>prod/</Prefix><KeyCount>3</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>
<Contents><Key>prod/payments-api/2026/12/18/part-0001.log.gz</Key><Size>40</Size></Contents>
<Contents><Key>prod/kyc-service/2026/12/18/part-0001.log</Key><Size>20</Size></Contents>
<Contents><Key>prod/empty/</Key><Size>0</Size></Contents>
</ListBucketResult>`)
		case strings.HasSuffix(r.URL.Path, ".gz"):
			gz := gzip.NewWriter(w)
			io.WriteString(gz, "line one\nline two\n")
			gz.Close()
		case strings.HasPrefix(r.URL.Path, "/logs-bucket/prod/"):
			io.WriteString(w, "a\nb\nc\n")
		default:
			http.Error(w, "not found", 404)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	rd, err := NewS3Reader(ctx, AWSConfig{Region: "ap-south-1", Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	objs, err := rd.List(ctx, "s3://logs-bucket/prod/", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(objs) != 2 || objs[0].Service != "payments-api" || objs[1].Service != "kyc-service" {
		t.Fatalf("objects = %+v", objs)
	}
	var lines []string
	for _, o := range objs {
		if err := rd.Read(ctx, o, 0, func(l []byte) { lines = append(lines, string(l)) }); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Join(lines, ",") != "line one,line two,a,b,c" {
		t.Fatalf("lines = %v", lines)
	}
}

func TestSampleEvenly(t *testing.T) {
	var keys []string
	for i := 0; i < 100; i++ {
		keys = append(keys, string(rune('a'+i%26))+strings.Repeat("x", i))
	}
	got := sampleEvenly(keys, 10)
	if len(got) != 10 || got[0] != keys[0] || got[9] != keys[90] {
		t.Fatalf("sample = %d items, first %q last %q", len(got), got[0], got[len(got)-1])
	}
}

func TestServiceFromObjectKey(t *testing.T) {
	for _, c := range [][3]string{
		{"prod/payments-api/2026/12/18/part-1.gz", "prod/", "payments-api"},
		{"AWSLogs/123456789012/elasticloadbalancing/ap-south-1/2026/12/18/x.log.gz", "", "elasticloadbalancing"},
		{"kyc/dt=2026-12-18/hour=10/a.json", "", "kyc"},
		{"app-logs/x.log", "app-logs/", "app-logs"},
	} {
		if got := ServiceFromObjectKey(c[0], c[1]); got != c[2] {
			t.Errorf("ServiceFromObjectKey(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

func TestCloudWatch(t *testing.T) {
	isolateAWS(t)
	var filtered []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		json.NewDecoder(r.Body).Decode(&in)
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		switch target := r.Header.Get("X-Amz-Target"); target {
		case "Logs_20140328.DescribeLogGroups":
			if in["logGroupNamePrefix"] != "/ecs/" {
				t.Errorf("prefix = %v", in["logGroupNamePrefix"])
			}
			io.WriteString(w, `{"logGroups":[{"logGroupName":"/ecs/kyc-service"},{"logGroupName":"/ecs/payments-api"}]}`)
		case "Logs_20140328.FilterLogEvents":
			g := in["logGroupName"].(string)
			filtered = append(filtered, g)
			if in["startTime"] == nil {
				t.Error("startTime must be set from --since")
			}
			io.WriteString(w, `{"events":[{"timestamp":1765000000000,"message":"otp sent to +919845012345","logStreamName":"s"}]}`)
		default:
			t.Errorf("unexpected call %q", target)
			http.Error(w, "nope", 400)
		}
	}))
	defer srv.Close()

	var got []string
	err := ScanCloudWatch(context.Background(), CloudWatchConfig{
		AWSConfig: AWSConfig{Region: "ap-south-1", Endpoint: srv.URL},
		Groups:    []string{"/ecs/*", "/aws/lambda/notify"}, Since: time.Hour,
	}, func(group string, ts time.Time, msg string) {
		got = append(got, ServiceFromLogGroup(group)+"|"+msg)
		if ts.IsZero() {
			t.Error("event timestamp lost")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || !strings.HasPrefix(got[0], "kyc-service|otp sent") || !strings.HasPrefix(got[2], "notify|") {
		t.Fatalf("got %v (filtered %v)", got, filtered)
	}
	if strings.Join(filtered, ",") != "/ecs/kyc-service,/ecs/payments-api,/aws/lambda/notify" {
		t.Fatalf("filtered groups = %v", filtered)
	}
}

func TestLokiPagesBackward(t *testing.T) {
	now := time.Now()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("X-Scope-OrgID") != "tenant1" || r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("auth headers missing: %v", r.Header)
		}
		q := r.URL.Query()
		if q.Get("direction") != "backward" || q.Get("query") != `{app="kyc"}` {
			t.Errorf("query = %v", q)
		}
		ts := func(secAgo int) string {
			return strconv.FormatInt(now.Add(-time.Duration(secAgo)*time.Second).UnixNano(), 10)
		}
		switch calls {
		case 1:
			io.WriteString(w, `{"data":{"result":[{"stream":{"app":"kyc"},"values":[["`+ts(1)+`","c"],["`+ts(2)+`","b"]]}]}}`)
		case 2:
			if end, _ := strconv.ParseInt(q.Get("end"), 10, 64); end >= now.Add(-2*time.Second).UnixNano() {
				t.Errorf("second page must end before the oldest line already seen")
			}
			io.WriteString(w, `{"data":{"result":[{"stream":{"app":"kyc"},"values":[["`+ts(3)+`","a"]]}]}}`)
		default:
			io.WriteString(w, `{"data":{"result":[]}}`)
		}
	}))
	defer srv.Close()
	var lines []string
	err := ScanLoki(context.Background(), LokiConfig{URL: srv.URL, Query: `{app="kyc"}`, Limit: 10, PageSize: 2, Token: "tok", OrgID: "tenant1"},
		func(service string, _ map[string]string, _ time.Time, line string) {
			lines = append(lines, service+":"+line)
		})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(lines, ",") != "kyc:c,kyc:b,kyc:a" {
		t.Fatalf("lines = %v after %d calls", lines, calls)
	}
}
