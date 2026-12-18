package rules

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/vijaygupta18/logleak/internal/detect"
	"github.com/vijaygupta18/logleak/internal/scan"
)

const sample = `mail ravi.k@example.co.in upi ravi.k@okaxis gst 29ABCPE1234F1Z5 pan ABCPE1234F ` +
	`card 4111 1111 1111 1111 aadhaar 5234 5678 9012 phone +91 98450 12345 alt 9845012345 cc +919845067890 ` +
	`dl MH14 20110062821 {"cvv": "123", "customer_name": "Ravi Kumar"} dob=1990-04-12 ` +
	`name='Ananya Iyer' passport_no=K8765432 account_number=50100123456789 epic_no: ABC1234567`

var leaks = []string{"ravi.k@", "29ABCPE", "ABCPE1234F", "4111 1111", "5234 5678", "98450", "9845012345",
	"MH14", `"123"`, "Ravi Kumar", "1990-04-12", "Ananya", "K8765432", "50100123456789", "ABC1234567"}

var kept = []string{"XXXX-XXXX-XXXX-1111", "XXXX-XXXX-9012", "XXXXXX2345", "cc XXXXXX7890", `"cvv": "[REDACTED]"`, `name='[REDACTED]'`}

func applyGo(t *testing.T, ps []Pattern, s string) string {
	for _, p := range ps {
		re, err := regexp.Compile(p.Regex)
		if err != nil {
			t.Fatalf("%s: %v", p.Type, err)
		}
		s = re.ReplaceAllString(s, p.Replacement)
	}
	return s
}

func checkRedacted(t *testing.T, engine, out string) {
	t.Helper()
	for _, leak := range leaks {
		if strings.Contains(out, leak) {
			t.Errorf("%s: still leaks %q in:\n%s", engine, leak, out)
		}
	}
	for _, k := range kept {
		if !strings.Contains(out, k) {
			t.Errorf("%s: expected %q in:\n%s", engine, k, out)
		}
	}
}

// The patterns must be RE2 (OTel Collector, Vector) and must redact everything.
func TestPatternsRedactGo(t *testing.T) {
	checkRedacted(t, "go", applyGo(t, AllPatterns(false), sample))
}

// Run the generated Python module for real.
func TestPythonModule(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	dir := t.TempDir()
	var b bytes.Buffer
	WritePython(&b, Plan{Patterns: AllPatterns(false), Fields: []string{"beneficiary.account_number"}})
	os.WriteFile(filepath.Join(dir, "logleak_redact.py"), b.Bytes(), 0o644)
	script := `
import io, logging, sys
from logleak_redact import redact, RedactPIIFilter
out = redact(sys.stdin.read())
buf = io.StringIO()
h = logging.StreamHandler(buf)
h.setFormatter(logging.Formatter("%(message)s %(account_number)s"))
h.addFilter(RedactPIIFilter())
log = logging.getLogger("t"); log.addHandler(h); log.propagate = False
log.warning("otp to %s", "9845012345", extra={"account_number": "50100123456789"})
sys.stdout.write(out + "\n" + buf.getvalue())
`
	cmd := exec.Command(py, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); exec(sys.argv[2])", dir, script)
	cmd.Stdin = strings.NewReader(sample)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python: %v\n%s", err, out)
	}
	checkRedacted(t, "python", string(out))
	if !strings.Contains(string(out), "otp to XXXXXX2345 [REDACTED]") {
		t.Errorf("logging filter did not redact: %s", out)
	}
}

// Logstash uses Ruby (Onigmo) regexes: run the generated gsub patterns in Ruby.
func TestLogstashPatternsInRuby(t *testing.T) {
	rb, err := exec.LookPath("ruby")
	if err != nil {
		t.Skip("ruby not installed")
	}
	var lines []string
	for _, p := range AllPatterns(false) {
		lines = append(lines, rubyRegex(p.Regex)+"\t"+rubyRepl(p.Replacement))
	}
	script := `pats = File.read(ARGV[0]).split("\n").map { |l| r, s = l.split("\t", 2); [Regexp.new(r), s] }
s = STDIN.read
pats.each { |r, rep| s = s.gsub(r, rep) }
print s`
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "pats.tsv"), []byte(strings.Join(lines, "\n")), 0o644)
	cmd := exec.Command(rb, "-e", script, filepath.Join(dir, "pats.tsv"))
	cmd.Stdin = strings.NewReader(sample)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ruby: %v\n%s", err, out)
	}
	checkRedacted(t, "ruby", string(out))
}

func TestWriters(t *testing.T) {
	p := PlanFor([]*scan.Finding{
		{Key: scan.Key{Service: "s", Field: "beneficiary.account_number", Type: detect.BankAccount}},
		{Key: scan.Key{Service: "s", Field: "kyc.passport-no", Type: detect.Passport}},
		{Key: scan.Key{Service: "s", Field: "message:name", Type: detect.Name}},
		{Key: scan.Key{Service: "s", Field: "card_number", Type: detect.Card}},
	}, false)
	if strings.Join(p.Fields, ",") != "beneficiary.account_number,kyc.passport-no" {
		t.Fatalf("fields = %v (text-derived fields must not become structured field rules)", p.Fields)
	}
	for _, f := range Formats {
		var b bytes.Buffer
		if err := Write(&b, f, p); err != nil {
			t.Fatal(err)
		}
		if b.Len() == 0 {
			t.Fatalf("%s: empty", f)
		}
	}
	var otel, vec, ls bytes.Buffer
	WriteOTel(&otel, p)
	WriteVector(&vec, p)
	WriteLogstash(&ls, p)
	for _, c := range []struct{ out, want string }{
		{otel.String(), `"XXXX-XXXX-XXXX-$$1"`},
		{otel.String(), `body["beneficiary"]["account_number"]`},
		{vec.String(), `."passport-no"`},
		{ls.String(), `if [beneficiary][account_number] { mutate { replace => { "[beneficiary][account_number]" => "[REDACTED]" } } }`},
		{ls.String(), `XXXX-XXXX-XXXX-\1`},
	} {
		if !strings.Contains(c.out, c.want) {
			t.Errorf("missing %q in:\n%s", c.want, c.out)
		}
	}
	if strings.Contains(ls.String(), `\"`) {
		t.Error("logstash output must not rely on escaped quotes")
	}
}
