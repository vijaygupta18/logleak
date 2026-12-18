// Command logleak finds Indian personal data (Aadhaar, PAN, cards, UPI IDs,
// phones ...) in logs, reports where it comes from, and generates redaction
// rules for the log pipeline. It only ever reads.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/vijaygupta18/logleak/internal/detect"
	"github.com/vijaygupta18/logleak/internal/policy"
	"github.com/vijaygupta18/logleak/internal/report"
	"github.com/vijaygupta18/logleak/internal/rules"
	"github.com/vijaygupta18/logleak/internal/scan"
)

// version is set by the release build (-X main.version=...). For
// "go install ...@vX.Y.Z" builds it comes from the module build info.
var version = "dev"

func init() {
	if version != "dev" {
		return
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		version = strings.TrimPrefix(bi.Main.Version, "v")
	}
}

const usage = `logleak — find Indian personal data in your logs, and stop it at the source.

Usage:
  logleak scan [flags] <file|dir|->...         log files (plain, JSON lines, .gz) or stdin
  logleak scan --es <url> --index <pattern>    Elasticsearch / OpenSearch
  logleak scan --s3 s3://bucket/prefix         S3 (sampled objects)
  logleak scan --cloudwatch '/ecs/*'           CloudWatch Logs
  logleak scan --loki <url> --loki-query '{app="kyc"}'   Grafana Loki
  logleak version

Every source is read-only. Raw values never appear in the output.

Flags:
`

type options struct {
	es, index, esUser, esPass, esAPIKey, since string
	insecure                                   bool
	limit                                      int64
	format, out                                string
	rulesFmt, rulesOut                         string
	rulesAll                                   bool
	failOn, minConf                            string
	workers                                    int
	noColor, includeIP                         bool
	service                                    string
	s3                                         multiFlag
	s3Max                                      int
	awsRegion, awsProfile, awsEndpoint         string
	cloudwatch                                 string
	loki, lokiQuery, lokiUser, lokiPass        string
	lokiToken, lokiOrg                         string
	ignore                                     multiFlag
	ignoreFile, baseline                       string
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		newFlagSet(&options{}).PrintDefaults()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "--version", "-v":
		fmt.Println("logleak", strings.TrimPrefix(version, "v"))
	case "scan":
		code, err := runScan(os.Args[2:])
		if err != nil {
			fmt.Fprintln(os.Stderr, "logleak:", err)
		}
		os.Exit(code)
	case "help", "-h", "--help":
		fmt.Fprint(os.Stdout, usage)
		fs := newFlagSet(&options{})
		fs.SetOutput(os.Stdout)
		fs.PrintDefaults()
	default:
		fmt.Fprintf(os.Stderr, "logleak: unknown command %q (try: logleak scan ./logs)\n", os.Args[1])
		os.Exit(2)
	}
}

func newFlagSet(o *options) *flag.FlagSet {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.StringVar(&o.es, "es", "", "Elasticsearch/OpenSearch URL, e.g. https://es:9200")
	fs.StringVar(&o.index, "index", "", "index or pattern to scan, e.g. logs-*")
	fs.StringVar(&o.esUser, "es-user", os.Getenv("LOGLEAK_ES_USER"), "basic-auth user (env LOGLEAK_ES_USER)")
	fs.StringVar(&o.esPass, "es-password", "", "basic-auth password (prefer env LOGLEAK_ES_PASSWORD)")
	fs.StringVar(&o.esAPIKey, "es-api-key", "", "API key (prefer env LOGLEAK_ES_API_KEY)")
	fs.StringVar(&o.since, "since", "", "only logs newer than this, e.g. 30m, 24h, 7d (Elasticsearch, CloudWatch, Loki; default 24h for the last two)")
	fs.StringVar(&o.service, "service", "", "service name for files and stdin (default: guessed from the file name)")
	fs.Var(&o.s3, "s3", "S3 location to scan, s3://bucket/prefix (repeatable)")
	fs.IntVar(&o.s3Max, "s3-max-objects", 1000, "max objects per S3 location, sampled evenly across the listing")
	fs.StringVar(&o.awsRegion, "aws-region", "", "AWS region (default from the AWS config chain)")
	fs.StringVar(&o.awsProfile, "aws-profile", "", "AWS shared config profile")
	fs.StringVar(&o.awsEndpoint, "aws-endpoint", "", "custom AWS endpoint (MinIO, LocalStack)")
	fs.StringVar(&o.cloudwatch, "cloudwatch", "", "CloudWatch log groups, comma-separated; a trailing * matches a prefix")
	fs.StringVar(&o.loki, "loki", "", "Grafana Loki URL, e.g. http://loki:3100")
	fs.StringVar(&o.lokiQuery, "loki-query", "", `LogQL stream selector (default {job=~".+"})`)
	fs.StringVar(&o.lokiUser, "loki-user", os.Getenv("LOGLEAK_LOKI_USER"), "Loki basic-auth user (env LOGLEAK_LOKI_USER)")
	fs.StringVar(&o.lokiOrg, "loki-org", "", "Loki tenant (X-Scope-OrgID)")
	fs.BoolVar(&o.insecure, "insecure", false, "skip TLS verification (Elasticsearch)")
	fs.Int64Var(&o.limit, "limit", 0, "max lines per file / documents per index (0 = all lines, 100k docs)")
	fs.StringVar(&o.format, "format", "text", "report format: text, md, json, html")
	fs.Var(&o.ignore, "ignore", "ignore findings matching service[:field[:type]] globs (repeatable)")
	fs.StringVar(&o.ignoreFile, "ignore-file", ".logleakignore", "file of ignore rules, one per line (skipped if missing)")
	fs.StringVar(&o.baseline, "baseline", "", "previous --format json report; marks new findings and makes --fail-on count only new ones")
	fs.StringVar(&o.out, "out", "", "write the report to this file instead of stdout")
	fs.StringVar(&o.rulesFmt, "rules", "", "also generate redaction rules: "+strings.Join(rules.Formats, ", "))
	fs.StringVar(&o.rulesOut, "rules-out", "", "file for generated rules (default logleak-redact.yaml/.toml/.conf, logleak_redact.py)")
	fs.BoolVar(&o.includeIP, "include-ip", false, "also report public IPv4 addresses")
	fs.BoolVar(&o.rulesAll, "rules-all", false, "generate rules for every type, not only the ones found")
	fs.StringVar(&o.failOn, "fail-on", "", "exit 1 if a finding is at least this severe: medium, high, critical")
	fs.StringVar(&o.minConf, "min-confidence", "medium", "hide findings below this confidence: low, medium, high")
	fs.IntVar(&o.workers, "workers", runtime.NumCPU(), "files scanned in parallel")
	fs.BoolVar(&o.noColor, "no-color", false, "disable colours")
	return fs
}

// parseInterspersed lets flags appear after positional arguments.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func runScan(args []string) (int, error) {
	o := &options{}
	fs := newFlagSet(o)
	paths, err := parseInterspersed(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, nil
		}
		return 2, err
	}
	if v := os.Getenv("LOGLEAK_ES_PASSWORD"); o.esPass == "" {
		o.esPass = v
	}
	if v := os.Getenv("LOGLEAK_ES_API_KEY"); o.esAPIKey == "" {
		o.esAPIKey = v
	}
	o.lokiPass = os.Getenv("LOGLEAK_LOKI_PASSWORD")
	o.lokiToken = os.Getenv("LOGLEAK_LOKI_TOKEN")
	if len(paths) == 0 && o.es == "" && len(o.s3) == 0 && o.cloudwatch == "" && o.loki == "" {
		return 2, errNothingToScan
	}
	if o.es != "" && o.index == "" {
		return 2, errors.New("--es needs --index")
	}
	if o.failOn != "" && detect.ParseSeverity(o.failOn) == 0 {
		return 2, fmt.Errorf("--fail-on must be medium, high or critical")
	}
	switch o.format {
	case "text", "json", "md", "markdown", "html":
	default:
		return 2, fmt.Errorf("--format must be text, md, json or html")
	}
	ignore, err := policy.LoadIgnore(o.ignoreFile, o.ignoreFile == ".logleakignore")
	if err != nil {
		return 2, err
	}
	for _, rule := range o.ignore {
		if err := ignore.Add(rule); err != nil {
			return 2, fmt.Errorf("--ignore %q: %w", rule, err)
		}
	}
	var baseline policy.Baseline
	if o.baseline != "" {
		if baseline, err = policy.LoadBaseline(o.baseline); err != nil {
			return 2, err
		}
	}
	if detect.ParseConfidence(o.minConf) == 0 {
		return 2, fmt.Errorf("--min-confidence must be low, medium or high")
	}
	if o.rulesFmt != "" && rules.DefaultFile[o.rulesFmt] == "" {
		return 2, fmt.Errorf("--rules must be one of %s", strings.Join(rules.Formats, ", "))
	}
	if o.workers < 1 {
		o.workers = 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	start := time.Now()
	detOpts := detect.Options{IP: o.includeIP}
	total := scan.NewWithOptions(detOpts)

	jobs, err := buildJobs(ctx, o, paths)
	if err != nil {
		return 2, err
	}
	if err := runJobs(ctx, o.workers, jobs, detOpts, total); err != nil {
		return 2, err
	}
	total.Finish()

	findings, hidden := filterConfidence(total.Findings(), detect.ParseConfidence(o.minConf))
	findings, ignored := ignore.Filter(findings)
	r := report.Report{GeneratedAt: time.Now(), Duration: time.Since(start), Stats: total.Stats,
		Findings: findings, Hidden: hidden, Ignored: ignored}
	if baseline != nil {
		r.New = baseline.New(findings)
	}

	var w io.Writer = os.Stdout
	toTTY := isTTY(os.Stdout)
	if o.out != "" {
		f, err := os.Create(o.out)
		if err != nil {
			return 2, err
		}
		defer f.Close()
		w, toTTY = f, false
	}
	switch o.format {
	case "json":
		if err := report.WriteJSON(w, r); err != nil {
			return 2, err
		}
	case "md", "markdown":
		report.WriteMarkdown(w, r)
	case "html":
		if err := report.WriteHTML(w, r); err != nil {
			return 2, err
		}
	case "text":
		report.WriteText(w, r, toTTY && !o.noColor && os.Getenv("NO_COLOR") == "")
	default:
		return 2, fmt.Errorf("--format must be text, md or json")
	}

	if o.rulesFmt != "" {
		if err := writeRules(o, findings); err != nil {
			return 2, err
		}
	}

	if o.failOn != "" {
		min := detect.ParseSeverity(o.failOn)
		for _, f := range findings {
			if f.Severity >= min && (r.New == nil || r.New[f.Key]) {
				return 1, nil
			}
		}
	}
	return 0, nil
}

func writeRules(o *options, findings []*scan.Finding) error {
	plan := rules.PlanFor(findings, o.rulesAll)
	if len(plan.Patterns) == 0 && len(plan.Fields) == 0 {
		fmt.Fprintln(os.Stderr, "logleak: no leaks found, so no redaction rules generated (use --rules-all to force)")
		return nil
	}
	path := o.rulesOut
	if path == "" {
		path = rules.DefaultFile[o.rulesFmt]
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := rules.Write(f, o.rulesFmt, plan); err != nil {
		return err
	}
	var types []string
	seen := map[detect.Type]bool{}
	for _, p := range plan.Patterns {
		if !seen[p.Type] {
			seen[p.Type] = true
			types = append(types, string(p.Type))
		}
	}
	if len(plan.Fields) > 0 {
		types = append(types, fmt.Sprintf("%d field(s)", len(plan.Fields)))
	}
	fmt.Fprintf(os.Stderr, "logleak: wrote %s redaction rules (%s) to %s\n", o.rulesFmt, strings.Join(types, ", "), path)
	return nil
}

// filterConfidence drops findings below min and returns how many it dropped.
func filterConfidence(fs []*scan.Finding, min detect.Confidence) ([]*scan.Finding, int) {
	out := fs[:0]
	for _, f := range fs {
		if f.Confidence >= min {
			out = append(out, f)
		}
	}
	return out, len(fs) - len(out)
}

func isTTY(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
