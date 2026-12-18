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
	"strings"
	"sync"
	"time"

	"github.com/vijaygupta18/logleak/internal/detect"
	"github.com/vijaygupta18/logleak/internal/report"
	"github.com/vijaygupta18/logleak/internal/rules"
	"github.com/vijaygupta18/logleak/internal/scan"
	"github.com/vijaygupta18/logleak/internal/source"
)

var version = "0.1.0"

const usage = `logleak — find Indian personal data in your logs, and stop it at the source.

Usage:
  logleak scan [flags] <file|dir>...        scan log files (plain, JSON lines, .gz)
  logleak scan --es <url> --index <pattern> scan Elasticsearch / OpenSearch (read-only)
  logleak version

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
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		newFlagSet(&options{}).PrintDefaults()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "--version", "-v":
		fmt.Println("logleak", version)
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
	fs.StringVar(&o.since, "since", "", "only documents newer than this, e.g. 24h, 7d (Elasticsearch)")
	fs.BoolVar(&o.insecure, "insecure", false, "skip TLS verification (Elasticsearch)")
	fs.Int64Var(&o.limit, "limit", 0, "max lines per file / documents per index (0 = all lines, 100k docs)")
	fs.StringVar(&o.format, "format", "text", "report format: text, md, json")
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
	if len(paths) == 0 && o.es == "" {
		return 2, errors.New("nothing to scan: give log files/directories, or --es and --index")
	}
	if o.es != "" && o.index == "" {
		return 2, errors.New("--es needs --index")
	}
	if o.failOn != "" && detect.ParseSeverity(o.failOn) == 0 {
		return 2, fmt.Errorf("--fail-on must be medium, high or critical")
	}
	switch o.format {
	case "text", "json", "md", "markdown":
	default:
		return 2, fmt.Errorf("--format must be text, md or json")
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

	if len(paths) > 0 {
		files, err := source.ExpandPaths(paths)
		if err != nil {
			return 2, err
		}
		total.Stats.Sources += len(files)
		if err := scanFiles(ctx, files, o, detOpts, total); err != nil {
			return 2, err
		}
	}
	if o.es != "" {
		indexes := map[string]bool{}
		s := scan.NewWithOptions(detOpts)
		err := source.ScanElastic(ctx, source.ElasticConfig{
			URL: o.es, Index: o.index, User: o.esUser, Password: o.esPass, APIKey: o.esAPIKey,
			Since: o.since, Limit: o.limit, Insecure: o.insecure,
		}, func(index string, doc map[string]any) {
			indexes[index] = true
			s.Doc(scan.Origin{Source: index, DefaultService: source.ServiceFromIndex(index)}, doc)
		})
		if err != nil {
			return 2, err
		}
		total.Merge(s)
		total.Stats.Sources += len(indexes)
	}
	total.Finish()

	findings, hidden := filterConfidence(total.Findings(), detect.ParseConfidence(o.minConf))
	r := report.Report{GeneratedAt: time.Now(), Duration: time.Since(start), Stats: total.Stats, Findings: findings, Hidden: hidden}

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
			if f.Severity >= min {
				return 1, nil
			}
		}
	}
	return 0, nil
}

func scanFiles(ctx context.Context, files []source.File, o *options, detOpts detect.Options, total *scan.Scanner) error {
	jobs := make(chan source.File)
	var (
		mu       sync.Mutex
		firstErr error
		wg       sync.WaitGroup
	)
	for i := 0; i < o.workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := scan.NewWithOptions(detOpts)
			for f := range jobs {
				origin := scan.Origin{Source: f.Path, DefaultService: f.Service}
				err := source.ReadLines(f.Path, o.limit, func(line []byte) { s.Line(origin, line) })
				if err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
				}
			}
			mu.Lock()
			total.Merge(s)
			mu.Unlock()
		}()
	}
	for _, f := range files {
		select {
		case jobs <- f:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(jobs)
	wg.Wait()
	if firstErr != nil {
		fmt.Fprintln(os.Stderr, "logleak: warning:", firstErr)
	}
	return ctx.Err()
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
