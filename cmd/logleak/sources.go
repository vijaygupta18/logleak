package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vijaygupta18/logleak/internal/detect"
	"github.com/vijaygupta18/logleak/internal/scan"
	"github.com/vijaygupta18/logleak/internal/source"
)

// job scans one unit of work (a file, an S3 object, an index ...) into s.
type job struct {
	name  string
	fatal bool // a failure aborts the whole scan (bad credentials, unreachable cluster)
	run   func(ctx context.Context, s *scan.Scanner) error
}

// buildJobs turns paths and source flags into jobs. Listing S3 happens here.
func buildJobs(ctx context.Context, o *options, paths []string) ([]job, error) {
	var jobs []job
	if len(paths) > 0 {
		files, err := source.ExpandPaths(paths)
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			f := f
			svc := f.Service
			if o.service != "" {
				svc = o.service
			}
			jobs = append(jobs, job{name: f.Path, run: func(_ context.Context, s *scan.Scanner) error {
				origin := scan.Origin{Source: f.Path, DefaultService: svc}
				return source.ReadLines(f.Path, o.limit, func(line []byte) { s.Line(origin, line) })
			}})
		}
	}

	if o.es != "" {
		jobs = append(jobs, job{name: "elasticsearch " + o.index, fatal: true, run: func(ctx context.Context, s *scan.Scanner) error {
			return source.ScanElastic(ctx, source.ElasticConfig{
				URL: o.es, Index: o.index, User: o.esUser, Password: o.esPass, APIKey: o.esAPIKey,
				Since: o.since, Limit: o.limit, Insecure: o.insecure,
			}, func(index string, doc map[string]any) {
				s.Doc(scan.Origin{Source: "es:" + index, DefaultService: source.ServiceFromIndex(index)}, doc)
			})
		}})
	}

	awsCfg := source.AWSConfig{Region: o.awsRegion, Profile: o.awsProfile, Endpoint: o.awsEndpoint}
	if len(o.s3) > 0 {
		rd, err := source.NewS3Reader(ctx, awsCfg)
		if err != nil {
			return nil, err
		}
		for _, uri := range o.s3 {
			objs, err := rd.List(ctx, uri, o.s3Max)
			if err != nil {
				return nil, err
			}
			fmt.Fprintf(os.Stderr, "logleak: %s: scanning %d object(s)\n", uri, len(objs))
			for _, obj := range objs {
				obj := obj
				jobs = append(jobs, job{name: "s3://" + obj.Bucket + "/" + obj.Key, run: func(ctx context.Context, s *scan.Scanner) error {
					origin := scan.Origin{Source: "s3://" + obj.Bucket + "/" + obj.Key, DefaultService: obj.Service}
					return rd.Read(ctx, obj, o.limit, func(line []byte) { s.Line(origin, line) })
				}})
			}
		}
	}

	if o.cloudwatch != "" {
		since, err := parseSince(o.since, 24*time.Hour)
		if err != nil {
			return nil, err
		}
		groups := splitList(o.cloudwatch)
		jobs = append(jobs, job{name: "cloudwatch", fatal: true, run: func(ctx context.Context, s *scan.Scanner) error {
			return source.ScanCloudWatch(ctx, source.CloudWatchConfig{AWSConfig: awsCfg, Groups: groups, Since: since, Limit: o.limit},
				func(group string, ts time.Time, msg string) {
					s.LineAt(scan.Origin{Source: "cloudwatch:" + group, DefaultService: source.ServiceFromLogGroup(group)}, []byte(msg), ts)
				})
		}})
	}

	if o.loki != "" {
		since, err := parseSince(o.since, 24*time.Hour)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, job{name: "loki", fatal: true, run: func(ctx context.Context, s *scan.Scanner) error {
			return source.ScanLoki(ctx, source.LokiConfig{URL: o.loki, Query: o.lokiQuery, Since: since, Limit: o.limit,
				User: o.lokiUser, Password: o.lokiPass, Token: o.lokiToken, OrgID: o.lokiOrg},
				func(service string, labels map[string]string, ts time.Time, line string) {
					s.LineAt(scan.Origin{Source: "loki:" + labelString(labels), DefaultService: service}, []byte(line), ts)
				})
		}})
	}
	return jobs, nil
}

// runJobs runs jobs on a pool of workers, each with its own scanner, and
// merges the results into total. Non-fatal errors are reported and skipped.
func runJobs(ctx context.Context, workers int, jobs []job, detOpts detect.Options, total *scan.Scanner) error {
	ch := make(chan job)
	var (
		mu       sync.Mutex
		fatalErr error
		warned   int
		wg       sync.WaitGroup
	)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := scan.NewWithOptions(detOpts)
			for j := range ch {
				if err := j.run(ctx, s); err != nil && ctx.Err() == nil {
					mu.Lock()
					if j.fatal {
						if fatalErr == nil {
							fatalErr = fmt.Errorf("%s: %w", j.name, err)
						}
						cancel()
					} else {
						if warned < 10 {
							fmt.Fprintln(os.Stderr, "logleak: warning:", err)
						}
						warned++
					}
					mu.Unlock()
				}
			}
			mu.Lock()
			total.Merge(s)
			mu.Unlock()
		}()
	}
send:
	for _, j := range jobs {
		select {
		case ch <- j:
		case <-ctx.Done():
			break send
		}
	}
	close(ch)
	wg.Wait()
	if warned > 10 {
		fmt.Fprintf(os.Stderr, "logleak: %d more warning(s) suppressed\n", warned-10)
	}
	if fatalErr != nil {
		return fatalErr
	}
	return ctx.Err()
}

var sinceRe = regexp.MustCompile(`^(\d+)([smhdw])$`)

// parseSince parses 30m, 24h, 7d, 2w. Empty means def.
func parseSince(s string, def time.Duration) (time.Duration, error) {
	if s == "" {
		return def, nil
	}
	m := sinceRe.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("--since must look like 30m, 24h, 7d or 2w, got %q", s)
	}
	n, _ := strconv.Atoi(m[1])
	unit := map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}[m[2]]
	return time.Duration(n) * unit, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func labelString(l map[string]string) string {
	keys := make([]string, 0, len(l))
	for k := range l {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + strconv.Quote(l[k])
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// multiFlag collects a repeatable string flag.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

var errNothingToScan = errors.New("nothing to scan: give files/directories (or - for stdin), or one of --es, --s3, --cloudwatch, --loki")
