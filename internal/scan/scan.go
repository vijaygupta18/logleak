// Package scan turns log records into aggregated PII findings.
package scan

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vijaygupta18/logleak/internal/detect"
)

// MaxDistinct caps the per-finding set of value hashes kept in memory.
const MaxDistinct = 200_000

// Key groups findings.
type Key struct {
	Service string
	Field   string
	Type    detect.Type
}

// Finding is everything known about one (service, field, type).
type Finding struct {
	Key
	Severity   detect.Severity
	Confidence detect.Confidence
	Hits       int64
	distinct   map[uint64]struct{}
	// DistinctCapped is true when more than MaxDistinct values were seen.
	DistinctCapped bool
	First, Last    time.Time
	Sample         string
	sources        map[string]struct{}
}

// Distinct is the number of different values seen (people affected, roughly).
func (f *Finding) Distinct() int { return len(f.distinct) }

// Sources lists where the finding was seen.
func (f *Finding) Sources() []string {
	out := make([]string, 0, len(f.sources))
	for s := range f.sources {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Stats about a scan.
type Stats struct {
	Records  int64
	Bytes    int64
	Sources  int
	Rejected map[detect.Type]int64
}

// Origin describes where records come from.
type Origin struct {
	Source         string // file path or index name, for the report
	DefaultService string
}

// Scanner aggregates findings. Not safe for concurrent use; use one per
// goroutine and Merge them.
type Scanner struct {
	srcs     map[string]struct{}
	opts     detect.Options
	det      *detect.Detector
	findings map[Key]*Finding
	Stats    Stats
}

// New returns a Scanner with default detector options.
func New() *Scanner { return NewWithOptions(detect.Options{}) }

// NewWithOptions returns a Scanner whose detector uses o.
func NewWithOptions(o detect.Options) *Scanner {
	return &Scanner{srcs: map[string]struct{}{}, opts: o, det: detect.NewWithOptions(o), findings: map[Key]*Finding{}, Stats: Stats{Rejected: map[detect.Type]int64{}}}
}

// Line processes one raw log line. JSON lines are parsed; anything else is text.
func (s *Scanner) Line(o Origin, line []byte) { s.LineAt(o, line, time.Time{}) }

// LineAt is Line with a fallback timestamp for lines that carry none (for
// example CloudWatch or Loki events, whose time is in the envelope).
func (s *Scanner) LineAt(o Origin, line []byte, fallback time.Time) {
	s.srcs[o.Source] = struct{}{}
	s.Stats.Records++
	s.Stats.Bytes += int64(len(line))
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) > 1 && trimmed[0] == '{' {
		var obj map[string]any
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if dec.Decode(&obj) == nil {
			s.record(o, obj, fallback)
			return
		}
	}
	text := string(trimmed)
	ts := leadingTime(text)
	if ts.IsZero() {
		ts = fallback
	}
	s.text(o, o.DefaultService, ts, "", text)
}

// Doc processes one already-decoded JSON document (e.g. from Elasticsearch).
func (s *Scanner) Doc(o Origin, doc map[string]any) {
	s.srcs[o.Source] = struct{}{}
	s.Stats.Records++
	s.record(o, doc, time.Time{})
}

func (s *Scanner) record(o Origin, obj map[string]any, fallback time.Time) {
	svc := serviceOf(obj)
	if svc == "" {
		svc = o.DefaultService
	}
	ts := timeOf(obj)
	if ts.IsZero() {
		ts = fallback
	}
	s.walk(o, svc, ts, "", obj, 0)
}

func (s *Scanner) walk(o Origin, svc string, ts time.Time, path string, v any, depth int) {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			s.walk(o, svc, ts, join(path, k), child, depth)
		}
	case []any:
		p := path + "[]"
		for _, child := range x {
			s.walk(o, svc, ts, p, child, depth)
		}
	case string:
		t := strings.TrimSpace(x)
		if depth == 0 && len(t) > 1 && (t[0] == '{' || t[0] == '[') {
			var inner any
			dec := json.NewDecoder(strings.NewReader(t))
			dec.UseNumber()
			if dec.Decode(&inner) == nil {
				s.walk(o, svc, ts, path, inner, depth+1)
				return
			}
		}
		s.text(o, svc, ts, path, x)
	case json.Number:
		s.text(o, svc, ts, path, x.String())
	case float64:
		s.text(o, svc, ts, path, strconv.FormatFloat(x, 'f', -1, 64))
	}
}

// keyBefore finds "key=" / "key:" / "key":" right before a match in free text.
var keyBefore = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.\-]{0,40})["']?\s*[=:]\s*["']?$`)

func (s *Scanner) text(o Origin, svc string, ts time.Time, field, text string) {
	matches := s.det.Find(field, text)
	if len(matches) == 0 {
		return
	}
	for _, m := range matches {
		f := field
		lo := m.Start - 48
		if lo < 0 {
			lo = 0
		}
		before := text[lo:m.Start]
		key := detect.LastSegment(field)
		if km := keyBefore.FindStringSubmatch(before); km != nil {
			key = km[1]
			if f == "" {
				f = km[1]
			} else if !strings.HasSuffix(f, km[1]) {
				f = f + ":" + km[1]
			}
		}
		m.Confidence = detect.Adjust(m, key, before)
		if f == "" {
			f = "(text)"
		}
		s.add(o, Key{Service: svc, Field: f, Type: m.Type}, m, ts)
	}
}

func (s *Scanner) add(o Origin, k Key, m detect.Match, ts time.Time) {
	f := s.findings[k]
	if f == nil {
		f = &Finding{
			Key:      k,
			Severity: detect.SeverityOf(k.Type),
			distinct: map[uint64]struct{}{},
			sources:  map[string]struct{}{},
			Sample:   m.Masked,
		}
		s.findings[k] = f
	}
	f.Hits++
	if f.Hits == 1 || m.Confidence > f.Confidence {
		f.Confidence = m.Confidence
	}
	if len(f.distinct) < MaxDistinct {
		f.distinct[m.Hash] = struct{}{}
	} else if _, ok := f.distinct[m.Hash]; !ok {
		f.DistinctCapped = true
	}
	if len(f.sources) < 64 {
		f.sources[o.Source] = struct{}{}
	}
	if !ts.IsZero() {
		if f.First.IsZero() || ts.Before(f.First) {
			f.First = ts
		}
		if ts.After(f.Last) {
			f.Last = ts
		}
	}
}

// Merge folds other into s. other must not be used afterwards.
func (s *Scanner) Merge(other *Scanner) {
	for src := range other.srcs {
		s.srcs[src] = struct{}{}
	}
	s.Stats.Records += other.Stats.Records
	s.Stats.Bytes += other.Stats.Bytes
	for t, n := range other.det.Rejected() {
		s.Stats.Rejected[t] += n
	}
	for k, of := range other.findings {
		f := s.findings[k]
		if f == nil {
			s.findings[k] = of
			continue
		}
		f.Hits += of.Hits
		if of.Confidence > f.Confidence {
			f.Confidence = of.Confidence
		}
		for h := range of.distinct {
			if len(f.distinct) >= MaxDistinct {
				f.DistinctCapped = true
				break
			}
			f.distinct[h] = struct{}{}
		}
		f.DistinctCapped = f.DistinctCapped || of.DistinctCapped
		for src := range of.sources {
			f.sources[src] = struct{}{}
		}
		if !of.First.IsZero() && (f.First.IsZero() || of.First.Before(f.First)) {
			f.First = of.First
		}
		if of.Last.After(f.Last) {
			f.Last = of.Last
		}
	}
}

// Finish returns the totals with rejected counts from this scanner's own detector.
func (s *Scanner) Finish() {
	for t, n := range s.det.Rejected() {
		s.Stats.Rejected[t] += n
	}
	s.det = detect.NewWithOptions(s.opts)
	s.Stats.Sources = len(s.srcs)
}

// Findings sorted by severity, then by distinct values, then hits.
func (s *Scanner) Findings() []*Finding {
	out := make([]*Finding, 0, len(s.findings))
	for _, f := range s.findings {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Distinct() != b.Distinct() {
			return a.Distinct() > b.Distinct()
		}
		if a.Hits != b.Hits {
			return a.Hits > b.Hits
		}
		return a.Service+a.Field < b.Service+b.Field
	})
	return out
}

var serviceKeys = []string{"service", "service.name", "service_name", "app", "application", "app_name",
	"kubernetes.labels.app", "kubernetes.labels.app_kubernetes_io/name", "kubernetes.container_name",
	"kubernetes.container.name", "container_name", "container.name"}

func serviceOf(obj map[string]any) string {
	for _, k := range serviceKeys {
		if v, ok := lookup(obj, k).(string); ok && v != "" {
			return v
		}
	}
	return ""
}

var timeKeys = []string{"@timestamp", "timestamp", "time", "ts", "datetime", "date", "logged_at", "created_at"}

func timeOf(obj map[string]any) time.Time {
	for _, k := range timeKeys {
		switch v := lookup(obj, k).(type) {
		case string:
			if t := parseTime(v); !t.IsZero() {
				return t
			}
		case json.Number:
			if n, err := v.Float64(); err == nil {
				return epoch(n)
			}
		}
	}
	return time.Time{}
}

// lookup supports both nested ("service" → {"name": ...}) and dotted ("service.name") keys.
func lookup(obj map[string]any, key string) any {
	if v, ok := obj[key]; ok {
		if m, isMap := v.(map[string]any); isMap {
			if n, ok := m["name"]; ok {
				return n
			}
			return nil
		}
		return v
	}
	cur := obj
	parts := strings.Split(key, ".")
	for i, p := range parts {
		v, ok := cur[p]
		if !ok {
			return nil
		}
		if i == len(parts)-1 {
			return v
		}
		if cur, ok = v.(map[string]any); !ok {
			return nil
		}
	}
	return nil
}

var leadingTimeRe = regexp.MustCompile(`^\[?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)`)

func leadingTime(s string) time.Time {
	m := leadingTimeRe.FindStringSubmatch(s)
	if m == nil {
		return time.Time{}
	}
	return parseTime(m[1])
}

var timeLayouts = []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z0700", "2006-01-02 15:04:05.999999999Z07:00",
	"2006-01-02 15:04:05.999999999", "2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05,999", "2006-01-02 15:04:05"}

func parseTime(s string) time.Time {
	for _, l := range timeLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC()
		}
	}
	if n, err := strconv.ParseFloat(s, 64); err == nil {
		return epoch(n)
	}
	return time.Time{}
}

func epoch(n float64) time.Time {
	switch {
	case n > 1e17: // ns
		return time.Unix(0, int64(n)).UTC()
	case n > 1e14: // µs
		return time.UnixMicro(int64(n)).UTC()
	case n > 1e11: // ms
		return time.UnixMilli(int64(n)).UTC()
	case n > 1e8: // s
		return time.Unix(int64(n), 0).UTC()
	}
	return time.Time{}
}

func join(path, k string) string {
	if path == "" {
		return k
	}
	return path + "." + k
}

// TypeOf converts a type name from a report back to a detect.Type.
func TypeOf(s string) detect.Type { return detect.Type(s) }
