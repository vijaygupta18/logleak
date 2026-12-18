// Package report renders scan findings.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/vijaygupta18/logleak/internal/detect"
	"github.com/vijaygupta18/logleak/internal/scan"
)

// Report is the full result of a scan.
type Report struct {
	GeneratedAt time.Time
	Duration    time.Duration
	Stats       scan.Stats
	Findings    []*scan.Finding
	Hidden      int // findings below --min-confidence
	Ignored     int // findings matched by ignore rules
	// New holds the keys of findings absent from the baseline; nil without --baseline.
	New map[scan.Key]bool
}

// JSON shape, stable for CI and dashboards.
type jsonFinding struct {
	Service        string   `json:"service"`
	Field          string   `json:"field"`
	Type           string   `json:"type"`
	Severity       string   `json:"severity"`
	Confidence     string   `json:"confidence"`
	Hits           int64    `json:"hits"`
	Distinct       int      `json:"distinct"`
	DistinctCapped bool     `json:"distinct_capped,omitempty"`
	FirstSeen      string   `json:"first_seen,omitempty"`
	LastSeen       string   `json:"last_seen,omitempty"`
	Sample         string   `json:"masked_sample"`
	Sources        []string `json:"sources"`
	New            *bool    `json:"new,omitempty"`
}

type jsonReport struct {
	GeneratedAt string           `json:"generated_at"`
	DurationMS  int64            `json:"duration_ms"`
	Records     int64            `json:"records_scanned"`
	Bytes       int64            `json:"bytes_scanned"`
	Sources     int              `json:"sources"`
	Rejected    map[string]int64 `json:"rejected_by_validation"`
	Summary     map[string]int64 `json:"distinct_by_type"`
	Hidden      int              `json:"hidden_low_confidence"`
	Ignored     int              `json:"ignored"`
	NewCount    *int             `json:"new_since_baseline,omitempty"`
	Findings    []jsonFinding    `json:"findings"`
}

// WriteJSON writes the machine-readable report.
func WriteJSON(w io.Writer, r Report) error {
	out := jsonReport{
		GeneratedAt: r.GeneratedAt.UTC().Format(time.RFC3339),
		DurationMS:  r.Duration.Milliseconds(),
		Records:     r.Stats.Records,
		Bytes:       r.Stats.Bytes,
		Sources:     r.Stats.Sources,
		Hidden:      r.Hidden,
		Ignored:     r.Ignored,
		Rejected:    map[string]int64{},
		Summary:     map[string]int64{},
		Findings:    []jsonFinding{},
	}
	for t, n := range r.Stats.Rejected {
		out.Rejected[string(t)] = n
	}
	newCount := 0
	for _, f := range r.Findings {
		out.Summary[string(f.Type)] += int64(f.Distinct())
		var isNew *bool
		if r.New != nil {
			v := r.New[f.Key]
			isNew = &v
			if v {
				newCount++
			}
		}
		out.Findings = append(out.Findings, jsonFinding{
			New:     isNew,
			Service: f.Service, Field: f.Field, Type: string(f.Type),
			Severity: f.Severity.String(), Confidence: f.Confidence.String(),
			Hits: f.Hits, Distinct: f.Distinct(), DistinctCapped: f.DistinctCapped,
			FirstSeen: fmtTime(f.First, time.RFC3339), LastSeen: fmtTime(f.Last, time.RFC3339),
			Sample: f.Sample, Sources: f.Sources(),
		})
	}
	if r.New != nil {
		out.NewCount = &newCount
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// WriteText writes a terminal report.
func WriteText(w io.Writer, r Report, color bool) {
	c := palette(color)
	fmt.Fprintf(w, "\n%slogleak%s · personal data in logs\n", c.bold, c.reset)
	fmt.Fprintf(w, "%sscanned %s records · %s · %d source(s) · %s%s\n\n", c.dim,
		num(r.Stats.Records), bytesHuman(r.Stats.Bytes), r.Stats.Sources, r.Duration.Round(time.Millisecond), c.reset)

	if len(r.Findings) == 0 {
		fmt.Fprintf(w, "%sNo personal data found.%s\n", c.green, c.reset)
		writeRejected(w, r, c)
		return
	}

	people := map[detect.Type]int{}
	services := map[string]bool{}
	for _, f := range r.Findings {
		people[f.Type] += f.Distinct()
		services[f.Service] = true
	}
	fmt.Fprintf(w, "%sFound %d leak(s) across %d service(s):%s ", c.bold, len(r.Findings), len(services), c.reset)
	var parts []string
	for _, t := range detect.AllTypes {
		if people[t] > 0 {
			parts = append(parts, fmt.Sprintf("%s %s", num(int64(people[t])), t))
		}
	}
	fmt.Fprintf(w, "%s distinct values\n", strings.Join(parts, " · "))
	if r.New != nil {
		n := 0
		for _, f := range r.Findings {
			if r.New[f.Key] {
				n++
			}
		}
		fmt.Fprintf(w, "%s%d new since baseline%s\n", c.bold, n, c.reset)
	}
	fmt.Fprintln(w)

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, c.pad+"SEVERITY"+c.reset+"\tSERVICE\tFIELD\tTYPE\tHITS\tDISTINCT\tCONF\tFIRST SEEN\tLAST SEEN\tSAMPLE")
	for _, f := range r.Findings {
		sev := f.Severity.String()
		distinct := num(int64(f.Distinct()))
		if f.DistinctCapped {
			distinct += "+"
		}
		if r.New != nil && r.New[f.Key] {
			sev += " NEW"
		}
		fmt.Fprintf(tw, "%s%s%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			c.sev(f.Severity), sev, c.reset, f.Service, f.Field, f.Type, num(f.Hits), distinct,
			f.Confidence, fmtTime(f.First, "2006-01-02"), fmtTime(f.Last, "2006-01-02"), f.Sample)
	}
	tw.Flush()
	writeRejected(w, r, c)
	fmt.Fprintf(w, "\n%sNext:%s generate redaction rules for exactly these leaks with %s--rules otel|vector|logstash|python%s, or a shareable report with %s--format html --out report.html%s.\n",
		c.bold, c.reset, c.bold, c.reset, c.bold, c.reset)
}

func writeRejected(w io.Writer, r Report, c colors) {
	var parts []string
	var types []string
	for t := range r.Stats.Rejected {
		types = append(types, string(t))
	}
	sort.Strings(types)
	for _, t := range types {
		if n := r.Stats.Rejected[detect.Type(t)]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %s", num(n), t))
		}
	}
	if len(parts) > 0 {
		fmt.Fprintf(w, "\n%sFiltered out by checksum / issuer / allow-list validation: %s%s\n", c.dim, strings.Join(parts, " · "), c.reset)
	}
	if r.Ignored > 0 {
		fmt.Fprintf(w, "%sIgnored: %d finding(s) matched your ignore rules.%s\n", c.dim, r.Ignored, c.reset)
	}
	if r.Hidden > 0 {
		fmt.Fprintf(w, "%sHidden: %d low-confidence finding(s) that look like IDs (request_id, trace, URL paths). Show with --min-confidence low.%s\n", c.dim, r.Hidden, c.reset)
	}
}

// WriteMarkdown writes a report suitable for a ticket or an audit file.
func WriteMarkdown(w io.Writer, r Report) {
	fmt.Fprintf(w, "# Personal data in logs — logleak report\n\n")
	fmt.Fprintf(w, "_Generated %s · %s records · %s · %d source(s)_\n\n",
		r.GeneratedAt.UTC().Format("2006-01-02 15:04 MST"), num(r.Stats.Records), bytesHuman(r.Stats.Bytes), r.Stats.Sources)
	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "No personal data found.")
		return
	}
	fmt.Fprintln(w, "| Severity | Service | Field | Type | Hits | Distinct | Confidence | First seen | Last seen | Masked sample |")
	fmt.Fprintln(w, "|---|---|---|---|---:|---:|---|---|---|---|")
	for _, f := range r.Findings {
		sev := f.Severity.String()
		if r.New != nil && r.New[f.Key] {
			sev += " **NEW**"
		}
		fmt.Fprintf(w, "| %s | %s | `%s` | %s | %s | %s | %s | %s | %s | `%s` |\n",
			sev, f.Service, f.Field, f.Type, num(f.Hits), num(int64(f.Distinct())), f.Confidence,
			fmtTime(f.First, "2006-01-02"), fmtTime(f.Last, "2006-01-02"), f.Sample)
	}
	if r.Ignored > 0 || r.Hidden > 0 {
		fmt.Fprintf(w, "\n%d finding(s) ignored by rules, %d low-confidence finding(s) hidden.\n", r.Ignored, r.Hidden)
	}
	fmt.Fprintln(w, "\nValues are masked; logleak never writes raw personal data to its output.")
}

func fmtTime(t time.Time, layout string) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(layout)
}

func num(n int64) string {
	s := fmt.Sprint(n)
	if n < 1000 {
		return s
	}
	var b strings.Builder
	pre := len(s) % 3
	if pre > 0 {
		b.WriteString(s[:pre])
	}
	for i := pre; i < len(s); i += 3 {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func bytesHuman(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// pad has the same byte length as the colour codes so tabwriter columns line up.
type colors struct{ bold, dim, reset, red, yellow, cyan, green, pad string }

func (c colors) sev(s detect.Severity) string {
	switch s {
	case detect.SevCritical:
		return c.red
	case detect.SevHigh:
		return c.yellow
	}
	return c.cyan
}

func palette(on bool) colors {
	if !on {
		return colors{}
	}
	return colors{bold: "\x1b[1m", dim: "\x1b[2m", reset: "\x1b[0m", red: "\x1b[31m", yellow: "\x1b[33m", cyan: "\x1b[36m", green: "\x1b[32m", pad: "\x1b[39m"}
}
