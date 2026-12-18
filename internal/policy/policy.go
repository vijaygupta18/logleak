// Package policy decides which findings to ignore and which are new compared
// to a previous report.
package policy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"github.com/vijaygupta18/logleak/internal/scan"
)

// Ignore is a list of service:field:type glob rules.
//
//	# comments and blank lines are skipped
//	api-gateway                  # everything from one service
//	*:request_id:*               # a field in every service
//	payments-api:payer.name:name # one exact finding
//	*:*:ip_address
type Ignore struct {
	rules [][3]string
}

// ParseIgnore reads rules, one per line.
func ParseIgnore(r io.Reader) (*Ignore, error) {
	ig := &Ignore{}
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if err := ig.Add(line); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
	}
	return ig, sc.Err()
}

// LoadIgnore reads an ignore file. A missing file is not an error when
// optional is true.
func LoadIgnore(file string, optional bool) (*Ignore, error) {
	f, err := os.Open(file)
	if err != nil {
		if optional && os.IsNotExist(err) {
			return &Ignore{}, nil
		}
		return nil, err
	}
	defer f.Close()
	ig, err := ParseIgnore(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return ig, nil
}

// Add adds one rule: service[:field[:type]], each part a glob.
func (ig *Ignore) Add(rule string) error {
	parts := strings.Split(rule, ":")
	if len(parts) > 3 {
		// field names can contain ':' ("message:phone"): join the middle back
		parts = []string{parts[0], strings.Join(parts[1:len(parts)-1], ":"), parts[len(parts)-1]}
	}
	r := [3]string{"*", "*", "*"}
	for i, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			p = "*"
		}
		if _, err := path.Match(p, ""); err != nil {
			return fmt.Errorf("bad pattern %q: %w", p, err)
		}
		r[i] = p
	}
	ig.rules = append(ig.rules, r)
	return nil
}

// Len is the number of rules.
func (ig *Ignore) Len() int { return len(ig.rules) }

// Match reports whether a finding is ignored.
func (ig *Ignore) Match(k scan.Key) bool {
	for _, r := range ig.rules {
		if glob(r[0], k.Service) && glob(r[1], k.Field) && glob(r[2], string(k.Type)) {
			return true
		}
	}
	return false
}

func glob(pattern, s string) bool {
	if pattern == "*" {
		return true
	}
	ok, _ := path.Match(pattern, s)
	return ok
}

// Filter splits findings into kept and ignored.
func (ig *Ignore) Filter(fs []*scan.Finding) (kept []*scan.Finding, ignored int) {
	if ig == nil || len(ig.rules) == 0 {
		return fs, 0
	}
	for _, f := range fs {
		if ig.Match(f.Key) {
			ignored++
			continue
		}
		kept = append(kept, f)
	}
	return kept, ignored
}

// Baseline is the set of findings in a previous JSON report.
type Baseline map[scan.Key]bool

// LoadBaseline reads a report written with --format json.
func LoadBaseline(file string) (Baseline, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var rep struct {
		Findings []struct {
			Service, Field, Type string
		} `json:"findings"`
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		return nil, fmt.Errorf("%s: not a logleak JSON report: %w", file, err)
	}
	base := Baseline{}
	for _, f := range rep.Findings {
		base[scan.Key{Service: f.Service, Field: f.Field, Type: scan.TypeOf(f.Type)}] = true
	}
	return base, nil
}

// New returns the keys of findings that are not in the baseline.
func (b Baseline) New(fs []*scan.Finding) map[scan.Key]bool {
	out := map[scan.Key]bool{}
	for _, f := range fs {
		if !b[f.Key] {
			out[f.Key] = true
		}
	}
	return out
}
