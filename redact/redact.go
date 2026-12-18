// Package redact masks Indian personal data (Aadhaar, PAN, cards, UPI IDs,
// phones, emails, and values under keys such as name, dob or cvv) before it
// reaches your logs. It uses the same patterns as `logleak scan --rules`.
//
//	logger := slog.New(redact.NewHandler(slog.NewJSONHandler(os.Stdout, nil)))
//	logger.Info("otp sent", "phone", "+919845012345", "customer_name", "Ravi Kumar")
//	// {"msg":"otp sent","phone":"XXXXXX2345","customer_name":"[REDACTED]"}
package redact

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"regexp"
	"sync"

	"github.com/vijaygupta18/logleak/internal/detect"
	"github.com/vijaygupta18/logleak/internal/rules"
)

type compiled struct {
	re   *regexp.Regexp
	repl string
}

var (
	once     sync.Once
	patterns []compiled
)

func load() {
	for _, p := range rules.AllPatterns(false) {
		patterns = append(patterns, compiled{regexp.MustCompile(p.Regex), p.Replacement})
	}
}

// String returns s with personal data masked.
func String(s string) string {
	once.Do(load)
	for _, p := range patterns {
		s = p.re.ReplaceAllString(s, p.repl)
	}
	return s
}

// Redacted is the value used for attributes whose key names personal data.
const Redacted = "[REDACTED]"

// NewHandler wraps h so that the message and every string attribute are
// redacted, and attributes whose key names personal data (customer_name,
// dob, cvv, account_number ...) are replaced entirely.
func NewHandler(h slog.Handler) slog.Handler { return &handler{next: h} }

type handler struct{ next slog.Handler }

func (h *handler) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, String(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(Attr(a))
		return true
	})
	return h.next.Handle(ctx, out)
}

func (h *handler) WithAttrs(as []slog.Attr) slog.Handler {
	red := make([]slog.Attr, len(as))
	for i, a := range as {
		red[i] = Attr(a)
	}
	return &handler{next: h.next.WithAttrs(red)}
}

func (h *handler) WithGroup(name string) slog.Handler { return &handler{next: h.next.WithGroup(name)} }

// Attr redacts one attribute, recursing into groups.
func Attr(a slog.Attr) slog.Attr {
	if _, ok := detect.SensitiveKey(a.Key); ok && a.Value.Kind() != slog.KindGroup {
		return slog.String(a.Key, Redacted)
	}
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, String(v.String()))
	case slog.KindGroup:
		g := v.Group()
		red := make([]any, len(g))
		for i, ga := range g {
			red[i] = Attr(ga)
		}
		return slog.Group(a.Key, red...)
	case slog.KindAny:
		if s, ok := v.Any().(interface{ String() string }); ok {
			return slog.String(a.Key, String(s.String()))
		}
		if err, ok := v.Any().(error); ok {
			return slog.String(a.Key, String(err.Error()))
		}
	case slog.KindInt64, slog.KindUint64:
		// a phone or Aadhaar logged as a number
		if s := v.String(); len(s) >= 10 {
			if r := String(s); r != s {
				return slog.String(a.Key, r)
			}
		}
	}
	return slog.Attr{Key: a.Key, Value: v}
}

// NewWriter wraps w so everything written through it is redacted. Use it
// with loggers that write whole lines (log, zap, zerolog, logrus).
func NewWriter(w io.Writer) io.Writer { return &writer{w: w} }

type writer struct {
	mu sync.Mutex
	w  io.Writer
}

func (w *writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, err := io.Copy(w.w, bytes.NewBufferString(String(string(p)))); err != nil {
		return 0, err
	}
	return len(p), nil
}
