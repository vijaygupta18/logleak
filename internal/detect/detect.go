// Package detect finds Indian personal data in strings.
//
// Every detector is a regular expression followed by a validator (checksum,
// issuer range, allow-list). Detectors run in priority order and a span of
// text is only ever claimed by one of them.
package detect

import (
	"hash/fnv"
	"regexp"
	"strings"
)

// Type is a kind of personal data.
type Type string

const (
	Aadhaar     Type = "aadhaar"
	Card        Type = "card"
	BankAccount Type = "bank_account"
	Passport    Type = "passport"
	PAN         Type = "pan"
	GSTIN       Type = "gstin"
	UPI         Type = "upi_id"
	Phone       Type = "phone"
	Email       Type = "email"
)

// AllTypes in detection priority order.
var AllTypes = []Type{Card, Aadhaar, GSTIN, PAN, BankAccount, Passport, Email, UPI, Phone}

// Severity of a type if it leaks.
type Severity int

const (
	SevMedium Severity = iota + 1
	SevHigh
	SevCritical
)

func (s Severity) String() string {
	switch s {
	case SevCritical:
		return "critical"
	case SevHigh:
		return "high"
	default:
		return "medium"
	}
}

// ParseSeverity parses "medium", "high" or "critical". Anything else is 0.
func ParseSeverity(s string) Severity {
	switch strings.ToLower(s) {
	case "critical":
		return SevCritical
	case "high":
		return SevHigh
	case "medium":
		return SevMedium
	}
	return 0
}

// SeverityOf returns how bad it is for t to sit in logs.
func SeverityOf(t Type) Severity {
	switch t {
	case Aadhaar, Card, BankAccount, Passport:
		return SevCritical
	case PAN, UPI, Phone:
		return SevHigh
	default:
		return SevMedium
	}
}

// Confidence that a match is real personal data.
type Confidence int

const (
	// Low: pattern and checksum match, but the context says it is probably an
	// ID (request_id, trace, URL path) or there is no context at all. Hidden by default.
	Low Confidence = iota + 1
	Medium
	High
)

func (c Confidence) String() string {
	switch c {
	case High:
		return "high"
	case Medium:
		return "medium"
	}
	return "low"
}

// ParseConfidence parses "low", "medium" or "high". Anything else is 0.
func ParseConfidence(s string) Confidence {
	switch strings.ToLower(s) {
	case "low":
		return Low
	case "medium":
		return Medium
	case "high":
		return High
	}
	return 0
}

// Match is one piece of personal data found in a string.
type Match struct {
	Type       Type
	Start, End int
	// Hash identifies the normalised value without keeping it.
	Hash       uint64
	Masked     string
	Confidence Confidence
}

type rule struct {
	typ Type
	re  *regexp.Regexp
	// boundary: characters that must NOT touch the match on either side.
	alnumBoundary bool
	// gate, if set, restricts the rule to fields whose name matches.
	gate *regexp.Regexp
	// need is a cheap pre-check on whole-string features.
	need func(f features) bool
	// check validates the raw match and returns normalised value + confidence.
	// ok=false with reject=true counts the candidate as filtered noise.
	check func(raw, field string, before byte) (norm string, conf Confidence, ok, reject bool)
}

var (
	aadhaarHint = regexp.MustCompile(`(?i)aadh?aa?r|\buid\b|uidai`)
	phoneHint   = regexp.MustCompile(`(?i)phone|mobile|msisdn|contact|whats_?app|\bmob\b|^to$|recipient|receiver|\bsms\b|\botp\b`)
	// idLike keys hold identifiers, not people: numbers in them are not PII.
	idLike       = regexp.MustCompile(`(?i)(^|[._-])(ids?|uuid|guid|request|req|trace|span|order|txn|transaction|ref|reference|hash|nonce|seq|sequence|offset|ts|epoch|time|timestamp|upstream|port|pid|count|amount|latency|duration)([._-]?(id|no|num))?$|[a-z]Id$`)
	accountGate  = regexp.MustCompile(`(?i)(^|[._-])(acc(oun)?t|bank_?acc(oun)?t)(_?(no|num|number))?$|account_?(no|num|number)`)
	passportGate = regexp.MustCompile(`(?i)passport`)
)

// UPIHandles is the allow-list of UPI PSP handles (the part after '@').
var UPIHandles = map[string]bool{}

func init() {
	for _, h := range strings.Fields(`
		upi ybl ibl axl apl yapl paytm ptyes ptaxis pthdfc ptsbi
		okaxis okhdfcbank okicici oksbi okbizaxis
		axisbank axisb hdfcbank icici sbi kotak kmbl idfcbank idfcfirst indus
		yesbank yesbankltd ybl federal fbl rbl aubank equitas ujjivan
		pnb barodampay boi cnrb unionbank uboi centralbank cbin iob idbi
		freecharge jupiteraxis fam slc sliceaxis waaxis wahdfcbank waicici wasbi
		naviaxis superyes tapicici timecosmos airtel airtelpaymentsbank jio
		postbank dbs hsbc citi citigold sc indianbank allbank mahb psb ikwik
		abfspay axisbiz ezeepay hdfcbankjd icicipay myicici pingpay`) {
		UPIHandles[h] = true
	}
}

var rules = []rule{
	{
		typ:  Card,
		need: func(f features) bool { return f.sepRun >= 13 },
		re:   regexp.MustCompile(`[0-9](?:[ -]?[0-9]){12,18}`),
		check: func(raw, _ string, _ byte) (string, Confidence, bool, bool) {
			d := onlyDigits(raw)
			if len(d) < 13 || len(d) > 19 || boringDigits(d) {
				return "", 0, false, false
			}
			if !knownIIN(d) {
				return "", 0, false, false // timestamps, IDs: not card-shaped at all
			}
			if !LuhnValid(d) {
				return "", 0, false, true
			}
			return d, High, true, false
		},
	},
	{
		typ:  Aadhaar,
		need: func(f features) bool { return f.sepRun >= 12 },
		re:   regexp.MustCompile(`[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}`),
		check: func(raw, field string, _ byte) (string, Confidence, bool, bool) {
			d := onlyDigits(raw)
			formatted := len(raw) != len(d)
			if !formatted && strings.HasPrefix(d, "91") && d[2] >= '6' {
				return "", 0, false, false // 91 + mobile number; leave it to the phone rule
			}
			if boringDigits(d) {
				return "", 0, false, false
			}
			if !VerhoeffValid(d) {
				return "", 0, false, true
			}
			conf := Medium
			if formatted || aadhaarHint.MatchString(field) {
				conf = High
			}
			return d, conf, true, false
		},
	},
	{
		typ:           GSTIN,
		need:          func(f features) bool { return f.run >= 4 && f.upper },
		re:            regexp.MustCompile(`[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]`),
		alnumBoundary: true,
		check: func(raw, _ string, _ byte) (string, Confidence, bool, bool) {
			if !GSTINValid(raw) {
				return "", 0, false, true
			}
			return raw, High, true, false
		},
	},
	{
		typ:           PAN,
		need:          func(f features) bool { return f.run >= 4 && f.upper },
		re:            regexp.MustCompile(`[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]`),
		alnumBoundary: true,
		check: func(raw, _ string, _ byte) (string, Confidence, bool, bool) {
			if raw[5:9] == "0000" {
				return "", 0, false, true
			}
			return raw, High, true, false
		},
	},
	{
		typ:  BankAccount,
		need: func(f features) bool { return f.run >= 9 },
		re:   regexp.MustCompile(`[0-9]{9,18}`),
		gate: accountGate,
		check: func(raw, _ string, _ byte) (string, Confidence, bool, bool) {
			if boringDigits(raw) {
				return "", 0, false, true
			}
			return raw, High, true, false
		},
	},
	{
		typ:           Passport,
		need:          func(f features) bool { return f.run >= 7 && f.upper },
		re:            regexp.MustCompile(`[A-PR-WY][1-9][0-9]{6}`),
		alnumBoundary: true,
		gate:          passportGate,
		check: func(raw, _ string, _ byte) (string, Confidence, bool, bool) {
			return raw, High, true, false
		},
	},
	{
		typ:  Email,
		need: func(f features) bool { return f.at },
		re:   regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}`),
		check: func(raw, _ string, _ byte) (string, Confidence, bool, bool) {
			return strings.ToLower(raw), High, true, false
		},
	},
	{
		typ:  UPI,
		need: func(f features) bool { return f.at },
		re:   regexp.MustCompile(`[A-Za-z0-9._\-]{2,256}@[A-Za-z]{2,64}`),
		check: func(raw, _ string, _ byte) (string, Confidence, bool, bool) {
			at := strings.LastIndexByte(raw, '@')
			if !UPIHandles[strings.ToLower(raw[at+1:])] {
				return "", 0, false, true
			}
			return strings.ToLower(raw), High, true, false
		},
	},
	{
		typ:  Phone,
		need: func(f features) bool { return f.sepRun >= 10 },
		re:   regexp.MustCompile(`(?:\+91[ -]?|91[ -]?|0)?[6-9][0-9]{4}[ -]?[0-9]{5}`),
		check: func(raw, field string, before byte) (string, Confidence, bool, bool) {
			d := onlyDigits(raw)
			d = d[len(d)-10:]
			if boringDigits(d) || strings.Count(d, d[:1]) >= 8 {
				return "", 0, false, true
			}
			conf := Medium
			if strings.HasPrefix(raw, "+91") || len(raw) > 10 && strings.HasPrefix(raw, "91") || phoneHint.MatchString(field) {
				conf = High
			}
			return d, conf, true, false
		},
	},
}

// Adjust refines a match's confidence using the key it was found under (the
// JSON field's last segment, or the "key=" just before it in text) and up to
// 48 bytes of text before it.
func Adjust(m Match, key, before string) Confidence {
	switch m.Type {
	case Aadhaar, Phone, Card, BankAccount:
		if idLike.MatchString(key) || strings.HasSuffix(before, "/") {
			return Low
		}
	}
	near := before
	if len(near) > 48 {
		near = near[len(near)-48:]
	}
	switch m.Type {
	case Aadhaar:
		if m.Confidence < High {
			if aadhaarHint.MatchString(key) || aadhaarHint.MatchString(near) {
				return High
			}
			return Low // a bare 12-digit number: 1 in 10 random IDs pass Verhoeff
		}
	case Phone:
		if m.Confidence < High && (phoneHint.MatchString(key) || phoneHint.MatchString(near)) {
			return High
		}
	}
	return m.Confidence
}

// LastSegment returns the last component of a dotted field path.
func LastSegment(field string) string { return lastSegment(field) }

// Detector finds personal data. It is not safe for concurrent use; create one
// per goroutine.
type Detector struct {
	rejected map[Type]int64
	claimed  [][2]int
}

// New returns a Detector.
func New() *Detector {
	return &Detector{rejected: map[Type]int64{}}
}

// Rejected returns how many pattern matches per type failed validation.
func (d *Detector) Rejected() map[Type]int64 { return d.rejected }

// Find returns personal data found in s. field is the (possibly empty) name
// of the field s came from; it is used for confidence and for field-gated
// types such as bank account numbers.
func (d *Detector) Find(field, s string) []Match {
	f := scanFeatures(s)
	if !f.at && f.run < 4 {
		return nil
	}
	d.claimed = d.claimed[:0]
	var out []Match
	for i := range rules {
		r := &rules[i]
		if !r.need(f) {
			continue
		}
		if r.gate != nil && !r.gate.MatchString(lastSegment(field)) {
			continue
		}
		for _, loc := range r.re.FindAllStringIndex(s, -1) {
			start, end := loc[0], loc[1]
			if !d.boundaryOK(r, s, start, end) || d.overlaps(start, end) {
				continue
			}
			var before byte
			if start > 0 {
				before = s[start-1]
			}
			norm, conf, ok, reject := r.check(s[start:end], field, before)
			if !ok {
				if reject {
					d.rejected[r.typ]++
				}
				continue
			}
			d.claimed = append(d.claimed, [2]int{start, end})
			out = append(out, Match{
				Type:       r.typ,
				Start:      start,
				End:        end,
				Hash:       hash(r.typ, norm),
				Masked:     Mask(r.typ, norm),
				Confidence: conf,
			})
		}
	}
	return out
}

func (d *Detector) boundaryOK(r *rule, s string, start, end int) bool {
	var prev, next byte
	if start > 0 {
		prev = s[start-1]
	}
	if end < len(s) {
		next = s[end]
	}
	switch r.typ {
	case Email:
		return true
	case UPI:
		// "x@okaxis.com" is an email, not a UPI ID.
		return !isAlnum(next) && next != '.' && next != '-' && !isAlnum(prev) && prev != '.'
	}
	if r.alnumBoundary {
		return !isAlnum(prev) && !isAlnum(next)
	}
	// numeric rules: no digit (or decimal point) glued on either side, and no
	// letters glued on, which would make it part of an ID like "ord_98765..."
	if isDigit(prev) || isDigit(next) || isLetter(prev) || isLetter(next) || prev == '_' || next == '_' {
		return false
	}
	if prev == '.' && start > 1 && isDigit(s[start-2]) {
		return false
	}
	if next == '.' && end+1 < len(s) && isDigit(s[end+1]) {
		return false
	}
	if r.typ == Phone && prev == '+' {
		return false // a non-Indian international number
	}
	return true
}

func (d *Detector) overlaps(start, end int) bool {
	for _, c := range d.claimed {
		if start < c[1] && c[0] < end {
			return true
		}
	}
	return false
}

// features are computed in one pass so most rules can be skipped without
// running their regular expression.
type features struct {
	run    int  // longest run of consecutive digits
	sepRun int  // longest run of digits allowing single ' ' or '-' separators
	upper  bool // has an ASCII upper-case letter
	at     bool // has '@'
}

func scanFeatures(s string) features {
	var f features
	run, sepRun := 0, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			run++
			sepRun++
			if run > f.run {
				f.run = run
			}
			if sepRun > f.sepRun {
				f.sepRun = sepRun
			}
			continue
		case (c == ' ' || c == '-') && run > 0 && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9':
			run = 0 // separator: keeps sepRun alive
			continue
		case c >= 'A' && c <= 'Z':
			f.upper = true
		case c == '@':
			f.at = true
		}
		run, sepRun = 0, 0
	}
	return f
}

// Mask hides a normalised value, keeping just enough to recognise it.
func Mask(t Type, v string) string {
	switch t {
	case Email, UPI:
		at := strings.LastIndexByte(v, '@')
		if at <= 0 {
			return "***"
		}
		return v[:1] + "***" + v[at:]
	case PAN:
		// The 4th character is the holder type (P = person, C = company ...).
		return "XXX" + v[3:4] + "X" + "XXXX" + "X"
	case GSTIN:
		return v[:2] + "XXXXXXXXXXXX" + v[14:]
	}
	if len(v) <= 4 {
		return strings.Repeat("X", len(v))
	}
	return strings.Repeat("X", len(v)-4) + v[len(v)-4:]
}

func hash(t Type, v string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(t))
	h.Write([]byte{0})
	h.Write([]byte(v))
	return h.Sum64()
}

func lastSegment(field string) string {
	if i := strings.LastIndexAny(field, ".:>"); i >= 0 {
		return field[i+1:]
	}
	return field
}

func isDigit(b byte) bool  { return b >= '0' && b <= '9' }
func isLetter(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }
func isAlnum(b byte) bool  { return isDigit(b) || isLetter(b) || b == '_' }
