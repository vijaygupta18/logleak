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
	// keyed types: recognised by the field or key they sit under
	CVV            Type = "cvv"
	DOB            Type = "date_of_birth"
	VoterID        Type = "voter_id"
	DrivingLicence Type = "driving_licence"
	Name           Type = "name"
	// opt-in
	IPAddress Type = "ip_address"
)

// AllTypes in report order.
var AllTypes = []Type{Card, CVV, Aadhaar, BankAccount, Passport, PAN, VoterID, DrivingLicence, DOB, UPI, Phone, GSTIN, Email, Name, IPAddress}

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
	case Aadhaar, Card, CVV, BankAccount, Passport:
		return SevCritical
	case PAN, UPI, Phone, VoterID, DrivingLicence, DOB:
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
	// optIn rules only run when enabled in Options.
	optIn bool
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
	idLike = regexp.MustCompile(`(?i)(^|[._-])(ids?|uuid|guid|request|req|trace|span|order|txn|transaction|ref|reference|hash|nonce|seq|sequence|offset|ts|epoch|time|timestamp|upstream|port|pid|count|amount|latency|duration|size|bytes|length|len|total|available|required|free|used|capacity|memory|mem|disk|quota|limit|version|build)([._-]?(id|no|num))?$|[a-z]Id$`)
	// freeTextKey: fields that hold prose, where a bare number has no key of its own.
	freeTextKey = regexp.MustCompile(`(?i)^(msg|message|log|text|body|error|err|description|desc|note|notes|comment|details|reason|summary|content|payload|data|line|event)?$`)
	dlHint      = regexp.MustCompile(`(?i)(^|[^a-z])dl([^a-z]|$)|licen[cs]e|driving`)
	// Indian state / UT codes used as the first two letters of a driving licence.
	dlStates = map[string]bool{}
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
	for _, c := range strings.Fields(`AN AP AR AS BR CG CH DD DL DN GA GJ HP HR JH JK KA KL LA LD MH ML MN MP MZ NL OD OR PB PY RJ SK TN TR TS UK UA UP WB`) {
		dlStates[c] = true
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
		// Driving licence: state code + RTO + year of issue + 7 digits (MH14 20110062821).
		typ:           DrivingLicence,
		need:          func(f features) bool { return f.run >= 7 && f.upper },
		re:            regexp.MustCompile(`[A-Z]{2}[0-9]{2}[ -]?(?:19|20)[0-9]{2}[0-9]{7}`),
		alnumBoundary: true,
		check: func(raw, _ string, _ byte) (string, Confidence, bool, bool) {
			if !dlStates[raw[:2]] {
				return "", 0, false, true
			}
			return strings.NewReplacer(" ", "", "-", "").Replace(raw), Medium, true, false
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
	{
		typ:   IPAddress,
		optIn: true,
		need:  func(f features) bool { return f.dots >= 3 },
		re:    regexp.MustCompile(`[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}`),
		check: func(raw, _ string, _ byte) (string, Confidence, bool, bool) {
			if !publicIPv4(raw) {
				return "", 0, false, false
			}
			return raw, Medium, true, false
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
		if m.Confidence < High {
			if phoneHint.MatchString(key) || phoneHint.MatchString(near) {
				return High
			}
			if !freeTextKey.MatchString(key) {
				return Low // a bare 10-digit number under downloadSize, total, user_id ...
			}
		}
	case DrivingLicence:
		if m.Confidence < High && (dlHint.MatchString(key) || dlHint.MatchString(near)) {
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
	opts     Options
	rejected map[Type]int64
	claimed  [][2]int
}

// Options turn on opt-in detectors.
type Options struct {
	// IP reports public IPv4 addresses. Off by default: access logs are full
	// of them, and whether they are personal data depends on the system.
	IP bool
}

// New returns a Detector with default options.
func New() *Detector { return NewWithOptions(Options{}) }

// NewWithOptions returns a Detector.
func NewWithOptions(o Options) *Detector {
	return &Detector{opts: o, rejected: map[Type]int64{}}
}

// Rejected returns how many pattern matches per type failed validation.
func (d *Detector) Rejected() map[Type]int64 { return d.rejected }

// Find returns personal data found in s. field is the (possibly empty) name
// of the field s came from; it is used for confidence and for field-gated
// types such as bank account numbers.
func (d *Detector) Find(field, s string) []Match {
	d.claimed = d.claimed[:0]
	// 1. The field itself names the data: "customer_name", "dob", "cvv" ...
	key := lastSegment(field)
	if kt := keyedFor(strings.ReplaceAll(key, "-", "_")); kt != nil {
		if m, ok := d.wholeValue(kt, field, s); ok {
			return []Match{m}
		}
	}
	f := scanFeatures(s)
	var out []Match
	defer func() { raiseNamesWithCompany(out) }()
	// 2. key=value pairs in text: "name=\"Ravi Kumar\" dob=1990-01-02".
	if f.kv && f.letters >= 3 && mayHaveKeyedPair(s) {
		out = d.keyedInText(s, out)
	}
	if !f.at && f.run < 4 && !(d.opts.IP && f.dots >= 3) {
		return out
	}
	// 3. Patterns with validators.
	for i := range rules {
		r := &rules[i]
		if r.optIn && !d.opts.IP {
			continue
		}
		if !r.need(f) {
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
	case IPAddress:
		return !isAlnum(prev) && !isAlnum(next) && prev != '.' && !(next == '.' && end+1 < len(s) && isDigit(s[end+1]))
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
	// "BFE2BFAF-2785-4051-8569-8283...", "ord-9845012345": a dash chain is an ID.
	if prev == '-' && start > 1 && isAlnum(s[start-2]) {
		return false
	}
	if next == '-' && end+1 < len(s) && isAlnum(s[end+1]) {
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
	run     int  // longest run of consecutive digits
	sepRun  int  // longest run of digits allowing single ' ' or '-' separators
	upper   bool // has an ASCII upper-case letter
	at      bool // has '@'
	kv      bool // has '=' or ':'
	dots    int  // number of '.'
	letters int  // number of ASCII letters (capped)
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
			f.letters++
		case c >= 'a' && c <= 'z':
			f.letters++
		case c == '@':
			f.at = true
		case c == '=' || c == ':':
			f.kv = true
		case c == '.':
			f.dots++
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
	case Name:
		// initials only: "ravi kumar" -> "R*** K***"
		var parts []string
		for _, w := range strings.Fields(v) {
			parts = append(parts, strings.ToUpper(w[:1])+"***")
		}
		return strings.Join(parts, " ")
	case DOB:
		return "XX-XX-XXXX"
	case CVV:
		return "XXX"
	case IPAddress:
		if i := strings.IndexByte(v, '.'); i > 0 {
			if j := strings.IndexByte(v[i+1:], '.'); j >= 0 {
				return v[:i+1+j] + ".x.x"
			}
		}
		return "x.x.x.x"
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

// raiseNamesWithCompany: a low-confidence name (bare "name" key) on the same
// line as other personal data is very likely a person's name.
func raiseNamesWithCompany(ms []Match) {
	other := false
	for _, m := range ms {
		if m.Type != Name && m.Confidence >= Medium {
			other = true
			break
		}
	}
	if !other {
		return
	}
	for i := range ms {
		if ms[i].Type == Name && ms[i].Confidence == Low {
			ms[i].Confidence = Medium
		}
	}
}
