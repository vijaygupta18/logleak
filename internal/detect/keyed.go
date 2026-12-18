package detect

import (
	"regexp"
	"strings"
)

// Keyed types have no checksum or distinctive shape (a name, a CVV, a date
// of birth), so they are recognised by the key they sit under: a JSON field
// name, or the key of a key=value / key: value pair in text.
type keyedType struct {
	typ Type
	// keys is a regex alternation of key spellings. "[_-]?" covers snake,
	// kebab and camel case (matching is case-insensitive).
	keys  string
	whole *regexp.Regexp
	value func(v, key string) (norm string, conf Confidence, ok bool)
}

var (
	cvvRe      = regexp.MustCompile(`^[0-9]{3,4}$`)
	dobRe      = regexp.MustCompile(`^(?:[0-9]{1,2}[-/.][0-9]{1,2}[-/.](?:[0-9]{2}|[0-9]{4})|[0-9]{4}[-/.][0-9]{1,2}[-/.][0-9]{1,2}(?:[T ][0-9:.Z+-]*)?|[0-9]{1,2}[ -](?i:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*[ -,]+[0-9]{4})$`)
	nameRe     = regexp.MustCompile(`^[A-Za-z][A-Za-z.' ]{0,62}[A-Za-z.]$`)
	voterRe    = regexp.MustCompile(`^[A-Z]{3}[0-9]{7}$`)
	passportRe = regexp.MustCompile(`^[A-Z][0-9]{7}$`)
	accountRe  = regexp.MustCompile(`^[0-9]{9,18}$`)
	dlRe       = regexp.MustCompile(`^[A-Z]{2}[0-9]{2}[A-Z0-9]{6,14}$`)
	bareName   = regexp.MustCompile(`(?i)^name$`)
	// personParent: a bare "name" under one of these objects is a person's name.
	personParent = regexp.MustCompile(`(?i)^(customer|cust|user|payer|payee|beneficiary|bene|holder|account_?holder|card_?holder|applicant|contact|person|sender|receiver|recipient|nominee|kyc|profile|member|patient|employee|driver|rider|passenger|guardian|owner)s?$`)
	notNames     = map[string]bool{"null": true, "none": true, "nil": true, "na": true, "n/a": true, "unknown": true,
		"test": true, "admin": true, "system": true, "true": true, "false": true, "default": true, "guest": true,
		"anonymous": true, "user": true, "customer": true, "redacted": true, "masked": true, "xxx": true, "string": true}
)

var keyedTypes = []keyedType{
	{typ: CVV, keys: `cvv2?|cvc2?|card[_-]?cvv|card[_-]?cvc|security[_-]?code`,
		value: func(v, _ string) (string, Confidence, bool) {
			return v, High, cvvRe.MatchString(v)
		}},
	{typ: DOB, keys: `dob|d[_-]?o[_-]?b|date[_-]?of[_-]?birth|birth[_-]?date|birthday`,
		value: func(v, _ string) (string, Confidence, bool) {
			return v, High, dobRe.MatchString(v)
		}},
	{typ: VoterID, keys: `epic(?:[_-]?(?:no|num|number|id))?|voter[_-]?id(?:[_-]?(?:no|num|number))?`,
		value: func(v, _ string) (string, Confidence, bool) {
			v = strings.ToUpper(v)
			return v, High, voterRe.MatchString(v)
		}},
	{typ: Passport, keys: `passport(?:[_-]?(?:no|num|number|id))?`,
		value: func(v, _ string) (string, Confidence, bool) {
			v = strings.ToUpper(v)
			return v, High, passportRe.MatchString(v)
		}},
	{typ: DrivingLicence, keys: `dl[_-]?(?:no|num|number)|driving[_-]?licen[cs]e(?:[_-]?(?:no|num|number))?|licen[cs]e[_-]?(?:no|num|number)`,
		value: func(v, _ string) (string, Confidence, bool) {
			n := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "/", "").Replace(v))
			return n, High, dlRe.MatchString(n) && len(onlyDigits(n)) >= 8
		}},
	{typ: BankAccount, keys: `(?:bank[_-]?)?acc(?:oun)?t[_-]?(?:no|num|number)|bank[_-]?account|beneficiary[_-]?account|account[_-]?number`,
		value: func(v, _ string) (string, Confidence, bool) {
			return v, High, accountRe.MatchString(v) && !boringDigits(v)
		}},
	{typ: Name, keys: `(?:full|first|last|middle|given|family|sur|customer|cust|user|account[_-]?holder|beneficiary|bene|payer|payee|card[_-]?holder|holder|father|mother|spouse|nominee|applicant|patient|guardian|contact|person)[_-]?name|name`,
		value: func(v, field string) (string, Confidence, bool) {
			if !nameRe.MatchString(v) || notNames[strings.ToLower(v)] || strings.Contains(v, "  ") {
				return "", 0, false
			}
			key, parent := lastSegment(field), parentSegment(field)
			if !bareName.MatchString(key) || personParent.MatchString(parent) {
				return strings.ToLower(v), High, true
			}
			// "name" alone is also used for products, events and services.
			if strings.Contains(v, " ") {
				return strings.ToLower(v), Medium, true
			}
			return strings.ToLower(v), Low, true
		}},
}

var keyedText *regexp.Regexp

func init() {
	alts := make([]string, len(keyedTypes))
	for i := range keyedTypes {
		keyedTypes[i].whole = regexp.MustCompile(`(?i)^(?:` + keyedTypes[i].keys + `)$`)
		alts[i] = keyedTypes[i].keys
	}
	// key, optional closing quote of a JSON-ish key, then = or :
	keyedText = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])((?:` + strings.Join(alts, "|") + `))["']?[ \t]*[=:][ \t]*`)
}

// keyNeedles: every keyed key contains one of these (lower-case), so lines
// without any of them skip the key regex entirely.
var keyNeedles = []string{"name", "dob", "d_o_b", "birth", "cvv", "cvc", "security", "epic", "voter",
	"passport", "licen", "dl_", "dl-", "dlno", "dlnum", "account", "acct"}

func mayHaveKeyedPair(s string) bool {
	var buf [512]byte
	n := len(s)
	if n > len(buf) {
		return true // long lines: just run the regex
	}
	for i := 0; i < n; i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	low := string(buf[:n])
	for _, nd := range keyNeedles {
		if strings.Contains(low, nd) {
			return true
		}
	}
	return false
}

// keyedFor returns the keyed type a key belongs to, or nil.
func keyedFor(key string) *keyedType {
	if key == "" || len(key) > 40 {
		return nil
	}
	for i := range keyedTypes {
		if keyedTypes[i].whole.MatchString(key) {
			return &keyedTypes[i]
		}
	}
	return nil
}

// wholeValue checks the full value of a field whose key is a keyed type.
func (d *Detector) wholeValue(kt *keyedType, field, s string) (Match, bool) {
	v := strings.TrimSpace(s)
	v = strings.Trim(v, `"'`)
	if v == "" {
		return Match{}, false
	}
	norm, conf, ok := kt.value(v, field)
	if !ok {
		return Match{}, false
	}
	return Match{Type: kt.typ, Start: 0, End: len(s), Hash: hash(kt.typ, norm), Masked: Mask(kt.typ, norm), Confidence: conf}, true
}

// keyedInText finds key=value / "key": "value" pairs for keyed types inside free text.
func (d *Detector) keyedInText(s string, out []Match) []Match {
	for _, loc := range keyedText.FindAllStringSubmatchIndex(s, -1) {
		key := s[loc[2]:loc[3]]
		kt := keyedFor(strings.ReplaceAll(key, "-", "_"))
		if kt == nil {
			continue
		}
		start, end := valueSpan(s, loc[1], kt.typ == Name)
		if end <= start || d.overlaps(start, end) {
			continue
		}
		norm, conf, ok := kt.value(s[start:end], key)
		if !ok {
			continue
		}
		d.claimed = append(d.claimed, [2]int{start, end})
		out = append(out, Match{Type: kt.typ, Start: start, End: end, Hash: hash(kt.typ, norm), Masked: Mask(kt.typ, norm), Confidence: conf})
	}
	return out
}

// valueSpan returns the value starting at i: quoted, or up to a delimiter.
// Unquoted names may span several capitalised words ("name=Ravi Kumar score=1").
func valueSpan(s string, i int, multiWordName bool) (int, int) {
	if i >= len(s) {
		return i, i
	}
	if q := s[i]; q == '"' || q == '\'' {
		j := strings.IndexByte(s[i+1:], q)
		if j < 0 {
			return i, i
		}
		return i + 1, i + 1 + j
	}
	end := i
	for end < len(s) && !strings.ContainsRune(" \t,;}&|)]", rune(s[end])) {
		end++
	}
	if multiWordName {
		for end+1 < len(s) && s[end] == ' ' && s[end+1] >= 'A' && s[end+1] <= 'Z' {
			next := end + 1
			for next < len(s) && (isLetter(s[next]) || s[next] == '.' || s[next] == '\'') {
				next++
			}
			if next < len(s) && !strings.ContainsRune(" \t,;}&|)]", rune(s[next])) {
				break // "Ravi Kumar=..." is another key, not part of the name
			}
			end = next
		}
	}
	return i, end
}

// KeyedKeys returns, for each keyed type, the regex alternation of key
// spellings it is recognised under (case-insensitive). Used to generate
// pipeline redaction rules.
func KeyedKeys() map[Type]string {
	out := map[Type]string{}
	for _, kt := range keyedTypes {
		out[kt.typ] = kt.keys
	}
	return out
}

// IsKeyed reports whether t is only detectable by its key.
func IsKeyed(t Type) bool {
	for _, kt := range keyedTypes {
		if kt.typ == t {
			return true
		}
	}
	return false
}

// parentSegment returns the path component before the last one: "payer.name" -> "payer".
func parentSegment(field string) string {
	i := strings.LastIndexAny(field, ".:>")
	if i <= 0 {
		return ""
	}
	return lastSegment(strings.TrimSuffix(field[:i], "[]"))
}

// SensitiveKey reports whether a field or attribute key (snake, kebab or
// camel case) names a keyed type such as a name, CVV or date of birth.
func SensitiveKey(key string) (Type, bool) {
	if kt := keyedFor(strings.ReplaceAll(key, "-", "_")); kt != nil {
		return kt.typ, true
	}
	return "", false
}
