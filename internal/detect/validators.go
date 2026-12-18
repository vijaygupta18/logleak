package detect

import (
	"net/netip"
	"strings"
)

// Verhoeff tables, used by UIDAI for the Aadhaar check digit.
var (
	verhoeffD = [10][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		{1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
		{2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
		{3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
		{4, 0, 1, 2, 3, 9, 5, 6, 7, 8},
		{5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
		{6, 5, 9, 8, 7, 1, 0, 4, 3, 2},
		{7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
		{8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
		{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
	}
	verhoeffP = [8][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		{1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
		{5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
		{8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
		{9, 4, 5, 3, 1, 2, 8, 7, 0, 6},
		{4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
		{2, 7, 9, 3, 8, 0, 6, 4, 1, 5},
		{7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
	}
	verhoeffInv = [10]int{0, 4, 3, 2, 1, 5, 6, 7, 8, 9}
)

// VerhoeffValid reports whether a digit string carries a valid Verhoeff check digit.
func VerhoeffValid(digits string) bool {
	c := 0
	n := len(digits)
	for i := 0; i < n; i++ {
		d := digits[n-1-i]
		if d < '0' || d > '9' {
			return false
		}
		c = verhoeffD[c][verhoeffP[i%8][d-'0']]
	}
	return c == 0
}

// VerhoeffCheckDigit returns the check digit to append to digits.
func VerhoeffCheckDigit(digits string) byte {
	c := 0
	n := len(digits)
	for i := 0; i < n; i++ {
		c = verhoeffD[c][verhoeffP[(i+1)%8][digits[n-1-i]-'0']]
	}
	return byte('0' + verhoeffInv[c])
}

// LuhnValid reports whether a digit string passes the Luhn (mod 10) check.
func LuhnValid(digits string) bool {
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// knownIIN reports whether a card number starts with a range issued by a
// network that is common in India.
func knownIIN(n string) bool {
	if len(n) < 6 {
		return false
	}
	p2 := atoi(n[:2])
	p3 := atoi(n[:3])
	p4 := atoi(n[:4])
	switch {
	case n[0] == '4': // Visa
		return len(n) == 13 || len(n) == 16 || len(n) == 19
	case p2 >= 51 && p2 <= 55, p4 >= 2221 && p4 <= 2720: // Mastercard
		return len(n) == 16
	case p2 == 34 || p2 == 37: // Amex
		return len(n) == 15
	case p2 == 60 || p2 == 65 || p2 == 81 || p2 == 82 || p3 == 508 || p3 == 353 || p3 == 356: // RuPay (+ Discover overlap)
		return len(n) >= 16 && len(n) <= 19
	case p2 == 36 || p2 == 38 || (p3 >= 300 && p3 <= 305): // Diners
		return len(n) >= 14 && len(n) <= 19
	case p4 >= 3528 && p4 <= 3589: // JCB
		return len(n) >= 16 && len(n) <= 19
	}
	return false
}

const gstinChars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

// GSTINCheckChar computes the mod-36 check character for the first 14 chars of a GSTIN.
func GSTINCheckChar(first14 string) byte {
	sum := 0
	for i := 0; i < 14; i++ {
		v := strings.IndexByte(gstinChars, first14[i])
		if v < 0 {
			return 0
		}
		f := 1
		if i%2 == 1 {
			f = 2
		}
		p := v * f
		sum += p/36 + p%36
	}
	return gstinChars[(36-sum%36)%36]
}

// GSTINValid reports whether a 15-char GSTIN has a valid check character and state code.
func GSTINValid(g string) bool {
	if len(g) != 15 {
		return false
	}
	state := atoi(g[:2])
	if state < 1 || state > 38 && state != 97 && state != 99 {
		return false
	}
	return GSTINCheckChar(g[:14]) == g[14]
}

// boringDigits rejects values like 9999999999 or 9876543210 that show up as
// placeholders and test fixtures far more often than as real numbers.
func boringDigits(d string) bool {
	if len(d) < 2 {
		return true
	}
	same, up, down := true, true, true
	for i := 1; i < len(d); i++ {
		if d[i] != d[0] {
			same = false
		}
		if d[i] != d[i-1]+1 {
			up = false
		}
		if d[i] != d[i-1]-1 {
			down = false
		}
	}
	return same || up || down
}

func atoi(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n
}

func onlyDigits(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// publicIPv4 reports whether s is a valid IPv4 address outside private,
// loopback, link-local, CGNAT, multicast and documentation ranges.
func publicIPv4(s string) bool {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return false
	}
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	b := a.As4()
	switch {
	case b[0] == 100 && b[1]&0xC0 == 64: // 100.64.0.0/10 CGNAT
		return false
	case b[0] == 192 && b[1] == 0 && b[2] == 2, b[0] == 198 && b[1] == 51 && b[2] == 100, b[0] == 203 && b[1] == 0 && b[2] == 113: // docs
		return false
	case b[0] == 0 || b[0] >= 240:
		return false
	}
	return true
}
