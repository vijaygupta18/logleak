package detect

import (
	"testing"
)

// validAadhaar builds a syntactically valid (synthetic) Aadhaar number.
func validAadhaar(prefix11 string) string {
	return prefix11 + string(VerhoeffCheckDigit(prefix11))
}

func validGSTIN(first14 string) string {
	return first14 + string(GSTINCheckChar(first14))
}

func TestValidators(t *testing.T) {
	a := validAadhaar("23456789012")
	if !VerhoeffValid(a) {
		t.Fatalf("generated aadhaar %s should be valid", a)
	}
	bad := a[:11] + string('0'+(a[11]-'0'+1)%10)
	if VerhoeffValid(bad) {
		t.Fatalf("aadhaar %s with wrong check digit should be invalid", bad)
	}
	if !LuhnValid("4111111111111111") || LuhnValid("4111111111111112") {
		t.Fatal("luhn")
	}
	g := validGSTIN("27AAPFU0939F1Z")
	if !GSTINValid(g) {
		t.Fatalf("gstin %s should be valid", g)
	}
	if GSTINValid(g[:14]+"0") && g[14] != '0' {
		t.Fatal("gstin with wrong check char should be invalid")
	}
}

func TestFind(t *testing.T) {
	aadhaar := validAadhaar("52345678901")
	aadhaarFmt := aadhaar[:4] + " " + aadhaar[4:8] + " " + aadhaar[8:]
	gstin := validGSTIN("29ABCPE1234F1Z")

	cases := []struct {
		name  string
		field string
		in    string
		want  []Type
		conf  Confidence
	}{
		{"aadhaar formatted", "message", "kyc failed for " + aadhaarFmt, []Type{Aadhaar}, High},
		{"aadhaar by field", "aadhaar_no", aadhaar, []Type{Aadhaar}, High},
		{"aadhaar bare", "ref", "id=" + aadhaar, []Type{Aadhaar}, Medium},
		{"aadhaar bad checksum", "message", "uid " + aadhaar[:11] + string('0'+(aadhaar[11]-'0'+1)%10), nil, 0},
		{"card", "message", "charge card 4111 1111 1111 1111 declined", []Type{Card}, High},
		{"card bad luhn", "message", "card 4111111111111112", nil, 0},
		{"epoch millis is not a card", "ts", "1734512345678", nil, 0},
		{"pan", "pan", "ABCPE1234F", []Type{PAN}, High},
		{"pan inside gstin is one gstin", "gst", gstin, []Type{GSTIN}, High},
		{"pan glued to word", "x", "XABCPE1234F", nil, 0},
		{"phone +91 spaced", "message", "otp sent to +91 98450 12345", []Type{Phone}, High},
		{"phone +91 compact", "message", "otp sent to +919845012345", []Type{Phone}, High},
		{"phone by field", "customer.mobile", "9845012345", []Type{Phone}, High},
		{"phone bare", "note", "call 9845012345", []Type{Phone}, Medium},
		{"91 prefix is phone not aadhaar", "msg", "to 919845012345 ok", []Type{Phone}, High},
		{"placeholder phone", "phone", "9999999999", nil, 0},
		{"phone inside id", "id", "ord_9845012345", nil, 0},
		{"email", "to", "Ravi.Kumar@example.co.in", []Type{Email}, High},
		{"upi", "vpa", "ravi.kumar@okaxis", []Type{UPI}, High},
		{"upi-looking email", "to", "ravi@okaxis.com", []Type{Email}, High},
		{"unknown psp is not upi", "x", "build@release", nil, 0},
		{"bank account gated", "bank.account_number", "50100123456789", []Type{BankAccount}, High},
		{"bank account not gated", "order_id", "50100123456789", nil, 0},
		{"passport gated", "passport_no", "K8765432", []Type{Passport}, High},
		{"decimal is not phone", "amount", "1234.9845012345", nil, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := New().Find(c.field, c.in)
			if len(got) != len(c.want) {
				t.Fatalf("Find(%q, %q) = %+v, want types %v", c.field, c.in, got, c.want)
			}
			for i, m := range got {
				if m.Type != c.want[i] {
					t.Fatalf("type %d = %s, want %s", i, m.Type, c.want[i])
				}
				if c.conf != 0 && m.Confidence != c.conf {
					t.Fatalf("confidence = %s, want %s", m.Confidence, c.conf)
				}
			}
		})
	}
}

func TestMaskNeverLeaksFullValue(t *testing.T) {
	d := New()
	in := "aadhaar " + validAadhaar("52345678901") + " card 4111111111111111 pan ABCPE1234F mail ravi@example.com upi ravi@ybl ph +919845012345"
	for _, m := range d.Find("message", in) {
		raw := in[m.Start:m.End]
		if m.Masked == raw || len(m.Masked) == 0 {
			t.Fatalf("%s: mask %q leaks raw %q", m.Type, m.Masked, raw)
		}
	}
}

func TestRejectedCounted(t *testing.T) {
	d := New()
	d.Find("x", "uid 234567890123 and 234567890124 and 234567890125")
	if d.Rejected()[Aadhaar] == 0 {
		t.Fatal("expected rejected aadhaar candidates to be counted")
	}
}

func BenchmarkFindTypicalLine(b *testing.B) {
	line := `2026-12-18T10:22:01.123Z INFO payments-api request_id=7f9c2b1e user_id=88213 amount=1299.00 status=SUCCESS latency_ms=184 upstream=razorpay`
	d := New()
	b.SetBytes(int64(len(line)))
	for i := 0; i < b.N; i++ {
		d.Find("message", line)
	}
}
