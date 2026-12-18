package detect

import "testing"

func TestKeyedWholeValues(t *testing.T) {
	cases := []struct {
		field, value string
		want         Type
		conf         Confidence
	}{
		{"customer.full_name", "Ravi Kumar", Name, High},
		{"payer.firstName", "ananya", Name, High},
		{"beneficiary-name", "RAVI KUMAR", Name, High},
		{"product.name", "Gold Plan", Name, Low},   // bare "name": apps, products, events
		{"payer.name", "ishaan mehta", Name, High}, // parent says it is a person
		{"event.name", "checkout", Name, Low},
		{"dob", "1990-04-12", DOB, High},
		{"dateOfBirth", "12/04/1990", DOB, High},
		{"kyc.birth_date", "12 Apr 1990", DOB, High},
		{"card.cvv", "123", CVV, High},
		{"epic_no", "abc1234567", VoterID, High},
		{"passportNumber", "K8765432", Passport, High},
		{"dl_number", "MH14 20110062821", DrivingLicence, High},
		{"accountNumber", "50100123456789", BankAccount, High},
	}
	for _, c := range cases {
		got := New().Find(c.field, c.value)
		if len(got) != 1 || got[0].Type != c.want || got[0].Confidence != c.conf {
			t.Errorf("Find(%q, %q) = %+v, want %s/%s", c.field, c.value, got, c.want, c.conf)
		}
	}
}

func TestKeyedRejects(t *testing.T) {
	for _, c := range [][2]string{
		{"name", "null"},
		{"customer_name", "order-1234"},
		{"cvv", "12345"},
		{"dob", "yesterday"},
		{"epic_no", "AB12345678"},
		{"account_number", "1111111111"},
		{"username", "ravi_k"}, // not a name key
	} {
		if got := New().Find(c[0], c[1]); len(got) != 0 {
			t.Errorf("Find(%q, %q) = %+v, want nothing", c[0], c[1], got)
		}
	}
}

func TestKeyedInText(t *testing.T) {
	line := `WARN kyc mismatch customer_name="Ravi Kumar" dob=1990-04-12 cvv: 123 name=Ananya Iyer score=0.4 passport_no=K8765432`
	got := New().Find("message", line)
	allowed := map[Type]bool{Name: true, DOB: true, CVV: true, Passport: true}
	want := map[Type]string{Name: "", DOB: "", CVV: "", Passport: ""}
	names := 0
	for _, m := range got {
		if !allowed[m.Type] {
			t.Errorf("unexpected %s %q", m.Type, line[m.Start:m.End])
		}
		if m.Type == Name {
			names++
			if v := line[m.Start:m.End]; v != "Ravi Kumar" && v != "Ananya Iyer" {
				t.Errorf("name span %q", v)
			}
		}
		delete(want, m.Type)
	}
	if len(want) != 0 || names != 2 {
		t.Fatalf("missing %v (names=%d) in %+v", want, names, got)
	}
}

func TestDrivingLicencePattern(t *testing.T) {
	got := New().Find("message", "verified licence MH14 20110062821 ok")
	if len(got) != 1 || got[0].Type != DrivingLicence {
		t.Fatalf("got %+v", got)
	}
	if m := New().Find("message", "code ZZ1420110062821"); len(m) != 0 {
		t.Fatalf("unknown state code should be rejected: %+v", m)
	}
}

func TestIPIsOptIn(t *testing.T) {
	line := "client=49.36.112.9 upstream=10.0.3.4 version 1.2.3"
	if m := New().Find("message", line); len(m) != 0 {
		t.Fatalf("IP must be off by default: %+v", m)
	}
	m := NewWithOptions(Options{IP: true}).Find("message", line)
	if len(m) != 1 || m[0].Type != IPAddress || m[0].Masked != "49.36.x.x" {
		t.Fatalf("got %+v, want one public IP", m)
	}
}

func BenchmarkFindKeyValueLine(b *testing.B) {
	line := `2026-12-18T10:22:01.123Z INFO kyc step=ocr status=ok customer_id=88213 latency_ms=184 region=ap-south-1`
	d := New()
	b.SetBytes(int64(len(line)))
	for i := 0; i < b.N; i++ {
		d.Find("message", line)
	}
}

// Regressions from scanning real macOS system logs.
func TestRealWorldFalsePositives(t *testing.T) {
	for _, c := range [][2]string{
		{"message", "(pid/1007/com.apple.lighthouse.Worker.BFE2BFAF-2785-4051-8569-828333758E07) <Notice>"},
		{"message", "order ord-9845012345 shipped"},
	} {
		if m := New().Find(c[0], c[1]); len(m) != 0 {
			t.Errorf("Find(%q) = %+v, want nothing", c[1], m)
		}
	}
	// a byte size under a non-phone key is not a phone
	m := Adjust(Match{Type: Phone, Confidence: Medium}, "downloadSize", "downloadSize = ")
	if m != Low {
		t.Errorf("phone under downloadSize = %s, want low", m)
	}
	if m := Adjust(Match{Type: Phone, Confidence: Medium}, "message", "call me on "); m != Medium {
		t.Errorf("phone in free text = %s, want medium", m)
	}
}

func TestBareNameRaisedByCompany(t *testing.T) {
	alone := New().Find("message", `app name="Logic Pro" launched`)
	if len(alone) != 1 || alone[0].Confidence != Low {
		t.Fatalf("bare name alone = %+v, want low", alone)
	}
	with := New().Find("message", `mismatch pan=ABCPE1234F name="Ravi Kumar"`)
	for _, m := range with {
		if m.Type == Name && m.Confidence != Medium {
			t.Fatalf("bare name next to a PAN = %s, want medium", m.Confidence)
		}
	}
}
