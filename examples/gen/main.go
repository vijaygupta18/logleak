// gen writes synthetic logs for five services, some of which leak personal
// data. Every value is randomly generated: no real person's data is used.
//
//	go run ./examples/gen -out examples/sample-logs
package main

import (
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vijaygupta18/logleak/internal/detect"
)

type person struct {
	name, email, phone, aadhaar, pan, vpa, card, account string
	dob, voter, dl                                       string
}

var (
	r       = rand.New(rand.NewSource(18))
	first   = strings.Fields("aarav vivaan aditya vihaan arjun sai reyansh krishna ishaan rohan ananya diya aadhya saanvi pari anika navya kavya meera riya priya neha pooja sneha divya rahul amit vikram suresh deepak")
	last    = strings.Fields("sharma verma gupta iyer nair reddy rao patel shah mehta das bose singh kumar yadav mishra pandey joshi kulkarni menon")
	handles = strings.Fields("okaxis ybl paytm okhdfcbank oksbi ibl axl")
	domains = strings.Fields("example.com example.in mail.example.org")
	now     = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
)

func digits(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('0' + r.Intn(10))
	}
	return string(b)
}

func luhnComplete(prefix string, length int) string {
	n := prefix + digits(length-len(prefix)-1)
	for c := byte('0'); c <= '9'; c++ {
		if detect.LuhnValid(n + string(c)) {
			return n + string(c)
		}
	}
	panic("unreachable")
}

func newPerson() person {
	fn, ln := first[r.Intn(len(first))], last[r.Intn(len(last))]
	a11 := string(byte('2'+r.Intn(8))) + digits(10)
	letters := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte('A' + r.Intn(26))
		}
		return string(b)
	}
	card := luhnComplete("4"+digits(5), 16)
	if r.Intn(3) == 0 {
		card = luhnComplete("6522", 16) // RuPay
	}
	return person{
		name:    fn + " " + ln,
		email:   fmt.Sprintf("%s.%s%d@%s", fn, ln, r.Intn(100), domains[r.Intn(len(domains))]),
		phone:   string(byte('6'+r.Intn(4))) + digits(9),
		aadhaar: a11 + string(detect.VerhoeffCheckDigit(a11)),
		pan:     letters(3) + "P" + letters(1) + digits(4) + letters(1),
		vpa:     fmt.Sprintf("%s%s@%s", fn, digits(2), handles[r.Intn(len(handles))]),
		card:    card,
		account: "5010" + digits(10),
		dob:     fmt.Sprintf("%d-%02d-%02d", 1965+r.Intn(40), 1+r.Intn(12), 1+r.Intn(28)),
		voter:   letters(3) + digits(7),
		dl:      []string{"MH", "KA", "DL", "TN", "UP"}[r.Intn(5)] + fmt.Sprintf("%02d", 1+r.Intn(50)) + " " + fmt.Sprint(2005+r.Intn(18)) + digits(7),
	}
}

func ts(daysBack int) time.Time {
	return now.Add(-time.Duration(r.Int63n(int64(daysBack) * int64(24*time.Hour))))
}

func main() {
	out := flag.String("out", "examples/sample-logs", "output directory")
	lines := flag.Int("lines", 3000, "lines per service")
	flag.Parse()
	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatal(err)
	}
	people := make([]person, 600)
	for i := range people {
		people[i] = newPerson()
	}
	pick := func() person { return people[r.Intn(len(people))] }

	// 1. payments-api: JSON. A debug log line dumps the card; customer phone and VPA are logged as fields.
	write(*out, "payments-api-2026-12-18.jsonl", func(w io.Writer) {
		for i := 0; i < *lines; i++ {
			p := pick()
			t := ts(40)
			rec := map[string]any{"@timestamp": t.Format(time.RFC3339Nano), "service": "payments-api", "level": "INFO",
				"request_id": digits(12), "order_id": "ord_" + digits(10), "amount": float64(r.Intn(500000)) / 100,
				"latency_ms": r.Intn(900), "ts_ms": t.UnixMilli()}
			switch r.Intn(10) {
			case 0:
				rec["level"] = "DEBUG"
				rec["message"] = fmt.Sprintf("tokenize request card_number=%s exp=%02d/%d cvv=%03d", spaced(p.card), 1+r.Intn(12), 27+r.Intn(5), r.Intn(1000))
			case 1, 2:
				rec["message"] = "collect request created"
				rec["payer"] = map[string]any{"vpa": p.vpa, "name": p.name}
			case 3:
				rec["message"] = "payment failed, notifying customer"
				rec["customer"] = map[string]any{"id": "cus_" + digits(8), "phone": "+91" + p.phone}
			default:
				rec["message"] = "payment captured"
			}
			jsonLine(w, rec)
		}
	})

	// 2. kyc-service: plain text. Aadhaar and PAN in error lines; lots of 12-digit request ids as noise.
	write(*out, "kyc-service.log", func(w io.Writer) {
		for i := 0; i < *lines; i++ {
			p := pick()
			t := ts(90).Format("2006-01-02 15:04:05,000")
			switch r.Intn(12) {
			case 0:
				a := p.aadhaar
				fmt.Fprintf(w, "%s ERROR [kyc-worker-%d] c.s.kyc.AadhaarVerifier - OTP verification failed for aadhaar %s %s %s, retrying (attempt %d)\n", t, r.Intn(8), a[:4], a[4:8], a[8:], 1+r.Intn(3))
			case 2:
				fmt.Fprintf(w, "%s INFO  [kyc-worker-%d] c.s.kyc.DocService - documents verified dl_no=%s dob=%s epic_no=%s\n", t, r.Intn(8), p.dl, p.dob, p.voter)
			case 1:
				fmt.Fprintf(w, "%s WARN  [kyc-worker-%d] c.s.kyc.PanService - name mismatch pan=%s name=%q score=0.%d\n", t, r.Intn(8), p.pan, p.name, r.Intn(99))
			default:
				fmt.Fprintf(w, "%s INFO  [kyc-worker-%d] c.s.kyc.Pipeline - step=%s request=%s duration_ms=%d\n", t, r.Intn(8),
					[]string{"ocr", "liveness", "dedupe", "ckyc"}[r.Intn(4)], digits(12), r.Intn(4000))
			}
		}
	})

	// 3. notification-worker: JSON whose message field is itself JSON.
	write(*out, "notification-worker-2026-12-17.jsonl.gz", func(w io.Writer) {
		for i := 0; i < *lines; i++ {
			p := pick()
			payload := map[string]any{"template": "txn_alert", "channel": "sms", "to": p.phone, "vars": map[string]any{"amount": r.Intn(9000)}}
			if r.Intn(3) == 0 {
				payload = map[string]any{"template": "statement_ready", "channel": "email", "to": p.email}
			}
			b, _ := json.Marshal(payload)
			jsonLine(w, map[string]any{"time": ts(60).Unix(), "kubernetes": map[string]any{"labels": map[string]any{"app": "notification-worker"}},
				"msg": "dispatching", "payload": string(b)})
		}
	})

	// 4. payouts: refunds to bank accounts logged as structured fields.
	write(*out, "payouts.jsonl", func(w io.Writer) {
		for i := 0; i < *lines/3; i++ {
			p := pick()
			rec := map[string]any{"timestamp": ts(30).Format(time.RFC3339), "app": "payouts", "event": "refund.initiated",
				"refund_id": "rf_" + digits(14), "amount_paise": r.Intn(5000000)}
			if r.Intn(4) == 0 {
				rec["beneficiary"] = map[string]any{"account_number": p.account, "ifsc": "HDFC0" + digits(6)}
			}
			jsonLine(w, rec)
		}
	})

	// 5. api-gateway: access logs. Clean, but full of numbers that look like PII to a naive regex.
	write(*out, "api-gateway-access.log", func(w io.Writer) {
		for i := 0; i < *lines; i++ {
			t := ts(30)
			fmt.Fprintf(w, "%s 10.%d.%d.%d \"GET /v1/orders/%s HTTP/1.1\" 200 %d rt=0.%03d upstream=%d trace=%s epoch=%d route_name=ListOrders build=v2.%d.%d\n",
				t.Format(time.RFC3339), r.Intn(255), r.Intn(255), r.Intn(255), digits(12), r.Intn(9000), r.Intn(999), 8000+r.Intn(100), digits(16), t.UnixMilli(), r.Intn(20), r.Intn(20))
		}
	})
}

func spaced(card string) string {
	return card[:4] + " " + card[4:8] + " " + card[8:12] + " " + card[12:]
}

func jsonLine(w io.Writer, v any) {
	b, _ := json.Marshal(v)
	w.Write(append(b, '\n'))
}

func write(dir, name string, fn func(io.Writer)) {
	f, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	var w io.Writer = f
	if strings.HasSuffix(name, ".gz") {
		gz := gzip.NewWriter(f)
		defer gz.Close()
		w = gz
	}
	fn(w)
}
