package redact

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"os"
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	got := String(`otp to +919845012345 card 4111 1111 1111 1111 pan ABCPE1234F {"customer_name":"Ravi Kumar"}`)
	for _, leak := range []string{"9845012345", "4111 1111", "ABCPE1234F", "Ravi Kumar"} {
		if strings.Contains(got, leak) {
			t.Fatalf("leaked %q: %s", leak, got)
		}
	}
	if !strings.Contains(got, "XXXX-XXXX-XXXX-1111") {
		t.Fatalf("expected last four digits kept: %s", got)
	}
}

func TestSlogHandler(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(NewHandler(slog.NewJSONHandler(&buf, nil))).With("user_name", "Ananya Iyer")
	logger.Info("otp sent to 9845012345",
		"phone", "+919845012345",
		"dob", "1990-04-12",
		"amount", 1299,
		"mobile_num", int64(9845012345),
		"err", errors.New("kyc failed for aadhaar 2345 6789 0123"),
		slog.Group("card", "cvv", "123", "last4", "1111"),
	)
	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatal(err, buf.String())
	}
	for k, want := range map[string]any{
		"msg": "otp sent to XXXXXX2345", "phone": "XXXXXX2345", "dob": Redacted, "user_name": Redacted,
		"amount": float64(1299), "mobile_num": "XXXXXX2345", "err": "kyc failed for aadhaar XXXX-XXXX-0123",
	} {
		if rec[k] != want {
			t.Errorf("%s = %v, want %v", k, rec[k], want)
		}
	}
	if card := rec["card"].(map[string]any); card["cvv"] != Redacted || card["last4"] != "1111" {
		t.Errorf("card group = %v", card)
	}
}

func TestWriter(t *testing.T) {
	var buf bytes.Buffer
	l := log.New(NewWriter(&buf), "", 0)
	l.Printf("refund to %s", "ravi@okaxis")
	if got := buf.String(); got != "refund to [UPI_ID]\n" {
		t.Fatalf("got %q", got)
	}
}

func ExampleNewHandler() {
	noTime := func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}
	logger := slog.New(NewHandler(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{ReplaceAttr: noTime})))
	logger.Info("payment failed", "phone", "+919845012345", "customer_name", "Ravi Kumar", "vpa", "ravi@okaxis")
	// Output: level=INFO msg="payment failed" phone=XXXXXX2345 customer_name=[REDACTED] vpa=[UPI_ID]
}
