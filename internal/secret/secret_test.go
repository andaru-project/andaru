package secret

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

const value = "hunter2-VALUE"

// leaks prints x every way a log line, an error or an API body may, and fails on any output holding the value, on
// printed or logged text lacking want, and on JSON lacking wantJSON.
func leaks(t *testing.T, x any, want, wantJSON string) {
	t.Helper()
	var out []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%10.3s", "%T"} {
		out = append(out, fmt.Sprintf(verb, x))
	}
	out = append(out, fmt.Sprint(x), fmt.Sprintln(x), fmt.Sprintf("%v", []any{x}), fmt.Sprintf("%+v", struct{ X any }{x}),
		fmt.Sprintf("%v", map[string]any{"k": x}), fmt.Errorf("e: %w %v", fmt.Errorf("%v", x), x).Error())
	raw, err := json.Marshal(map[string]any{"k": x, "s": []any{x}})
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, string(raw))
	var buf bytes.Buffer
	for _, h := range []slog.Handler{slog.NewTextHandler(&buf, nil), slog.NewJSONHandler(&buf, nil)} {
		slog.New(h).Info("m", "k", x, slog.Any("a", x), slog.Group("g", "k", x))
	}
	out = append(out, buf.String())
	for _, o := range out {
		if strings.Contains(o, value) || strings.Contains(o, fmt.Sprintf("%x", value)) {
			t.Errorf("%T leaks its value: %s", x, o)
		}
	}
	if !strings.Contains(fmt.Sprint(x), want) || !strings.Contains(string(raw), wantJSON) || !strings.Contains(buf.String(), want) {
		t.Errorf("%T does not print as %s: %s %s", x, want, raw, buf.String())
	}
}

func TestNothingPrintsTheValue(t *testing.T) {
	ref := Ref("WAN_PASSWORD", true)
	v, ok := ref.Reveal(Map{"WAN_PASSWORD": value})
	if !ok || string(v) != value {
		t.Fatalf("Reveal = %v %v", v, ok)
	}
	leaks(t, ref, "[secrets.WAN_PASSWORD]", `{"secret":"WAN_PASSWORD","isSet":true}`)
	leaks(t, v, "***", `"***"`)
	leaks(t, &v, "***", `"***"`)
	leaks(t, v+"-suffix", "***", `"***"`)
	leaks(t, map[string]SecretValue{"tsigKey": v}, "***", `"***"`)
	leaks(t, struct{ Secrets map[string]SecretValue }{map[string]SecretValue{"k": v}}, "***", `"***"`)
	// Always ***, whatever the value's length; only string(v) gives the value.
	short, _ := Ref("PIN", true).Reveal(Map{"PIN": "1"})
	for _, v := range []SecretValue{short, v, ""} {
		got := fmt.Sprintf("%v|%s|%q|%x|%d|%10s|%-3v|%#v|%+v", v, v, v, v, v, v, v, v, v)
		text, _ := v.MarshalText()
		if got != "***|***|***|***|***|***|***|***|***" || v.String() != "***" || v.GoString() != "***" || string(text) != "***" {
			t.Errorf("a value of %d bytes prints as %s", len(v), got)
		}
	}
	if string(short) != "1" {
		t.Errorf("string(v) = %q", string(short))
	}
}

func TestRevealMissing(t *testing.T) {
	if v, ok := Ref("GONE", false).Reveal(Map{}); ok || v != "" {
		t.Errorf("Reveal of a missing secret = %v %v", v, ok)
	}
}

func TestReferenceJSON(t *testing.T) {
	raw, err := json.Marshal(Ref("DDNS_TOKEN", true))
	if err != nil || string(raw) != `{"secret":"DDNS_TOKEN","isSet":true}` {
		t.Fatalf("MarshalJSON = %s %v", raw, err)
	}
	var s Secret
	if err := json.Unmarshal(raw, &s); err != nil || s != Ref("DDNS_TOKEN", true) {
		t.Fatalf("UnmarshalJSON = %v %v", s, err)
	}
	// As configuration and the API write a reference: other fields beside it are not its to refuse.
	if err := json.Unmarshal([]byte(`{"secret":"A","unresolved":true,"version":"3"}`), &s); err != nil || s != Ref("A", false) {
		t.Errorf("UnmarshalJSON of a declaration's reference = %v %v", s, err)
	}
	if err := json.Unmarshal([]byte(`{"secret":"A","value":null}`), &s); err != nil || s != Ref("A", false) {
		t.Errorf("UnmarshalJSON with a null value = %v %v", s, err)
	}
	if err := json.Unmarshal([]byte(`null`), &s); err != nil || s != Ref("A", false) {
		t.Errorf("UnmarshalJSON(null) = %v %v", s, err)
	}
	for _, bad := range []string{`{"secret":""}`, `{}`, `{"secret":"1A"}`, `"A"`, `{"secret":"A b"}`, `{"secret":"A","isSet":"yes"}`,
		`{"secret":"A","value":"hunter2"}`, `{"secret":"A","value":""}`} {
		if err := json.Unmarshal([]byte(bad), &s); err == nil {
			t.Errorf("UnmarshalJSON(%s) took it", bad)
		}
	}
}

func TestValueNeverDecodes(t *testing.T) {
	var x struct{ V SecretValue }
	if err := json.Unmarshal([]byte(`{"V":"x"}`), &x); err == nil || x.V != "" {
		t.Errorf("decoded a SecretValue: %v", err)
	}
}
