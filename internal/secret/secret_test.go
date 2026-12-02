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
		fmt.Sprintf("%v", map[string]any{"k": x}))
	// A bad verb and an unexported field print by reflection, past the methods; RevealedSecretValue, a string, cannot
	// hide from it, and so is never kept in a struct.
	if _, ok := x.(RevealedSecretValue); !ok {
		out = append(out, fmt.Sprintf("%p", x), fmt.Sprintf("%+v", struct{ x any }{x}))
	}
	if s, ok := x.(fmt.Stringer); ok {
		out = append(out, s.String())
	}
	if s, ok := x.(fmt.GoStringer); ok {
		out = append(out, s.GoString())
	}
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
	r, ok := ref.Reveal(Map{"WAN_PASSWORD": value})
	if !ok || string(r.Value()) != value {
		t.Fatalf("Reveal = %v %v", r, ok)
	}
	leaks(t, ref, "[secrets.WAN_PASSWORD]", `{"secret":"WAN_PASSWORD","isSet":true}`)
	leaks(t, r, "[secrets.WAN_PASSWORD]", "[secrets.WAN_PASSWORD]")
	leaks(t, &r, "[secrets.WAN_PASSWORD]", "[secrets.WAN_PASSWORD]")
	leaks(t, r.Value(), "***", `"***"`)
	leaks(t, r.Value()+"-suffix", "***", `"***"`)
	// Always ***, whatever the value's length; only string(v) gives the value.
	short, _ := Ref("PIN", true).Reveal(Map{"PIN": "1"})
	for _, v := range []RevealedSecretValue{short.Value(), r.Value(), ""} {
		got := fmt.Sprintf("%v|%s|%q|%x|%d|%10s|%-3v|%#v|%+v", v, v, v, v, v, v, v, v, v)
		if got != "***|***|***|***|***|***|***|***|***" || v.String() != "***" || v.GoString() != "***" {
			t.Errorf("a value of %d bytes prints as %s", len(v), got)
		}
	}
	if string(short.Value()) != "1" || string(r.Value()) != value {
		t.Errorf("string(v) does not give the value")
	}
	leaks(t, Labelled("bearer", value), "[secret:bearer]", "[secret:bearer]")
	leaks(t, RevealedSecret{}, "[secret]", "[secret]")
	leaks(t, map[string]RevealedSecret{"tsigKey": r}, "[secrets.WAN_PASSWORD]", "[secrets.WAN_PASSWORD]")
	// Reached by reflection, in an unexported field, a revealed secret shows no value either.
	hidden := struct{ secrets map[string]RevealedSecret }{map[string]RevealedSecret{"k": r}}
	if s := fmt.Sprintf("%v %+v %#v", hidden, hidden, hidden); strings.Contains(s, value) {
		t.Errorf("an unexported field leaks its value: %s", s)
	}
	if text, _ := r.Value().MarshalText(); string(text) != "***" {
		t.Errorf("MarshalText = %s", text)
	}
}

func TestRevealMissing(t *testing.T) {
	if r, ok := Ref("GONE", false).Reveal(Map{}); ok || r.Value() != "" {
		t.Errorf("Reveal of a missing secret = %v %v", r, ok)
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
	for _, bad := range []string{`{"secret":""}`, `{}`, `{"secret":"1A"}`, `"A"`, `{"secret":"A b"}`, `{"secret":"A","isSet":"yes"}`, `{"secret":"A","value":"hunter2"}`, `{"secret":"A","value":""}`} {
		if err := json.Unmarshal([]byte(bad), &s); err == nil {
			t.Errorf("UnmarshalJSON(%s) took it", bad)
		}
	}
}

func TestRevealedNeverDecodes(t *testing.T) {
	var x struct {
		V RevealedSecretValue
		R RevealedSecret
	}
	if err := json.Unmarshal([]byte(`{"V":"x"}`), &x); err == nil || x.V != "" {
		t.Errorf("decoded a RevealedSecretValue: %v", err)
	}
	if err := json.Unmarshal([]byte(`{"R":"x"}`), &x); err == nil {
		t.Errorf("decoded a RevealedSecret")
	}
}
