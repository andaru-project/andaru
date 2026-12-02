package msg

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

// With copies: a message kept in a variable gives each caller its own params.
func TestWithCopies(t *testing.T) {
	base := New(NotFound)
	one, two := base.With(map[string]any{"id": 1}), base.With(map[string]any{"id": 2})
	if base.Params != nil || one.Params["id"] != 1 || two.Params["id"] != 2 || one.Error() != "Resource not found." {
		t.Fatalf("base %+v, one %+v, two %+v", base, one, two)
	}
}

// Wrap carries text from elsewhere as the detail.
func TestWrap(t *testing.T) {
	m := Wrap(NotFound, errors.New("remote says no"))
	if m.Params["detail"] != "remote says no" || m.Key != NotFound {
		t.Fatalf("%+v", m)
	}
}

// A message survives JSON, and a plain string saved before messages had keys reads as its detail.
func TestJSON(t *testing.T) {
	var out struct{ A, B *Error }
	raw, _ := json.Marshal(struct{ A *Error }{New(NotFound).With(map[string]any{"count": 2})})
	if string(raw) != `{"A":{"message":"Resource not found.","key":"common.notFound","params":{"count":2}}}` {
		t.Fatalf("marshal = %s", raw)
	}
	if err := json.Unmarshal([]byte(`{"A":{"key":"common.notFound","params":{"count":2}},"B":"old text"}`), &out); err != nil {
		t.Fatal(err)
	}
	if out.A.Key != NotFound || out.A.Params["count"] != 2.0 || out.B.Key != Detail || out.B.Error() != "old text" {
		t.Fatalf("A %+v, B %+v", out.A, out.B)
	}
	// A key this catalog lacks, from a newer Andaru, keeps the English it came with.
	var newer Error
	if err := json.Unmarshal([]byte(`{"key":"common.fromTheFuture","message":"Newer words."}`), &newer); err != nil || newer.Error() != "Newer words." {
		t.Fatalf("newer %+v, %v", newer, err)
	}
}

// Keep finds a message in err's chain, else wraps err's text.
func TestKeep(t *testing.T) {
	inner := New(NotFound)
	if m := Keep(Detail, fmt.Errorf("context: %w", inner)); m != inner {
		t.Fatalf("kept %+v", m)
	}
	if m := Keep(Detail, errors.New("remote says no")); m.Key != Detail || m.Params["detail"] != "remote says no" {
		t.Fatalf("wrapped %+v", m)
	}
}
