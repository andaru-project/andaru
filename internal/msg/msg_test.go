package msg

import (
	"errors"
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
