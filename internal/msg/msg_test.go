package msg

import "testing"

// With copies: a message kept in a variable gives each caller its own params.
func TestWithCopies(t *testing.T) {
	base := New(NotFound, "Not found.")
	one, two := base.With(map[string]any{"id": 1}), base.With(map[string]any{"id": 2})
	if base.Params != nil || one.Params["id"] != 1 || two.Params["id"] != 2 || one.Error() != "Not found." {
		t.Fatalf("base %+v, one %+v, two %+v", base, one, two)
	}
}
