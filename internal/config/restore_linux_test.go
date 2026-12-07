package config

import "testing"

// A restore's preview says which changes take effect on save, before an apply.
func TestRestoreChangeOnSave(t *testing.T) {
	for _, c := range []struct {
		collection string
		value      any
		want       bool
	}{
		{"notifications.channels", nil, true},
		{"ddns", nil, true},
		{"system", nil, true},
		{"aliases.addresses", &address{Kind: "url"}, true},
		{"aliases.addresses", &address{Kind: "host"}, false},
		{"links", nil, false},
	} {
		if got := onSave(objectKey{Collection: c.collection}, c.value); got != c.want {
			t.Errorf("%s %+v: on save %v, want %v", c.collection, c.value, got, c.want)
		}
	}
}
