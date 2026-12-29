package config

import (
	"slices"
	"testing"
)

// A restore's preview says which changes take effect on save, before an apply.
func TestRestoreChangeOnSave(t *testing.T) {
	for _, c := range []struct {
		collection Collection
		value      any
		want       bool
	}{
		{"notifications.channels", nil, true},
		{"ddns", nil, true},
		{"acme.accounts", nil, true},
		{"system", nil, true},
		{"oidc", nil, true},
		{"aliases.addresses", &address{Kind: "url"}, true},
		{"aliases.addresses", &address{Kind: "host"}, false},
		{"links", nil, false},
	} {
		if got := onSave(objectKey{Collection: c.collection}, c.value); got != c.want {
			t.Errorf("%s %+v: on save %v, want %v", c.collection, c.value, got, c.want)
		}
	}
}

// A restore that only reorders rules lists the order as changed: it changes which rule matches first.
func TestRestoreReviewListsReorderedRules(t *testing.T) {
	current := &savedState{Config: declaration{Rules: []rule{{ID: "rul_a"}, {ID: "rul_b"}}}}
	candidate := &declaration{Rules: []rule{{ID: "rul_b"}, {ID: "rul_a"}}}
	review, err := restoreReview(current, candidate, secretDocument{}, nil, nil, false)
	if err != nil || len(review) != 1 {
		t.Fatalf("%+v %v", review, err)
	}
	if c := review[0]; c.Collection != "rules" || c.Change != "updated" || !slices.Equal(c.Fields, []string{"order"}) {
		t.Errorf("%+v", c)
	}
	if review, _ = restoreReview(current, &current.Config, secretDocument{}, nil, nil, false); len(review) != 0 {
		t.Errorf("same order listed %+v", review)
	}
}
