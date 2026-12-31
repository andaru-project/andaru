package config

import (
	"encoding/json"
	"fmt"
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
		{"clock", nil, false},
		{"schedules", nil, false},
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

// A device's preview names the settings of its driver that change, exact integers included, and no value.
func TestRestoreReviewNamesDeviceSettings(t *testing.T) {
	key := objectKey{CollectionNetplaneDevices, "sw"}
	was, now := `{"insecure_skip_verify":false,"limit":9007199254740992,"site":"a"}`, `{"insecure_skip_verify":true,"limit":9007199254740993,"site":"a"}`
	review, err := restoreReview(&savedState{}, &declaration{}, secretDocument{},
		map[objectKey]any{key: &netplaneDevice{ID: "sw", Settings: json.RawMessage(was)}}, map[objectKey]any{key: &netplaneDevice{ID: "sw", Settings: json.RawMessage(now)}}, false)
	if err != nil || len(review) != 1 || !slices.Equal(review[0].Fields, []string{"settings.insecure_skip_verify", "settings.limit"}) {
		t.Fatalf("%+v %v", review, err)
	}
}

// The address of every device that gets one is shown, however many changes come before it.
func TestRestoreReviewShowsEveryAddress(t *testing.T) {
	after := map[objectKey]any{}
	for i := range RestoreChangesShown + 1 {
		id := fmt.Sprintf("a%03d", i)
		after[objectKey{CollectionZones, id}] = &zone{ID: id}
		after[objectKey{CollectionNetplaneDevices, id}] = &netplaneDevice{ID: id, Endpoint: "192.0.2.1"}
	}
	review, err := restoreReview(&savedState{}, &declaration{}, secretDocument{}, nil, after, false)
	if err != nil {
		t.Fatal(err)
	}
	addresses := 0
	for _, c := range shownChanges(review) {
		if c.Endpoint != "" {
			addresses++
		}
	}
	if addresses != RestoreChangesShown+1 || len(shownChanges(review)) >= len(review) {
		t.Errorf("%d addresses in %d of %d changes", addresses, len(shownChanges(review)), len(review))
	}
}
