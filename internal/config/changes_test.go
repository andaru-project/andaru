package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"
)

const pppID = "lnk_00000000-0000-4000-8000-000000000003"
const secondPPP = "lnk_00000000-0000-4000-8000-000000000006"

var fixedTime = time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)

func seededState(t *testing.T) savedState {
	t.Helper()
	d, e := decodeDeclaration(fixtureBytes(t))
	if e != nil {
		t.Fatal(e)
	}
	v := map[objectKey]objectVersion{}
	for _, l := range d.Links {
		v[objectKey{"links", l.ID}] = objectVersion{Version: "7"}
	}
	for _, s := range d.Segments {
		v[objectKey{"segments", s.ID}] = objectVersion{Version: "7"}
	}
	for _, z := range d.Zones {
		v[objectKey{"zones", z.ID}] = objectVersion{Version: "7"}
	}
	other := d.Links[2]
	other.ID = secondPPP
	other.Name = "second-ppp"
	d.Links = append(d.Links, other)
	v[objectKey{"links", secondPPP}] = objectVersion{Version: "7"}
	d.Segments[1].Addressing.IPv6 = ipv6{Mode: "none"} // lan can be management, which never reaches out
	sec := emptySecrets()
	sec.Scopes["core"]["WAN_PASSWORD"] = secretEntry{Kind: "password", Value: "TEST_ONLY_OLD_VALUE", UpdatedAt: fixedTime.Add(-time.Hour).Format(time.RFC3339Nano), Version: "7"}
	return savedState{Version: "7", stored: schemaVersion, Config: d, Secrets: sec, Versions: v}
}
func changedLink(t *testing.T, s savedState, id string, version Version, fields map[string]any) Changes {
	t.Helper()
	var target link
	for _, l := range s.Config.Links {
		if l.ID == id {
			target = l
		}
	}
	raw, e := json.Marshal(target)
	if e != nil {
		t.Fatal(e)
	}
	var value map[string]any
	if e = json.Unmarshal(raw, &value); e != nil {
		t.Fatal(e)
	}
	for k, v := range fields {
		value[k] = v
	}
	raw, e = json.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	c, e := ObjectChange("replace", "links", id, &version, raw)
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func requireFault(t *testing.T, e error, code string) *Fault {
	t.Helper()
	var f *Fault
	if !errors.As(e, &f) || f.Code != code {
		t.Fatalf("wanted %s; got %v", code, e)
	}
	return f
}

func TestChangePreconditionsAndAtomicity(t *testing.T) {
	s := seededState(t)
	c := changedLink(t, s, pppID, "7", map[string]any{"name": "renamed"})
	p, e := prepareChanges(&s, c, "8", fixedTime)
	if e != nil {
		t.Fatal(e)
	}
	if p.State.Versions[objectKey{"links", pppID}].Version != "8" {
		t.Fatal("edit did not advance version")
	}
	stale := changedLink(t, p.State, pppID, "7", map[string]any{"name": "stale"})
	_, e = prepareChanges(&p.State, stale, "9", fixedTime)
	requireFault(t, e, "PRECONDITION_FAILED")
	back := changedLink(t, p.State, pppID, "8", map[string]any{"name": "wan-ppp"})
	p2, e := prepareChanges(&p.State, back, "9", fixedTime)
	if e != nil {
		t.Fatal(e)
	}
	if p2.State.Versions[objectKey{"links", pppID}].Version != "9" {
		t.Fatal("A-B-A revived old token")
	}
	s = seededState(t)
	v := Version("7")
	c, e = ObjectChange("delete", "links", secondPPP, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	_, e = prepareChanges(&s, c, "8", fixedTime)
	requireFault(t, e, "PRECONDITION_REQUIRED")
	c, _ = ObjectChange("delete", "links", "lnk_00000000-0000-4000-8000-999999999999", &v, nil)
	_, e = prepareChanges(&s, c, "8", fixedTime)
	requireFault(t, e, "NOT_FOUND")
	c, _ = ObjectChange("delete", "links", secondPPP, &v, nil)
	p, e = prepareChanges(&s, c, "8", fixedTime)
	if e != nil {
		t.Fatal(e)
	}
	_, e = prepareChanges(&p.State, c, "9", fixedTime)
	f := requireFault(t, e, "PRECONDITION_FAILED")
	if f.Current == nil || !f.Current.Deleted {
		t.Fatal("missing deleted marker")
	}
	s = seededState(t)
	c = changedLink(t, s, pppID, "7", map[string]any{"name": "second-ppp"})
	_, e = prepareChanges(&s, c, "8", fixedTime)
	f = requireFault(t, e, "VALIDATION_FAILED")
	if len(f.Details) == 0 || f.Details[0].Path != "/name" {
		t.Fatalf("wrong object pointer: %+v", f.Details)
	}
}

func TestNamedSecretSharing(t *testing.T) {
	s := seededState(t)
	s.Config.Links[len(s.Config.Links)-1].Name = "independent-rename"
	s.Versions[objectKey{"links", secondPPP}] = objectVersion{Version: "8"}
	s.Version = "8"
	c := changedLink(t, s, pppID, "7", map[string]any{"password": map[string]any{"secret": "WAN_PASSWORD", "set": "TEST_ONLY_NEW_VALUE", "expectedVersion": "7"}})
	p, e := prepareChanges(&s, c, "9", fixedTime)
	if e != nil {
		t.Fatal(e)
	}
	if p.State.Secrets.Scopes["core"]["WAN_PASSWORD"].Value != "TEST_ONLY_NEW_VALUE" || p.State.Versions[objectKey{"links", pppID}].Version != "9" || p.State.Versions[objectKey{"links", secondPPP}].Version != "9" {
		t.Fatal("shared value and all referrers did not version together")
	}
	var name string
	for _, l := range p.State.Config.Links {
		if l.ID == secondPPP {
			name = l.Name
		}
	}
	if name != "independent-rename" {
		t.Fatal("overwrote unrelated public edit")
	}
	c = changedLink(t, p.State, pppID, "9", map[string]any{"password": map[string]any{"secret": "WAN_PASSWORD", "set": "lost", "expectedVersion": "7"}})
	_, e = prepareChanges(&p.State, c, "10", fixedTime)
	requireFault(t, e, "PRECONDITION_FAILED")
	for _, expected := range []string{"0", "7"} {
		t.Run("absent "+expected, func(t *testing.T) {
			s := seededState(t)
			c := changedLink(t, s, pppID, "7", map[string]any{"password": map[string]any{"secret": "NEW_PASSWORD", "set": "TEST_NEW", "expectedVersion": expected}})
			p, e := prepareChanges(&s, c, "8", fixedTime)
			if expected == "0" {
				if e != nil || p.State.Secrets.Scopes["core"]["NEW_PASSWORD"].Version != "8" {
					t.Fatalf("new name: %v", e)
				}
			} else {
				f := requireFault(t, e, "PRECONDITION_FAILED")
				if f.Current.Version != "0" {
					t.Fatal("absence version is not zero")
				}
			}
		})
	}
	s = seededState(t)
	c = changedLink(t, s, pppID, "7", map[string]any{"password": map[string]any{"secret": "WAN_PASSWORD", "set": "TEST_ONLY_OLD_VALUE", "expectedVersion": "7"}})
	p, e = prepareChanges(&s, c, "8", fixedTime)
	if e != nil || !p.Noop || p.State.Version != "7" {
		t.Fatalf("identical value created history: %v", e)
	}
	v := Version("7")
	c, _ = ObjectChange("delete", "links", secondPPP, &v, nil)
	p, e = prepareChanges(&s, c, "8", fixedTime)
	if e != nil || p.State.Secrets.Scopes["core"]["WAN_PASSWORD"].Value != "TEST_ONLY_OLD_VALUE" {
		t.Fatalf("removed shared named value: %v", e)
	}
}

func TestBatchLocalReferences(t *testing.T) {
	raw := []byte(`{"operations":[{"op":"create","collection":"links","localId":"uplink","value":{"name":"@uplink","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"52:54:00:00:00:01"}},{"op":"create","collection":"zones","localId":"lan","value":{"name":"lan"}},{"op":"create","collection":"segments","localId":"seg","value":{"name":"lan","link":"@uplink","zone":"@lan","addressing":{"ipv4":{"mode":"static","addresses":["192.0.2.7/24"]},"ipv6":{"mode":"none"}}}}]}`)
	c, e := DecodeChanges(raw)
	if e != nil {
		t.Fatal(e)
	}
	s := initialState()
	p, e := prepareChanges(&s, c, "1", fixedTime)
	if e != nil {
		t.Fatal(e)
	}
	if p.State.Config.Links[0].Name != "@uplink" || p.State.Config.Segments[0].Link != p.Created["uplink"] || p.State.Config.Segments[0].Zone != p.Created["lan"] {
		t.Fatal("labels did not resolve exclusively in reference fields")
	}
	s = initialState()
	c, _ = DecodeChanges(bytes.ReplaceAll(raw, []byte(`"zone":"@lan"`), []byte(`"zone":"@missing"`)))
	_, e = prepareChanges(&s, c, "1", fixedTime)
	requireFault(t, e, "VALIDATION_FAILED")
	s = seededState(t)
	v := Version("7")
	c, _ = ObjectChange("delete", "zones", s.Config.Zones[0].ID, &v, nil)
	_, e = prepareChanges(&s, c, "8", fixedTime)
	requireFault(t, e, "VALIDATION_FAILED")
}

func TestSecretViewsAndErrors(t *testing.T) {
	s := seededState(t)
	view, e := publicSnapshot(s)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(view)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(raw, []byte("TEST_ONLY_OLD_VALUE")) || !bytes.Contains(raw, []byte(`"secret":"WAN_PASSWORD"`)) {
		t.Fatal("view leaked value or lost named reference")
	}
	for _, pw := range []map[string]any{{"secret": "other/SCOPE"}, {"secret": "WAN_PASSWORD", "isSet": true}, {"secret": "WAN_PASSWORD", "set": "TEST_ONLY_DO_NOT_LOG"}, {"secret": "WAN_PASSWORD", "set": "TEST_ONLY_DO_NOT_LOG", "expectedVersion": "*"}, {"secret": "TEST_ONLY_DO_NOT_LOG-name", "set": "TEST_ONLY_DO_NOT_LOG", "expectedVersion": "0"}} {
		s := seededState(t)
		c := changedLink(t, s, pppID, "7", map[string]any{"password": pw})
		var logs bytes.Buffer
		old := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		_, e := prepareChanges(&s, c, "8", fixedTime)
		slog.SetDefault(old)
		var f *Fault
		if !errors.As(e, &f) {
			t.Fatalf("wanted fault for bad secret command; got %v", e)
		}
		wire, e := json.Marshal(f)
		if e != nil {
			t.Fatal(e)
		}
		if strings.Contains(string(wire)+logs.String(), "TEST_ONLY_DO_NOT_LOG") {
			t.Fatal("diagnostic disclosed submitted secret")
		}
	}
}

func batchChanges(t *testing.T, parts ...Changes) Changes {
	t.Helper()
	var ops []Operation
	for _, p := range parts {
		ops = append(ops, p.Operations...)
	}
	raw, e := json.Marshal(Changes{Operations: ops})
	if e != nil {
		t.Fatal(e)
	}
	c, e := DecodeChanges(raw)
	if e != nil {
		t.Fatal(e)
	}
	return c
}

func TestSecretFaultRebasesToSettingOperation(t *testing.T) {
	s := seededState(t)
	keep := changedLink(t, s, secondPPP, "7", map[string]any{})
	bad := changedLink(t, s, pppID, "7", map[string]any{"password": map[string]any{"secret": "WAN_PASSWORD", "set": "TEST_ONLY_BAD\u0000VALUE", "expectedVersion": "7"}})
	_, e := prepareChanges(&s, batchChanges(t, keep, bad), "8", fixedTime)
	f := requireFault(t, e, "VALIDATION_FAILED")
	if len(f.Details) != 1 || f.Details[0].Path != "/operations/1/value/password" {
		t.Fatalf("secret fault not rebased to setting operation: %+v", f.Details)
	}
}

func TestSecretDocumentLimitIsRequestTooLarge(t *testing.T) {
	s := seededState(t)
	value := strings.Repeat("A", 4096)
	stamp := fixedTime.Add(-time.Hour).Format(time.RFC3339Nano)
	for i := range 990 {
		s.Secrets.Scopes["core"][fmt.Sprintf("BULK_%04d", i)] = secretEntry{Kind: "password", Value: value, UpdatedAt: stamp, Version: "7"}
	}
	for i := 990; ; i++ {
		raw, err := json.Marshal(s.Secrets)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) >= documentLimit-3000 {
			break
		}
		n := min(4096, documentLimit-len(raw)-2000)
		s.Secrets.Scopes["core"][fmt.Sprintf("BULK_%04d", i)] = secretEntry{Kind: "password", Value: value[:n], UpdatedAt: stamp, Version: "7"}
	}
	if err := validateSecrets(s.Secrets, "7"); err != nil {
		t.Fatalf("invalid starting secret store: %v", err)
	}
	c := changedLink(t, s, pppID, "7", map[string]any{"password": map[string]any{"secret": "WAN_PASSWORD", "set": value, "expectedVersion": "7"}})
	_, e := prepareChanges(&s, c, "8", fixedTime)
	requireFault(t, e, "REQUEST_TOO_LARGE")
}

func TestObjectChangeStrictnessAndPointers(t *testing.T) {
	v := Version("7")
	for _, raw := range []string{`{"password":{"secret":"WAN_PASSWORD","set":"\ud800","expectedVersion":"7"}}`, `{"name":"x","name":"y"}`} {
		if _, e := ObjectChange("replace", "links", pppID, &v, []byte(raw)); e == nil {
			t.Fatal("single-object strict boundary bypassed")
		}
	}
	s := seededState(t)
	c := changedLink(t, s, pppID, "7", map[string]any{"name": "second-ppp"})
	raw, _ := json.Marshal(c)
	batch, e := DecodeChanges(raw)
	if e != nil {
		t.Fatal(e)
	}
	_, e = prepareChanges(&s, batch, "8", fixedTime)
	f := requireFault(t, e, "VALIDATION_FAILED")
	if len(f.Details) == 0 || f.Details[0].Path != "/operations/0/value/name" {
		t.Fatalf("wrong batch pointer: %+v", f.Details)
	}
}

// A batch built from what the operator saw must not merge with a save that landed since.
func TestExpectedSavedVersion(t *testing.T) {
	stale, current := Version("6"), Version("7")
	for name, tc := range map[string]struct {
		expected *Version
		wantCode string
	}{"stale": {&stale, "PRECONDITION_FAILED"}, "current": {&current, ""}, "absent": {nil, ""}} {
		t.Run(name, func(t *testing.T) {
			s := seededState(t)
			c := batchChanges(t, Changes{Operations: []Operation{{Op: "create", Collection: "zones", Value: json.RawMessage(`{"name":"extra"}`)}}})
			c.ExpectedSavedVersion = tc.expected
			_, e := prepareChanges(&s, c, "8", fixedTime)
			if tc.wantCode == "" {
				if e != nil {
					t.Fatal(e)
				}
				return
			}
			if f := requireFault(t, e, tc.wantCode); f.Details == nil || f.Details[0].Path != "/expectedSavedVersion" {
				t.Fatalf("fault = %+v", f)
			}
		})
	}
	raw := []byte(`{"expectedSavedVersion":"7","operations":[{"op":"create","collection":"zones","value":{"name":"x"}}]}`)
	if c, e := DecodeChanges(raw); e != nil || c.ExpectedSavedVersion == nil || *c.ExpectedSavedVersion != "7" {
		t.Fatalf("decode = %+v, %v", c, e)
	}
	s := seededState(t)
	bad, _ := DecodeChanges([]byte(`{"expectedSavedVersion":"07","operations":[{"op":"create","collection":"zones","value":{"name":"x"}}]}`))
	if _, e := prepareChanges(&s, bad, "8", fixedTime); e == nil {
		t.Fatal("a malformed expectedSavedVersion was accepted")
	}
}

// A rebased validation error keeps the catalog key and params the UI renders it with, or, where an object stays
// referenced, says so with its own key.
func TestRebaseValidationKeepsMessageKey(t *testing.T) {
	d, e := decodeMap(t, fixtureMap(t))
	if e != nil {
		t.Fatal(e)
	}
	params := map[string]any{"name": "lan"}
	kept := rebaseValidation(validationError{{Path: "/hostname", Message: "English.", Key: "config.example", Params: params}}, &d, nil, Changes{})
	if len(kept.Details) != 1 || kept.Details[0].Key != "config.example" || !reflect.DeepEqual(kept.Details[0].Params, params) {
		t.Fatalf("kept = %+v", kept.Details)
	}
	replaced := rebaseValidation(validationError{{Path: "/segments/1/name", Message: "English.", Key: "config.example", Params: params}}, &d, nil, Changes{})
	if len(replaced.Details) != 1 || replaced.Details[0].Key != string(changesObjectStillReferenced) || replaced.Details[0].Params["id"] == nil {
		t.Fatalf("replaced = %+v", replaced.Details)
	}
}

// SSH's segments, like the other references of the management settings, may name a segment the same batch creates.
func TestManagementReferencesResolve(t *testing.T) {
	v := map[string]any{"segment": "@lan", "ssh": map[string]any{"segments": []any{"@lan", "seg_1"}}}
	resolveReferences(v, "management", map[string]string{"lan": "seg_2"})
	if got := v["ssh"].(map[string]any)["segments"].([]any); v["segment"] != "seg_2" || got[0] != "seg_2" || got[1] != "seg_1" {
		t.Fatalf("%v", v)
	}
}
