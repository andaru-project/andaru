package aliasfeed

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
)

func TestMembers(t *testing.T) {
	got, err := Members([]string{"10.1.2.3/8", "2001:db8::1", "::ffff:192.0.2.1", "192.0.2.1", "2001:db8::/32"})
	if want := []string{"10.0.0.0/8", "192.0.2.1", "2001:db8::/32", "2001:db8::1"}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %q %v, want %q", got, err, want)
	}
	if v4, v6 := Split(got); !slices.Equal(v4, got[:2]) || !slices.Equal(v6, got[2:]) {
		t.Fatalf("split %q %q", v4, v6)
	}
	if got, err := Members(nil); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("an empty list: %q %v", got, err)
	}
	for _, bad := range []string{"example.com", "", "fe80::1%eth0", "::ffff:192.0.2.0/120", "10.0.0.0/33", "<html>"} {
		if _, err := Members([]string{"192.0.2.1", bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	many := make([]string, MaxMembers+1)
	for i := range many {
		many[i] = fmt.Sprintf("10.%d.%d.1", i/256, i%256)
	}
	if _, err := Members(many); err == nil {
		t.Fatal("more than MaxMembers accepted")
	}
	if _, err := Members(many[:MaxMembers]); err != nil {
		t.Fatal(err)
	}
}

func TestHash(t *testing.T) {
	a := Hash("hostnames", "", []string{"B.example", "a.example"})
	if a != Hash("hostnames", "", []string{"a.example", "b.example"}) || !hashName.MatchString(a) {
		t.Fatalf("names not sorted and lower-cased: %s", a)
	}
	u := Hash("url", "https://x.example/list", nil)
	if u == Hash("url", "https://x.example/other", nil) || u == a || !hashName.MatchString(u) {
		t.Fatalf("hashes collide: %s %s", u, a)
	}
}

func TestLoadMovesAsideWhatDoesNotDecode(t *testing.T) {
	dir := t.TempDir()
	h := Hash("url", "https://x.example/list", nil)
	if s, err := Load(dir, "adr_1", h); err != nil || s.Members != nil {
		t.Fatalf("no state yet: %+v %v", s, err)
	}
	path := Path(dir, "adr_1", h)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"members":[`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := Sources(dir); !slices.Equal(got["adr_1"], []string{h}) {
		t.Fatalf("sources %v", got)
	}
	if _, err := Load(dir, "adr_1", h); err == nil {
		t.Fatal("a corrupt state read")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the corrupt state stayed: %v", err)
	}
	aside, _ := filepath.Glob(path + ".corrupt-*")
	if data, err := os.ReadFile(aside[0]); len(aside) != 1 || err != nil || string(data) != `{"members":[` {
		t.Fatalf("moved aside %v: %q %v", aside, data, err)
	}
	if got := Sources(dir); len(got) != 0 {
		t.Fatalf("a moved file is a source: %v", got)
	}
}

// A state that cannot be moved aside is left in place, and the error says so, not that it moved.
func TestLoadSaysWhenTheStateStays(t *testing.T) {
	dir := t.TempDir()
	h := Hash("url", "https://x.example/list", nil)
	path := Path(dir, "adr_1", h)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{`), 0o600); err != nil {
		t.Fatal(err)
	}
	// A directory that is not empty at each name it may be moved to fails the rename, for root too.
	now := time.Now().Unix()
	for _, at := range []int64{now, now + 1, now + 2} {
		if err := os.MkdirAll(filepath.Join(path+Corrupt+strconv.FormatInt(at, 10), "x"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_, err := Load(dir, "adr_1", h)
	if err == nil || strings.Contains(err.Error(), "moved to") || !strings.Contains(err.Error(), "left in place") {
		t.Fatalf("error %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the state moved: %v", err)
	}
}

// A state file and a result written before messages had keys still read: each plain error is a message's detail.
func TestLegacyPlainErrors(t *testing.T) {
	dir := t.TempDir()
	path := Path(dir, "adr_1", "0123456789abcdef")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := `{"members":[],"lastError":"a.example: no addresses","failures":1,"names":[{"name":"a.example","addresses":[],"error":"no addresses"}]}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Read(dir, "adr_1", "0123456789abcdef")
	if err != nil || s.LastError == nil || s.LastError.Error() != "a.example: no addresses" || s.Names[0].Error == nil || s.Names[0].Error.Error() != "no addresses" {
		t.Fatalf("state %+v %v", s, err)
	}
	var r Result
	if err := json.Unmarshal([]byte(`{"request":"r","hash":"h","ok":false,"error":"status 503","names":{"a.example":{"error":"no such host"}}}`), &r); err != nil ||
		r.Error == nil || r.Error.Key != msg.Detail || r.Error.Error() != "status 503" || r.Names["a.example"].Error.Error() != "no such host" {
		t.Fatalf("result %+v %v", r, err)
	}
}
