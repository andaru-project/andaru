//go:build !integration

package generation

import (
	"os"
	"slices"
	"testing"
)

// The uplinks are the live filter's, by the names the kernel gives the cards now. The first script is the renderer's
// own, so a change to how it writes the set fails here.
func TestUplinks(t *testing.T) {
	rendered, err := os.ReadFile("../render/testdata/openvpn.golden")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, filter string
		want         []string
		wantErr      bool
	}{
		{"as rendered", string(uplinkSet.Find(rendered)) + "\n" + script("aa"), []string{"ens18", "ovpn1"}, false},
		{"a renamed card", "# interface eth7 02:00:00:00:00:01\n\tset uplinks { type ifname; elements = { \"eth7\", \"pp1\" }; }\n" + script("aa"), []string{"eth0", "pp1"}, false},
		{"none", "\tset uplinks { type ifname; }\n" + script("aa"), []string{}, false},
		{"a filter without the set", script("aa"), nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBench(t)
			b.live(map[string]string{filterEntry: tc.filter})
			got, err := b.r.Uplinks(t.Context())
			if !slices.Equal(got, tc.want) || (err != nil) != tc.wantErr {
				t.Fatalf("%q, %v; want %q", got, err, tc.want)
			}
		})
	}
	if got, err := newBench(t).r.Uplinks(t.Context()); err == nil {
		t.Fatalf("no live generation names %q", got)
	}
}
