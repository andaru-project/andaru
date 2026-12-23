package pfblockerng_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/pfblockerng/pfbtest"
)

func TestClientUnlocks(t *testing.T) {
	core := pfbtest.New(t)
	c := pfblockerng.Client{Socket: core.Socket}
	core.DenyTables = []string{"pfB_Ads_v4"}
	if queued, err := c.SetUnlocks(t.Context(), nil); err != nil || queued || core.Took() != "unlocks []" {
		t.Fatalf("%v %v", queued, err)
	}
	row := pfblockerng.Unlock{Address: "192.0.2.1", Table: "pfB_Ads_v4", Expires: 900}
	core.Queued = true
	if queued, err := c.SetUnlocks(t.Context(), []pfblockerng.Unlock{row}); err != nil || !queued {
		t.Fatalf("%v %v", queued, err)
	}
	if u, err := c.Unlocks(t.Context()); err != nil || !reflect.DeepEqual(u, pfblockerng.Unlocks{Unlocks: []pfblockerng.Unlock{row}, Queued: true, DenyTables: []string{"pfB_Ads_v4"}}) {
		t.Fatalf("%+v %v", u, err)
	}
	core.Called = func(string) { panic(http.ErrAbortHandler) }
	if _, err := c.SetUnlocks(t.Context(), nil); !errors.Is(err, pfblockerng.ErrUncertain) {
		t.Fatalf("Core may have it: %v", err)
	}
	core.Mu.Lock() // the call that broke off did not wait for Core
	core.Called = nil
	core.Mu.Unlock()
	core.Refuse["SetTemporaryIPUnlocks"] = "unavailable" // also when only some of the sets let the address through
	if _, err := c.SetUnlocks(t.Context(), nil); !errors.Is(err, pfblockerng.ErrUncertain) {
		t.Fatalf("Core may have made some of it: %v", err)
	}
	core.Refuse["SetTemporaryIPUnlocks"] = "conflict"
	if _, err := c.SetUnlocks(t.Context(), nil); !errors.Is(err, pfblockerng.Conflict) || errors.Is(err, pfblockerng.ErrUncertain) {
		t.Fatalf("%v", err)
	}
	core.Answer["GetTemporaryIPUnlocks"] = `{}` // taken for none, the next change would end them all
	if u, err := c.Unlocks(t.Context()); err == nil {
		t.Fatalf("%+v", u)
	}
}

func TestClientHolders(t *testing.T) {
	core := pfbtest.New(t)
	c := pfblockerng.Client{Socket: core.Socket}
	core.Resources = map[string]pfbtest.Resource{
		"ip-set/Ads/ipv4":        {Members: "192.0.2.1\n198.51.100.0/24\n"},
		"ip-set/Own/ipv4":        {Members: "192.0.2.1\n", Kept: []string{"Own_custom_v4"}},
		"ip-set/Open/ipv4":       {Members: "203.0.113.9\n", Unlocked: []string{"192.0.2.1"}},
		"ip-set/Six_v4/ipv6":     {Members: "2001:db8::/48\n"},
		"ip-aggregate/deny/ipv4": {Members: "192.0.2.0/31\n", Kept: []string{"Own_custom_v4"}},
	}
	tables := []string{"pfB_Ads_v4", "pfB_Own_v4", "pfB_Open_v4", "pfB_Six_v4_v6", "pfB_Deny_Aggregated_v4", "pfB_NeverMade_v4", "crowdsec_v4", "pfB_x"}
	for i := range 20 { // more than Core describes at once
		tables = append(tables, fmt.Sprintf("pfB_L%d_v4", i))
	}
	tables = append(tables, "pfB_Last_v4")
	core.Resources["ip-set/Last/ipv4"] = pfbtest.Resource{Members: "192.0.2.1\n"}
	for address, want := range map[string][]pfblockerng.Holder{
		"192.0.2.1":      {{Table: "pfB_Ads_v4"}, {Table: "pfB_Own_v4", Own: true}, {Table: "pfB_Open_v4"}, {Table: "pfB_Deny_Aggregated_v4"}, {Table: "pfB_Last_v4"}},
		"198.51.100.200": {{Table: "pfB_Ads_v4"}},
		"192.0.2.2":      nil,
		"2001:db8::1":    {{Table: "pfB_Six_v4_v6"}},
	} {
		if got, err := c.Holders(t.Context(), tables, netip.MustParseAddr(address)); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v %v", address, got, err)
		}
	}
	one := netip.MustParseAddr("192.0.2.9")
	for name, set := range map[string]func(){
		"a body that is gone":    func() { core.Refuse["GetResourceBody"] = "not_found" },
		"a line of no address":   func() { core.Answer["GetResourceBody"] = "hunter2\n" },
		"a body that breaks off": func() { core.Resources["ip-set/Ads/ipv4"] = pfbtest.Resource{Members: "192.0.2.1\n", Breaks: true} },
		"a set that is left out": func() { core.Answer["GetResources"] = `{"resources":{}}` },
		"a set that fails": func() {
			core.Answer["GetResources"] = `{"resources":{"ip-set/Ads/ipv4":{"error":{"code":"internal"}}}}`
		},
	} {
		set()
		if got, err := c.Holders(t.Context(), []string{"pfB_Ads_v4"}, one); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %+v %v", name, got, err)
		}
		clear(core.Refuse)
		clear(core.Answer)
	}
}
