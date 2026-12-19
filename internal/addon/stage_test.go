package addon

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestStagerStageUnstageAndRollbackProtection(t *testing.T) {
	catDir := t.TempDir()
	writeTestAddon(t, catDir, "tailscale", validTailscaleManifest)
	stateDir := t.TempDir()
	cat, err := LoadCatalog(catDir)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := cat.BySlug("tailscale")
	pin, err := PinManifest(stateDir, m)
	if err != nil {
		t.Fatal(err)
	}
	const digest = "ghcr.io/tailscale/tailscale@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	var calls []string
	present := false
	referenced := true
	fixedNow := time.Date(2026, 11, 27, 18, 0, 0, 0, time.UTC)

	stager := Stager{
		StateDir: stateDir,
		Root:     fakeHost(t),
		Now:      func() time.Time { return fixedNow },
		ReferencedImages: func() (map[string]bool, error) {
			if referenced {
				return map[string]bool{StagedKey("tailscale", "root", digest): true}, nil
			}
			return map[string]bool{}, nil
		},
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			switch {
			case len(args) == 2 && args[0] == "pull" && args[1] == digest:
				present = true
				return []byte("pulled\n"), nil
			case len(args) == 5 && args[0] == "image" && args[1] == "inspect" && args[4] == digest:
				if !present {
					return nil, errors.New("missing")
				}
				return []byte("sha256:deadbeef\n"), nil
			case len(args) == 2 && args[0] == "rmi" && args[1] == digest:
				present = false
				return []byte("untagged\n"), nil
			case len(args) == 3 && args[0] == "image" && args[1] == "exists" && args[2] == digest:
				if present {
					return nil, nil
				}
				return nil, errors.New("not found")
			default:
				return nil, errors.New("unexpected command: " + strings.Join(args, " "))
			}
		},
	}

	// A digest naming another add-on's manifest, or none, is rejected.
	if _, err := stager.Stage(t.Context(), "missing", pin); !errors.Is(err, ErrAddonNotFound) {
		t.Fatalf("Stage(missing) err = %v, want ErrAddonNotFound", err)
	}
	if _, err := stager.Stage(t.Context(), "tailscale", strings.Repeat("0", 64)); err == nil {
		t.Fatal("unknown manifest digest staged")
	}
	// Invalid slug rejected.
	if _, err := stager.Stage(t.Context(), "../evil", pin); err == nil {
		t.Fatal("expected invalid slug rejection")
	}

	got, err := stager.Stage(t.Context(), "tailscale", pin)
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if got.Digest != digest || got.ImageID != "sha256:deadbeef" || !got.StagedAt.Equal(fixedNow) {
		t.Fatalf("Stage = %+v", got)
	}

	st, err := ReadStagedState(stateDir)
	if err != nil {
		t.Fatalf("ReadStagedState: %v", err)
	}
	if !slices.Equal(st.Keys(), []string{StagedKey("tailscale", "root", digest)}) {
		t.Fatalf("Keys = %v", st.Keys())
	}

	// Refused while referenced by a retained generation.
	if err := stager.UnstageDigest(t.Context(), "tailscale", "root", digest); !errors.Is(err, ErrImageReferenced) {
		t.Fatalf("Unstage while referenced err = %v, want ErrImageReferenced", err)
	}

	// Allowed once unreferenced.
	referenced = false
	if err := stager.UnstageDigest(t.Context(), "tailscale", "root", digest); err != nil {
		t.Fatalf("Unstage: %v", err)
	}
	st, err = ReadStagedState(stateDir)
	if err != nil {
		t.Fatalf("ReadStagedState after unstage: %v", err)
	}
	if len(st.Keys()) != 0 {
		t.Fatalf("expected empty staged list, got %v", st.Keys())
	}
}
