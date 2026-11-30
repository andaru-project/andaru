package addon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeHost is a root holding /etc/passwd, /etc/subuid and /etc/subgid with one regular user, whose range useradd
// gave, and add-on state directories that tests may create and remove.
func fakeHost(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"/etc", "/var/lib", "/run"} {
		if err := os.MkdirAll(root+dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{
		"passwd": "root:x:0:0:root:/root:/bin/bash\ncore:x:1000:1000::/var/home/core:/bin/bash\n",
		"subuid": "core:524288:65536\n",
		"subgid": "core:524288:65536\n",
	} {
		if err := os.WriteFile(root+"/etc/"+name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := chown
	chown = func(string, int, int) error { return nil }
	t.Cleanup(func() { chown = old })
	return root
}

// shadowTools runs useradd, usermod and userdel against root's files, as the real tools would, and records each call.
func shadowTools(root string, calls *[]string) CommandRunner {
	next := 900
	return func(_ context.Context, name string, args ...string) ([]byte, error) {
		*calls = append(*calls, name+" "+strings.Join(args, " "))
		user := args[len(args)-1]
		edit := func(file string, fn func(string) string) {
			data, _ := os.ReadFile(root + "/etc/" + file)
			_ = os.WriteFile(root+"/etc/"+file, []byte(fn(string(data))), 0o644)
		}
		drop := func(data string) string {
			var keep []string
			for line := range strings.SplitSeq(strings.TrimSpace(data), "\n") {
				if !strings.HasPrefix(line, user+":") {
					keep = append(keep, line)
				}
			}
			return strings.Join(keep, "\n") + "\n"
		}
		switch name {
		case useraddPath:
			next++
			edit("passwd", func(d string) string {
				return d + fmt.Sprintf("%s:x:%d:%d::%s:/usr/sbin/nologin\n", user, next, next, args[4])
			})
		case usermodPath:
			for i := 0; i+1 < len(args); i += 2 {
				start, _, _ := strings.Cut(args[i+1], "-")
				f := map[string]string{"--add-subuids": "subuid", "--add-subgids": "subgid"}[args[i]]
				edit(f, func(d string) string { return d + user + ":" + start + ":65536\n" })
			}
		case userdelPath:
			for _, f := range []string{"passwd", "subuid", "subgid"} {
				edit(f, drop)
			}
		default:
			return nil, errors.New("unexpected command " + name)
		}
		return nil, nil
	}
}

func TestFreeSubIDs(t *testing.T) {
	for _, tc := range []struct {
		files []string
		want  int
	}{
		{[]string{"core:524288:65536\n"}, 1_000_000},
		{[]string{"a:1000000:65536\n", "a:1000000:65536\n"}, 1_065_536},
		// A range anyone holds in either file is taken, however it lines up.
		{[]string{"a:1000000:65536\n", "x:1065535:2\n"}, 1_131_072},
		{[]string{"", "big:900000:300000\n"}, 1_262_144},
		{[]string{"junk\nb:1065536:65536\n"}, 1_000_000},
	} {
		var files [][]byte
		for _, f := range tc.files {
			files = append(files, []byte(f))
		}
		if got := freeSubIDs(files...); got != tc.want {
			t.Errorf("freeSubIDs(%q) = %d, want %d", tc.files, got, tc.want)
		}
	}
}

func TestEnsureUserGivesEachAddonItsOwnRange(t *testing.T) {
	root := fakeHost(t)
	var calls []string
	run := shadowTools(root, &calls)
	users := map[string]User{}
	for _, slug := range []string{"haproxy", "dns", "haproxy"} {
		u, err := EnsureUser(t.Context(), run, root, slug)
		if err != nil {
			t.Fatalf("EnsureUser(%s): %v", slug, err)
		}
		if prev, seen := users[slug]; seen && prev != u {
			t.Fatalf("EnsureUser(%s) again = %+v, want %+v", slug, u, prev)
		}
		users[slug] = u
		if info, err := os.Stat(root + Home(slug)); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("home of %s: %v %v", slug, info, err)
		}
	}
	if info, err := os.Stat(root + StateRoot); err != nil || info.Mode().Perm() != 0o711 {
		t.Fatalf("state root: %v %v", info, err)
	}
	if len(calls) != 4 {
		t.Fatalf("calls = %q, want useradd and usermod once per add-on", calls)
	}
	if want := useraddPath + " --system --user-group --home-dir /var/lib/andaru-addons/haproxy --no-create-home --shell /usr/sbin/nologin andaru-addon-haproxy"; calls[0] != want {
		t.Fatalf("useradd = %q, want %q", calls[0], want)
	}
	h, d := users["haproxy"], users["dns"]
	if h.SubUID != 1_000_000 || h.SubGID != h.SubUID || d.SubUID != 1_065_536 || d.SubGID != d.SubUID {
		t.Fatalf("ranges: haproxy %+v, dns %+v", h, d)
	}
	if h.UID == d.UID || h.UID >= subIDBase {
		t.Fatalf("UIDs: haproxy %d, dns %d", h.UID, d.UID)
	}
	slugs, err := Users(root)
	if err != nil || !slices.Equal(slugs, []string{"haproxy", "dns"}) {
		t.Fatalf("Users = %v, %v", slugs, err)
	}

	// Removing one frees its range for the next add-on, without touching the other.
	if err := RemoveState(t.Context(), run, root, "haproxy"); err != nil {
		t.Fatalf("RemoveState: %v", err)
	}
	if _, err := os.Stat(root + Home("haproxy")); !os.IsNotExist(err) {
		t.Fatalf("home left behind: %v", err)
	}
	if _, ok, _ := LookupUser(root, "haproxy"); ok {
		t.Fatal("user left behind")
	}
	if u, err := EnsureUser(t.Context(), run, root, "web"); err != nil || u.SubUID != 1_000_000 {
		t.Fatalf("EnsureUser(web) = %+v, %v", u, err)
	}
	if u, ok, err := LookupUser(root, "dns"); err != nil || !ok || u != d {
		t.Fatalf("dns after removals = %+v %v %v", u, ok, err)
	}
}

func TestLookupUserNeedsBothRanges(t *testing.T) {
	root := fakeHost(t)
	if err := os.WriteFile(root+"/etc/passwd", []byte("andaru-addon-x:x:901:901::/var/lib/andaru-addons/x:/usr/sbin/nologin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root+"/etc/subuid", []byte("andaru-addon-x:1000000:65536\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LookupUser(root, "x"); err == nil || !strings.Contains(err.Error(), "/etc/subgid") {
		t.Fatalf("LookupUser without subgid: %v", err)
	}
	if _, ok, err := LookupUser(root, "y"); ok || err != nil {
		t.Fatalf("LookupUser(missing) = %v, %v", ok, err)
	}
}

func TestStageRootlessIntoTheAddonUsersStorage(t *testing.T) {
	catDir := t.TempDir()
	writeTestAddon(t, catDir, "tailscale", rootlessManifest())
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
	root := fakeHost(t)
	var calls, podman []string
	shadow := shadowTools(root, &calls)
	present := false
	stager := Stager{
		StateDir: stateDir,
		Root:     root,
		Now:      func() time.Time { return time.Unix(0, 0) },
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name != runuser {
				return shadow(ctx, name, args...)
			}
			podman = append(podman, strings.Join(args, " "))
			switch args[len(args)-2] {
			case "pull":
				present = true
			case "rmi":
				present = false
			case "exists":
				if !present {
					return nil, errImageAbsent
				}
			}
			if args[len(args)-3] == "--format" {
				return []byte("sha256:beef\n"), nil
			}
			return nil, nil
		},
	}
	got, err := stager.Stage(t.Context(), "tailscale", pin)
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if got.User != "andaru-addon-tailscale" || got.Slug != "tailscale" || got.ImageID != "sha256:beef" {
		t.Fatalf("Stage = %+v", got)
	}
	prefix := "-u andaru-addon-tailscale -- /usr/bin/env -i HOME=/var/lib/andaru-addons/tailscale XDG_RUNTIME_DIR=/run/andaru-addon-tailscale PATH=/usr/bin:/usr/sbin /usr/bin/podman --cgroup-manager=cgroupfs "
	image := m.Runtime.Image
	if want := []string{prefix + "pull " + image, prefix + "image inspect --format {{.Id}} " + image, prefix + "image exists " + image}; !slices.Equal(podman, want) {
		t.Fatalf("podman = %q\nwant %q", podman, want)
	}
	if info, err := os.Stat(root + RuntimeDir("tailscale")); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("runtime directory: %v %v", info, err)
	}
	st, _ := ReadStagedState(stateDir)
	if st.Images[StagedKey("tailscale", "user", image)].User != "andaru-addon-tailscale" {
		t.Fatalf("index = %+v", st.Images)
	}

	// The add-on's last image goes, and its user and state with it.
	if err := os.MkdirAll(root+Home("tailscale")+"/state", 0o700); err != nil {
		t.Fatal(err)
	}
	staged := len(podman)
	if err := stager.UnstageDigest(t.Context(), "tailscale", "user", image); err != nil {
		t.Fatalf("UnstageDigest: %v", err)
	}
	// Podman as the user would leave a pause process that keeps userdel from removing it; the home takes the image.
	if len(podman) != staged {
		t.Fatalf("podman ran as the user before its removal: %q", podman[staged:])
	}
	if !slices.Contains(calls, userdelPath+" andaru-addon-tailscale") {
		t.Fatalf("calls = %q, want userdel", calls)
	}
	if _, err := os.Stat(root + Home("tailscale")); !os.IsNotExist(err) {
		t.Fatalf("state left behind: %v", err)
	}
}

func TestUnstageKeepsTheUserWhileAnotherImageIsStaged(t *testing.T) {
	root := fakeHost(t)
	stateDir := t.TempDir()
	var calls []string
	shadow := shadowTools(root, &calls)
	if _, err := EnsureUser(t.Context(), shadow, root, "web"); err != nil {
		t.Fatal(err)
	}
	const a, b = "ghcr.io/x/web@sha256:" + "aa", "ghcr.io/x/web@sha256:" + "bb"
	img := func(d string) string { return d + strings.Repeat("0", 64-2) }
	st := StagedState{Images: map[string]StagedImage{}}
	for _, d := range []string{img(a), img(b)} {
		st.Images[StagedKey("web", "user", d)] = StagedImage{Digest: d, Slug: "web", User: "andaru-addon-web"}
	}
	if err := writeStagedState(stateDir, st); err != nil {
		t.Fatal(err)
	}
	stager := Stager{StateDir: stateDir, Root: root, Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == runuser {
			return nil, nil
		}
		return shadow(ctx, name, args...)
	}}
	if err := stager.UnstageDigest(t.Context(), "web", "user", img(a)); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := LookupUser(root, "web"); !ok || slices.Contains(calls, userdelPath+" andaru-addon-web") {
		t.Fatalf("user removed while %s is staged: %q", img(b), calls)
	}
}

func TestEnsureUserRepairsAUserWithoutItsRanges(t *testing.T) {
	root := fakeHost(t)
	var calls []string
	run := shadowTools(root, &calls)
	// useradd ran, usermod did not.
	if _, err := run(t.Context(), useraddPath, "--system", "--user-group", "--home-dir", Home("web"), "--no-create-home", "--shell", "/usr/sbin/nologin", "andaru-addon-web"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := LookupUser(root, "web"); !ok || err == nil {
		t.Fatalf("LookupUser without ranges = %v, %v", ok, err)
	}
	calls = nil
	u, err := EnsureUser(t.Context(), run, root, "web")
	if err != nil || u.SubUID != subIDBase {
		t.Fatalf("EnsureUser = %+v, %v", u, err)
	}
	if len(calls) != 1 || !strings.HasPrefix(calls[0], usermodPath) {
		t.Fatalf("calls = %q, want usermod only", calls)
	}
}

func TestUnstageRetriesRemovingTheAddonsState(t *testing.T) {
	root := fakeHost(t)
	stateDir := t.TempDir()
	var calls []string
	shadow := shadowTools(root, &calls)
	if _, err := EnsureUser(t.Context(), shadow, root, "web"); err != nil {
		t.Fatal(err)
	}
	img := "ghcr.io/x/web@sha256:" + strings.Repeat("0", 64)
	if err := writeStagedState(stateDir, StagedState{Images: map[string]StagedImage{StagedKey("web", "user", img): {Digest: img, Slug: "web", User: "andaru-addon-web"}}}); err != nil {
		t.Fatal(err)
	}
	userdelFails := true
	present := true
	stager := Stager{StateDir: stateDir, Root: root, Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case runuser:
			// The service removed its runtime directory when it stopped; unstaging gives it back first.
			if _, err := os.Stat(root + RuntimeDir("web")); err != nil {
				return nil, err
			}
			if args[len(args)-2] == "rmi" {
				if !present {
					return nil, errors.New("image not known")
				}
				present = false
			}
			if args[len(args)-2] == "exists" && !present {
				return nil, errImageAbsent
			}
			return nil, nil
		case userdelPath:
			if userdelFails {
				return nil, errors.New("user is currently used by process 1")
			}
		}
		return shadow(ctx, name, args...)
	}}
	if err := stager.UnstageDigest(t.Context(), "web", "user", img); err == nil {
		t.Fatal("unstage hid the failed user removal")
	}
	if st, _ := ReadStagedState(stateDir); len(st.Images) != 1 {
		t.Fatalf("index forgot the image before the add-on's state went: %+v", st.Images)
	}
	userdelFails = false
	if err := stager.UnstageDigest(t.Context(), "web", "user", img); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if _, ok, _ := LookupUser(root, "web"); ok {
		t.Fatal("user left behind")
	}
	for _, dir := range []string{Home("web"), RuntimeDir("web")} {
		if _, err := os.Stat(root + dir); !os.IsNotExist(err) {
			t.Fatalf("%s left behind: %v", dir, err)
		}
	}
	if st, _ := ReadStagedState(stateDir); len(st.Images) != 0 {
		t.Fatalf("index = %+v", st.Images)
	}
}

func TestRemoveAllManagedImagesLeavesUsersImagesToTheirHomes(t *testing.T) {
	stateDir := t.TempDir()
	rootImg, userImg := "ghcr.io/x/a@sha256:"+strings.Repeat("1", 64), "ghcr.io/x/b@sha256:"+strings.Repeat("2", 64)
	if err := writeStagedState(stateDir, StagedState{Images: map[string]StagedImage{
		StagedKey("a", "root", rootImg): {Digest: rootImg, Slug: "a"},
		StagedKey("b", "user", userImg): {Digest: userImg, Slug: "b", User: "andaru-addon-b"},
	}}); err != nil {
		t.Fatal(err)
	}
	var calls []string
	err := RemoveAllManagedImages(t.Context(), stateDir, func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	})
	if err != nil || !slices.Equal(calls, []string{podmanBinary + " rmi -f " + rootImg}) {
		t.Fatalf("calls = %q, %v", calls, err)
	}
}

func TestEnsureUserAddsOnlyTheMissingGIDs(t *testing.T) {
	root := fakeHost(t)
	var calls []string
	run := shadowTools(root, &calls)
	if _, err := run(t.Context(), useraddPath, "--system", "--user-group", "--home-dir", Home("web"), "--no-create-home", "--shell", "/usr/sbin/nologin", "andaru-addon-web"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root+"/etc/subuid", []byte("core:524288:65536\nandaru-addon-web:1065536:65536\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	calls = nil
	u, err := EnsureUser(t.Context(), run, root, "web")
	if err != nil || u.SubUID != 1065536 || u.SubGID != 1065536 {
		t.Fatalf("EnsureUser = %+v, %v", u, err)
	}
	if want := usermodPath + " --add-subgids 1065536-1131071 andaru-addon-web"; len(calls) != 1 || calls[0] != want {
		t.Fatalf("calls = %q, want %q", calls, want)
	}
}

func TestUnstageWithoutTheUserForgetsTheImage(t *testing.T) {
	root := fakeHost(t)
	stateDir := t.TempDir()
	a, b := "ghcr.io/x/web@sha256:"+strings.Repeat("a", 64), "ghcr.io/x/web@sha256:"+strings.Repeat("b", 64)
	if err := writeStagedState(stateDir, StagedState{Images: map[string]StagedImage{
		StagedKey("web", "user", a): {Digest: a, Slug: "web", User: "andaru-addon-web"}, StagedKey("web", "user", b): {Digest: b, Slug: "web", User: "andaru-addon-web"},
	}}); err != nil {
		t.Fatal(err)
	}
	var calls []string
	stager := Stager{StateDir: stateDir, Root: root, Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name)
		return nil, errors.New("unexpected")
	}}
	if err := stager.UnstageDigest(t.Context(), "web", "user", a); err != nil || len(calls) != 0 {
		t.Fatalf("unstage = %v, calls %q", err, calls)
	}
	if st, _ := ReadStagedState(stateDir); len(st.Images) != 1 {
		t.Fatalf("index = %+v", st.Images)
	}
}

// Add-ons share nothing: two that use the same image each stage, keep and drop their own copy, in their own storage.
func TestTwoAddonsStageKeepAndDropOneDigestIndependently(t *testing.T) {
	catDir := t.TempDir()
	stateDir := t.TempDir()
	root := fakeHost(t)
	pins := map[string]string{}
	var image string
	for _, slug := range []string{"pga", "pgb"} {
		writeTestAddon(t, catDir, slug, strings.NewReplacer(`"slug": "tailscale"`, `"slug": "`+slug+`"`, `"id": "org.andaru.tailscale"`, `"id": "org.andaru.`+slug+`"`, "addon.tailscale", "addon."+slug, `"tailscale0"`, `"`+slug+`0"`).Replace(rootlessManifest()))
	}
	cat, err := LoadCatalog(catDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, slug := range []string{"pga", "pgb"} {
		m, _ := cat.BySlug(slug)
		image = m.Runtime.Image
		if pins[slug], err = PinManifest(stateDir, m); err != nil {
			t.Fatal(err)
		}
	}
	var calls []string
	shadow := shadowTools(root, &calls)
	present := map[string]bool{} // by user
	var podman []string
	stager := Stager{StateDir: stateDir, Root: root, Now: func() time.Time { return time.Unix(0, 0) },
		ReferencedImages: func() (map[string]bool, error) { return nil, nil },
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name != runuser {
				return shadow(ctx, name, args...)
			}
			user := args[1]
			podman = append(podman, user+" "+args[len(args)-2])
			switch args[len(args)-2] {
			case "pull":
				present[user] = true
			case "rmi":
				present[user] = false
			case "exists":
				if !present[user] {
					return nil, errImageAbsent
				}
			}
			if args[len(args)-3] == "--format" {
				return []byte("sha256:beef\n"), nil
			}
			return nil, nil
		}}
	for _, slug := range []string{"pga", "pgb"} {
		if got, err := stager.Stage(t.Context(), slug, pins[slug]); err != nil || got.User != UserName(slug) {
			t.Fatalf("Stage(%s) = %+v, %v", slug, got, err)
		}
	}
	st, _ := ReadStagedState(stateDir)
	if !st.Has("pga", "user", image) || !st.Has("pgb", "user", image) || len(st.Images) != 2 {
		t.Fatalf("index = %+v", st.Images)
	}
	// Dropping pga's copy leaves pgb's copy, user and state alone.
	podman = nil
	if err := stager.UnstageDigest(t.Context(), "pga", "user", image); err != nil {
		t.Fatalf("UnstageDigest(pga): %v", err)
	}
	st, _ = ReadStagedState(stateDir)
	if st.Has("pga", "user", image) || !st.Has("pgb", "user", image) {
		t.Fatalf("index after dropping pga = %+v", st.Images)
	}
	if _, ok, _ := LookupUser(root, "pga"); ok {
		t.Fatal("pga's user kept")
	}
	if _, ok, _ := LookupUser(root, "pgb"); !ok {
		t.Fatal("pgb's user removed")
	}
	if _, err := os.Stat(root + Home("pgb")); err != nil {
		t.Fatalf("pgb's state: %v", err)
	}
	if slices.ContainsFunc(podman, func(c string) bool { return strings.HasPrefix(c, UserName("pgb")) }) {
		t.Fatalf("touched pgb's storage: %q", podman)
	}
	// A retained generation that runs pgb keeps pgb's copy, whatever happens to pga's.
	stager.ReferencedImages = func() (map[string]bool, error) { return map[string]bool{StagedKey("pgb", "user", image): true}, nil }
	if err := stager.UnstageDigest(t.Context(), "pgb", "user", image); !errors.Is(err, ErrImageReferenced) {
		t.Fatalf("UnstageDigest(pgb) while referenced = %v", err)
	}
}

// Two add-ons with system access share root's storage: dropping one's copy leaves the image for the other.
func TestUnstageKeepsRootsImageAnotherAddonStillHas(t *testing.T) {
	stateDir := t.TempDir()
	img := "ghcr.io/x/net@sha256:" + strings.Repeat("3", 64)
	if err := writeStagedState(stateDir, StagedState{Images: map[string]StagedImage{
		StagedKey("a", "root", img): {Digest: img, Slug: "a"},
		StagedKey("b", "root", img): {Digest: img, Slug: "b"},
	}}); err != nil {
		t.Fatal(err)
	}
	var calls []string
	stager := Stager{StateDir: stateDir, Root: fakeHost(t), Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	}}
	if err := stager.UnstageDigest(t.Context(), "a", "root", img); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(calls, func(c string) bool { return strings.Contains(c, "rmi") }) {
		t.Fatalf("removed root's image b still uses: %q", calls)
	}
	if st, _ := ReadStagedState(stateDir); !st.Has("b", "root", img) || st.Has("a", "root", img) {
		t.Fatalf("index = %+v", st.Images)
	}
}

func TestRemoveStateKeepsStateWhenAccountsAreUnreadable(t *testing.T) {
	root := fakeHost(t)
	if err := os.MkdirAll(root+Home("web")+"/data", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(root + "/etc/passwd"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root+"/etc/passwd", 0o700); err != nil { // unreadable as a file
		t.Fatal(err)
	}
	if err := RemoveState(t.Context(), nil, root, "web"); err == nil {
		t.Fatal("removed state without knowing whether the add-on has a user")
	}
	if _, err := os.Stat(root + Home("web") + "/data"); err != nil {
		t.Fatalf("state removed: %v", err)
	}
}

// An add-on that drops system access but keeps its digest stages it again, into its user's storage.
func TestStageMovesAnAddonsOwnDigestToItsUser(t *testing.T) {
	catDir := t.TempDir()
	writeTestAddon(t, catDir, "tailscale", rootlessManifest())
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
	if err := writeStagedState(stateDir, StagedState{Images: map[string]StagedImage{StagedKey("tailscale", "root", m.Runtime.Image): {Digest: m.Runtime.Image, Slug: "tailscale"}}}); err != nil {
		t.Fatal(err)
	}
	root := fakeHost(t)
	var calls []string
	shadow := shadowTools(root, &calls)
	stager := Stager{StateDir: stateDir, Root: root, Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == runuser {
			if args[len(args)-3] == "--format" {
				return []byte("sha256:beef\n"), nil
			}
			return nil, nil
		}
		return shadow(ctx, name, args...)
	}}
	if got, err := stager.Stage(t.Context(), "tailscale", pin); err != nil || got.User != "andaru-addon-tailscale" {
		t.Fatalf("Stage = %+v, %v", got, err)
	}
}

// useradd and shadow-utils take user names of at most 32 characters: the longest slug still makes one.
func TestTheLongestSlugMakesAValidUserName(t *testing.T) {
	longest := "a" + strings.Repeat("b", 18)
	if !ValidSlug(longest) || len(UserName(longest)) > 32 {
		t.Fatalf("slug %q: valid %v, user name %q (%d)", longest, ValidSlug(longest), UserName(longest), len(UserName(longest)))
	}
	if ValidSlug(longest + "c") {
		t.Fatalf("slug %q makes user name %q, longer than 32", longest+"c", UserName(longest+"c"))
	}
	m := strings.Replace(validTailscaleManifest, `"slug": "tailscale"`, `"slug": "`+longest+`c"`, 1)
	if _, err := ParseManifest([]byte(m)); err == nil || !strings.Contains(err.Error(), "/slug") {
		t.Fatalf("manifest with a 20-character slug: %v", err)
	}
}

// An add-on that drops system access with the same digest stages a second copy, in its user's storage; root's copy
// stays recorded until it is dropped on its own.
func TestStageKeepsOneCopyPerStorage(t *testing.T) {
	catDir := t.TempDir()
	stateDir := t.TempDir()
	writeTestAddon(t, catDir, "tailscale", validTailscaleManifest)
	cat, err := LoadCatalog(catDir)
	if err != nil {
		t.Fatal(err)
	}
	rootful, _ := cat.BySlug("tailscale")
	if err := writeStagedState(stateDir, StagedState{Images: map[string]StagedImage{
		StagedKeyOf(rootful): {Digest: rootful.Runtime.Image, Slug: "tailscale"},
	}}); err != nil {
		t.Fatal(err)
	}
	catDir2 := t.TempDir()
	writeTestAddon(t, catDir2, "tailscale", rootlessManifest())
	cat2, err := LoadCatalog(catDir2)
	if err != nil {
		t.Fatal(err)
	}
	rootless, _ := cat2.BySlug("tailscale")
	pin, err := PinManifest(stateDir, rootless)
	if err != nil {
		t.Fatal(err)
	}
	root := fakeHost(t)
	var calls []string
	shadow := shadowTools(root, &calls)
	stager := Stager{StateDir: stateDir, Root: root, Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == runuser {
			if args[len(args)-3] == "--format" {
				return []byte("sha256:beef\n"), nil
			}
			return nil, nil
		}
		return shadow(ctx, name, args...)
	}}
	if _, err := stager.Stage(t.Context(), "tailscale", pin); err != nil {
		t.Fatal(err)
	}
	st, _ := ReadStagedState(stateDir)
	if !st.Has("tailscale", "root", rootful.Runtime.Image) || !st.Has("tailscale", "user", rootless.Runtime.Image) || len(st.Images) != 2 {
		t.Fatalf("index = %+v", st.Images)
	}
}
