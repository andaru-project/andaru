// Command andaru-addon-lint validates an add-on catalog directory with the same checks Andaru runs when it
// loads the catalog, so a catalog repository can run it on every pull request:
//
//	go run github.com/andaru-project/andaru/cmd/andaru-addon-lint@main [-registry] DIR [SLUG...]
//	go run github.com/andaru-project/andaru/cmd/andaru-addon-lint@main -index FILE -serial N DIR
//
// With -registry it also asks each image's upstream registry whether runtime.imageTag resolves to the
// pinned digest, so the version shown to users matches the image that runs. SLUGs limit that check to the
// add-ons a pull request changed: tags can move after review, so entries already merged are not re-checked.
//
// With -index it writes the catalog.json the catalog repository signs and publishes: every file of every add-on
// with its size and SHA-256, under serial N.
//
// Every run also checks each add-on's scripts without running them. The test command runs them instead: every
// test_* function of each scripts/*_test.star, with the limits Andaru runs scripts with:
//
//	go run github.com/andaru-project/andaru/cmd/andaru-addon-lint@main test DIR [SLUG...]
package main

import (
	"errors"
	"flag"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/addonscript/interp"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) > 0 && args[0] == "test" {
		return runTests(args[1:])
	}
	fs := flag.NewFlagSet("andaru-addon-lint", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: andaru-addon-lint [-registry] DIR [SLUG...]\n       andaru-addon-lint -index FILE -serial N DIR")
		fs.PrintDefaults()
	}
	registry := fs.Bool("registry", false, "check each runtime.imageTag against its upstream registry")
	index := fs.String("index", "", "write the catalog's signed-catalog index to `FILE`")
	serial := fs.Int64("serial", 0, "the index's serial, such as the commit's Unix time")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	// SLUGs only narrow -registry; -index takes a positive -serial and no -registry, and -serial needs -index.
	badArgs := fs.NArg() < 1 || !*registry && fs.NArg() > 1
	badIndex := *index != "" && (*registry || *serial <= 0) || *index == "" && *serial != 0
	if badArgs || badIndex {
		fs.Usage()
		return 2
	}
	dir := fs.Arg(0)
	cat, check, ok := loadCatalog(dir, fs.Args()[1:])
	if !ok {
		return 1
	}
	client := &http.Client{Timeout: 30 * time.Second}
	code := 0
	failed := map[string]bool{}
	for _, m := range cat.All() {
		for _, err := range interp.Lint(m) {
			fmt.Fprintf(os.Stderr, "andaru-addon-lint: %s: %v\n", m.Slug, err)
			code, failed[m.Slug] = 1, true
		}
		// Every user-facing text is translatable: the catalog writes it as an i18n key, with its English in en.json.
		for _, text := range m.LiteralTexts() {
			fmt.Fprintf(os.Stderr, "andaru-addon-lint: %s: %q is English, not an i18n key: move it to i18n/en.json\n", m.Slug, text)
			code, failed[m.Slug] = 1, true
		}
	}
	for _, m := range check {
		if failed[m.Slug] {
			continue
		}
		// A warning, not a failure: manifests written before settings sync stay valid.
		for _, name := range m.UndeclaredSync() {
			fmt.Fprintf(os.Stderr, "andaru-addon-lint: %s: warning: property %q declares no sync: it is backed up but never shared\n", m.Slug, name)
		}
		if *registry {
			if err := checkImageTag(client, m); err != nil {
				fmt.Fprintf(os.Stderr, "andaru-addon-lint: %s: %v\n", m.Slug, err)
				code = 1
				continue
			}
		}
		fmt.Printf("ok %s %s\n", m.Slug, m.Version)
	}
	if code == 0 && *index != "" {
		raw, err := addon.BuildCatalogIndex(dir, cat, *serial)
		if err == nil {
			err = os.WriteFile(*index, raw, 0o644)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "andaru-addon-lint: %v\n", err)
			return 1
		}
	}
	return code
}

// runTests runs the script tests of the catalog in DIR, or of the add-ons SLUG names.
func runTests(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: andaru-addon-lint test DIR [SLUG...]")
		return 2
	}
	_, check, ok := loadCatalog(args[0], args[1:])
	if !ok {
		return 1
	}
	code, ran := 0, 0
	for _, m := range check {
		files := m.ScriptFiles()
		for _, path := range slices.Sorted(maps.Keys(files)) {
			if !strings.HasPrefix(path, "scripts/") || !strings.HasSuffix(path, "_test.star") {
				continue
			}
			results, err := interp.RunTests(files, path, os.Stdout)
			if err != nil {
				fmt.Printf("FAIL %s %s: %v\n", m.Slug, path, err)
				code = 1
				continue
			}
			for _, r := range results {
				ran++
				if r.Err != nil {
					fmt.Printf("FAIL %s %s %s: %v\n", m.Slug, path, r.Name, r.Err)
					code = 1
				} else {
					fmt.Printf("ok %s %s %s\n", m.Slug, path, r.Name)
				}
			}
		}
	}
	if ran == 0 && code == 0 {
		fmt.Fprintln(os.Stderr, "andaru-addon-lint: no script tests found")
	}
	return code
}

// loadCatalog loads the catalog in dir, and returns it with the add-ons slugs names, or all of them. It reports what
// fails.
func loadCatalog(dir string, slugs []string) (*addon.Catalog, []*addon.Manifest, bool) {
	// LoadCatalog treats a missing directory as an empty catalog; a lint run must not pass on a typo.
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		fmt.Fprintf(os.Stderr, "andaru-addon-lint: %s is not a directory\n", dir)
		return nil, nil, false
	}
	cat, err := addon.LoadCatalogStrict(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "andaru-addon-lint: %v\n", err)
		return nil, nil, false
	}
	check := cat.All()
	if len(check) == 0 {
		fmt.Fprintf(os.Stderr, "andaru-addon-lint: %s holds no add-ons\n", dir)
		return nil, nil, false
	}
	if len(slugs) > 0 {
		check = nil
		for _, slug := range slugs {
			m, ok := cat.BySlug(slug)
			if !ok {
				fmt.Fprintf(os.Stderr, "andaru-addon-lint: %s: no such add-on in %s\n", slug, dir)
				return nil, nil, false
			}
			check = append(check, m)
		}
	}
	return cat, check, true
}
