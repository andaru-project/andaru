// Command andaru-addon-lint validates an add-on catalog directory with the same checks Andaru runs when it
// loads the catalog, so a catalog repository can run it on every pull request:
//
//	go run github.com/andaru-project/andaru/cmd/andaru-addon-lint@main [-registry] DIR
//
// With -registry it also asks each image's upstream registry whether runtime.imageTag resolves to the
// pinned digest, so the version shown to users matches the image that runs.
package main

import (
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("andaru-addon-lint", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: andaru-addon-lint [-registry] DIR")
		fs.PrintDefaults()
	}
	registry := fs.Bool("registry", false, "check each runtime.imageTag against its upstream registry")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	dir := fs.Arg(0)
	// LoadCatalog treats a missing directory as an empty catalog; a lint run must not pass on a typo.
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		fmt.Fprintf(os.Stderr, "andaru-addon-lint: %s is not a directory\n", dir)
		return 1
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "andaru-addon-lint: %v\n", err)
		return 1
	}
	all := cat.All()
	if len(all) == 0 {
		fmt.Fprintf(os.Stderr, "andaru-addon-lint: %s holds no add-ons\n", dir)
		return 1
	}
	client := &http.Client{Timeout: 30 * time.Second}
	code := 0
	for _, m := range all {
		if *registry {
			if err := checkImageTag(client, m); err != nil {
				fmt.Fprintf(os.Stderr, "andaru-addon-lint: %s: %v\n", m.Slug, err)
				code = 1
				continue
			}
		}
		fmt.Printf("ok %s %s\n", m.Slug, m.Version)
	}
	return code
}
