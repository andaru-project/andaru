// Command andaru-addon-lint validates an add-on catalog directory with the same checks Andaru runs when it
// loads the catalog, so a catalog repository can run it on every pull request:
//
//	go run github.com/andaru-project/andaru/cmd/andaru-addon-lint@main DIR
package main

import (
	"fmt"
	"os"

	"github.com/andaru-project/andaru/internal/addon"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: andaru-addon-lint DIR")
		return 2
	}
	// LoadCatalog treats a missing directory as an empty catalog; a lint run must not pass on a typo.
	if info, err := os.Stat(args[0]); err != nil || !info.IsDir() {
		fmt.Fprintf(os.Stderr, "andaru-addon-lint: %s is not a directory\n", args[0])
		return 1
	}
	cat, err := addon.LoadCatalog(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "andaru-addon-lint: %v\n", err)
		return 1
	}
	all := cat.All()
	if len(all) == 0 {
		fmt.Fprintf(os.Stderr, "andaru-addon-lint: %s holds no add-ons\n", args[0])
		return 1
	}
	for _, m := range all {
		fmt.Printf("ok %s %s\n", m.Slug, m.Version)
	}
	return 0
}
