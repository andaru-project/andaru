//go:build !integration

// The root suite runs this package's test binary outside the source tree, where the files it reads are not.
package main

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// A box whose first boot has no machine ID applies the presets over what the image enabled: a unit enabled in only one
// of the two is on or off depending on how the box was installed (#688).
func TestPresetEnablesTheImagesUnits(t *testing.T) {
	units := func(file, pattern string) []string {
		body, err := os.ReadFile("../../image/" + file)
		if err != nil {
			t.Fatal(err)
		}
		var all []string
		for _, m := range regexp.MustCompile(pattern).FindAllStringSubmatch(strings.ReplaceAll(string(body), "\\\n", " "), -1) {
			all = append(all, strings.Fields(m[1])...)
		}
		if len(all) == 0 {
			t.Fatalf("%s enables no unit", file)
		}
		slices.Sort(all)
		return all
	}
	image := units("Containerfile", `\bsystemctl enable ([^&\n]+)`)
	preset := units("files/usr/lib/systemd/system-preset/10-andaru.preset", `(?m)^enable (.+)$`)
	for _, u := range image {
		if !slices.Contains(preset, u) {
			t.Errorf("the Containerfile enables %s, the preset does not", u)
		}
	}
	for _, u := range preset {
		if !slices.Contains(image, u) {
			t.Errorf("the preset enables %s, the Containerfile does not", u)
		}
	}
}
