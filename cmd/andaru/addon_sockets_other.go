//go:build !linux

package main

import "errors"

func execOrdered([]int, string, []string) error {
	return errors.New("only supported on Linux")
}
