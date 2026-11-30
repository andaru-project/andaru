package main

import (
	"os"
	"syscall"
)

// execOrdered moves descriptor 3+perm[i] to 3+i and runs command with the reordered names; it returns only on error.
// Descriptors 3 onwards are all the passed ones, so the copies land above them.
func execOrdered(perm []int, names string, command []string) error {
	copies := make([]int, len(perm))
	for i := range perm {
		fd, err := syscall.Dup(3 + i)
		if err != nil {
			return err
		}
		copies[i] = fd
	}
	for i, from := range perm {
		if err := syscall.Dup3(copies[from], 3+i, 0); err != nil {
			return err
		}
	}
	for _, fd := range copies {
		syscall.Close(fd)
	}
	if err := os.Setenv("LISTEN_FDNAMES", names); err != nil {
		return err
	}
	return syscall.Exec(command[0], command, os.Environ())
}
