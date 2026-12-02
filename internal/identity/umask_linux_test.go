package identity

import "syscall"

// The engine runs with UMask=0077, and the SQLite driver creates a database's -wal and -shm with the umask's mode,
// which the stores refuse unless it is 0600.
func init() { syscall.Umask(0o077) }
