package reset

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// logDirs are the directories that keep logs outside the state tree: the journals, every namespace's included, and
// other programs' files; rsyslog's queues and positions; memory and kernel logs of crashes; and the last logins.
var logDirs = []string{"var/log", "run/log", "var/lib/rsyslog", "var/lib/systemd/coredump", "var/lib/systemd/pstore", "var/lib/lastlog"}

// clearLogs deletes the logs of the box before the reset. Directories stay, with their owners, modes and labels, and
// so do mounts. A journal's file is deleted, and the journald that writes it then restarted, as it would go on writing
// to the deleted file. Any other file in /var/log is emptied in place: its program may hold it open and need not create
// it again.
func (e Env) clearLogs(ctx context.Context) error {
	if e.LogRoot == "" {
		return nil
	}
	var failures []error
	for _, dir := range logDirs {
		if err := clearFiles(filepath.Join(e.LogRoot, dir), func(path string) bool {
			return dir == "var/log" && !strings.HasPrefix(path, "journal/")
		}); err != nil {
			failures = append(failures, fmt.Errorf("delete the logs in /%s: %w", dir, err))
		}
	}
	syscall.Sync() // the deletions reach the disk before the reset's journal says they are done
	// After a failure too, or its message would go to a deleted file.
	_, err := e.Run(ctx, "systemctl", "try-restart", "systemd-journald.service", "systemd-journald@*.service")
	return errors.Join(append(failures, err)...)
}

// clearFiles empties the regular files under dir that empty names, and deletes every other file. It leaves dir
// through no symlink, and what vanishes meanwhile is gone. A file that fails keeps no other one.
func clearFiles(dir string, empty func(path string) bool) error {
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	defer root.Close()
	var failures []error
	fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil || d.IsDir():
		case !empty(path):
			err = root.Remove(path)
		case d.Type().IsRegular():
			var f *os.File
			if f, err = root.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0); err == nil {
				err = f.Close()
			}
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			failures = append(failures, err)
		}
		return nil
	})
	return errors.Join(failures...)
}
