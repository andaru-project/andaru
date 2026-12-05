// Command andaru-addon-script runs one add-on script job: it reads one JSON request from addonscript.SandboxIn, writes
// one JSON answer to addonscript.SandboxOut, and the script's output and its failure to addonscript.SandboxErr. It
// reads no other file. Andaru runs it in a sandboxed transient unit (addonscript.Sandboxed), which binds those files.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/andaru-project/andaru/internal/addonscript"
	"github.com/andaru-project/andaru/internal/addonscript/interp"
	"github.com/andaru-project/andaru/internal/redact"
)

func main() {
	stderr := redact.Stderr()
	errFile, err := os.OpenFile(addonscript.SandboxErr, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		fmt.Fprintln(stderr, err)
		os.Exit(1)
	}
	errs := redact.Writer(errFile)
	// The err file is on the host's /run: the script's output gets a bounded share, its failure line the last word.
	if err := runFiles(addonscript.SandboxIn, addonscript.SandboxOut, &capped{w: errs, room: 64 << 10}); err != nil {
		fmt.Fprintln(errs, err)
		os.Exit(1)
	}
}

// runFiles runs the request in the file in, writing the answer to the file out.
func runFiles(in, out string, stderr io.Writer) error {
	req, err := os.Open(in)
	if err != nil {
		return err
	}
	defer req.Close()
	answer, err := os.OpenFile(out, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	return errors.Join(run(req, answer, stderr), answer.Close())
}

// capped passes on the first room bytes written to it and drops the rest.
type capped struct {
	w    io.Writer
	room int
}

func (c *capped) Write(p []byte) (int, error) {
	n := min(len(p), c.room)
	c.room -= n
	if n > 0 {
		if _, err := c.w.Write(p[:n]); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func run(stdin io.Reader, stdout, stderr io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(stdin, addonscript.MaxRequest+1))
	if err != nil {
		return err
	}
	if len(raw) > addonscript.MaxRequest {
		return fmt.Errorf("request exceeds %d bytes", addonscript.MaxRequest)
	}
	var req addonscript.Request
	if err := json.Unmarshal(raw, &req); err != nil {
		return fmt.Errorf("request: %w", err)
	}
	answer, err := interp.Run(req, stderr)
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(answer)
}
