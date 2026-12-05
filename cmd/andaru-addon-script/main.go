// Command andaru-addon-script runs one add-on script job: it reads one JSON request from addonscript.SandboxIn,
// writes one JSON answer to addonscript.SandboxOut, and its failure to addonscript.SandboxErr. It reads no other
// file. Andaru runs it in a sandboxed transient unit (addonscript.Sandboxed), which binds those files.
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
	if err := runFiles(addonscript.SandboxIn, addonscript.SandboxOut); err != nil {
		fmt.Fprintln(redact.Writer(errFile), err)
		os.Exit(1)
	}
}

// runFiles runs the request in the file in, writing the answer to the file out.
func runFiles(in, out string) error {
	req, err := os.Open(in)
	if err != nil {
		return err
	}
	defer req.Close()
	answer, err := os.OpenFile(out, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	return errors.Join(run(req, answer), answer.Close())
}

// run runs the request read from stdin and writes the answer to stdout. The script's print() output goes nowhere: the
// engine never showed it, and a script may print a secret of its add-on's.
func run(stdin io.Reader, stdout io.Writer) error {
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
	answer, err := interp.Run(req, nil)
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(answer)
}
