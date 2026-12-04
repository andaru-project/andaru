// Command andaru-addon-script runs one add-on script job: it reads one JSON request on stdin and writes one JSON
// answer on stdout. It reads no file itself. Andaru runs it in a sandboxed transient unit (addonscript.Sandboxed).
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/andaru-project/andaru/internal/addonscript"
	"github.com/andaru-project/andaru/internal/addonscript/interp"
	"github.com/andaru-project/andaru/internal/redact"
)

func main() {
	stderr := redact.Stderr()
	if err := run(os.Stdin, os.Stdout, stderr); err != nil {
		fmt.Fprintln(stderr, err)
		os.Exit(1)
	}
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
