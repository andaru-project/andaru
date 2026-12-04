package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/andaru-project/andaru/internal/redact"
	andaruweb "github.com/andaru-project/andaru/internal/web"
)

const usage = `usage: andaru-web --listen ADDR [--listen ADDR ...]
                  --tls-cert FILE --tls-key FILE
                  [--tls-cert-override FILE --tls-key-override FILE]
                  --origin HTTPS_ORIGIN [--origin HTTPS_ORIGIN ...]
                  --backend-socket PATH --assets-dir DIR
`

// help keeps each line within 80 columns; main_test.go checks it.
const help = `Serve the Andaru web interface over HTTPS: the static assets, and /api/
requests passed to the engine's dedicated web socket. Every option is
required but the overrides. SIGHUP reloads the TLS certificate; open
connections keep theirs.

` + usage + `
Options:
  --listen ADDR            explicit non-wildcard IP address and port; repeat
                           for each address
  --tls-cert FILE          absolute TLS certificate path
  --tls-key FILE           absolute TLS private key path
  --tls-cert-override FILE absolute managed certificate path, served instead
                           of --tls-cert while it and its key exist
  --tls-key-override FILE  absolute managed private key path
  --origin HTTPS_ORIGIN    exact HTTPS management origin; repeat for each
                           origin
  --backend-socket PATH    absolute dedicated engine web socket path
  --assets-dir DIR         absolute prebuilt static asset directory
`

const hint = "Run 'andaru-web --help' for details.\n"

type repeatedFlags []string

func (f *repeatedFlags) String() string { return strings.Join(*f, ",") }
func (f *repeatedFlags) Set(value string) error {
	if value == "" {
		return errors.New("value cannot be empty")
	}
	*f = append(*f, value)
	return nil
}

func main() {
	stderr := redact.Stderr()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("andaru-web", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var origins, listen repeatedFlags
	certificate := flags.String("tls-cert", "", "")
	key := flags.String("tls-key", "", "")
	certificateOverride := flags.String("tls-cert-override", "", "")
	keyOverride := flags.String("tls-key-override", "", "")
	backend := flags.String("backend-socket", "", "")
	assets := flags.String("assets-dir", "", "")
	flags.Var(&origins, "origin", "")
	flags.Var(&listen, "listen", "")
	flags.Usage = func() {}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, help)
			return 0
		}
		fmt.Fprint(stderr, usage+hint)
		return 2
	}
	if flags.NArg() != 0 || len(listen) == 0 || *certificate == "" || *key == "" || *backend == "" || *assets == "" || len(origins) == 0 {
		fmt.Fprint(stderr, usage+hint)
		return 2
	}
	if err := andaruweb.Serve(ctx, andaruweb.Config{
		ListenAddresses: []string(listen), TLSCertificate: *certificate, TLSKey: *key, Origins: []string(origins),
		TLSCertificateOverride: *certificateOverride, TLSKeyOverride: *keyOverride,
		BackendSocket: *backend, AssetsDirectory: *assets,
	}); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
