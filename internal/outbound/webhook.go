package outbound

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"

	"github.com/andaru-project/andaru/internal/delivery"
	"github.com/andaru-project/andaru/internal/secret"
)

// sendWebhook posts the notification's event as JSON, as the bus carries it. Any 2xx answer is acceptance.
func sendWebhook(ctx context.Context, client *http.Client, job delivery.Job, creds map[string]secret.SecretValue) error {
	target := string(creds["/webhook/url"])
	if job.Webhook == nil {
		return permanent(errors.New("a webhook job without a target"))
	}
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return permanent(errors.New("the webhook URL is not an http or https URL"))
	}
	if !json.Valid(job.Event) {
		return permanent(errors.New("a webhook job without the notification's event"))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(job.Event))
	if err != nil {
		return permanent(errors.New("the webhook request cannot be built")) // its error would show the URL
	}
	if a := creds["/webhook/authorization"]; a != "" {
		req.Header.Set("Authorization", string(a))
	}
	req.Header.Set("Content-Type", "application/json")
	err = post(client, req, "the webhook", nil)
	// The URL is a secret, its host too: a lookup, a dial or a certificate's error names it, a Unicode one in punycode.
	// A lone name, with no dot, is a word in the error's own text, and stays.
	if h := u.Hostname(); err != nil && !isPermanent(err) && strings.ContainsAny(h, ".:") {
		text := err.Error()
		if a, e := idna.Lookup.ToASCII(h); e == nil { // as net/http dials it
			text = strings.ReplaceAll(text, a, "the webhook's host")
		}
		if ip, e := netip.ParseAddr(h); e == nil { // as a dial prints it: an IPv6 address compressed
			text = strings.ReplaceAll(text, ip.String(), "the webhook's host")
		}
		err = errors.New(strings.ReplaceAll(text, h, "the webhook's host"))
	}
	return err
}

// post sends req and judges the answer. A 2xx is acceptance, when accepted, given the answer's first 64 KiB, says so;
// 408, 429 and 5xx are retried; anything else, a redirect included (it is not followed), comes back the same on a
// retry. The body comes from the network: no more than a little is read, and none of it is shown.
// credential refuses, for good, a credential with a control character other than a tab: HTTP refuses it, and a
// service answers it no better on a retry.
func credential(service, v string) error {
	if strings.ContainsFunc(v, func(c rune) bool { return c < 0x20 && c != '\t' || c == 0x7f }) {
		return permanent(fmt.Errorf("%s: a credential holds a control character", service))
	}
	return nil
}

func post(client *http.Client, req *http.Request, service string, accepted func(body []byte) bool) error {
	// A header value with a control character, as a pasted token's newline, fails every attempt alike.
	for _, values := range req.Header {
		for _, v := range values {
			if err := credential(service, v); err != nil {
				return err
			}
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return redact(err)
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode/100 == 2 && accepted != nil && readErr != nil:
		// The answer was cut off before it said whether the message was taken: try again, at the risk of a repeat.
		return fmt.Errorf("%s answer cut off: %w", service, readErr)
	case resp.StatusCode/100 == 2 && (accepted == nil || accepted(body)):
		return nil
	case resp.StatusCode/100 == 2:
		return permanent(fmt.Errorf("%s did not accept the message", service))
	case resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode/100 == 5:
		return fmt.Errorf("%s answered %s", service, status(resp))
	}
	return permanent(fmt.Errorf("%s answered %s", service, status(resp)))
}

// status is the answer's code and its standard text: the text the server sent with it is its own, and may be anything.
func status(resp *http.Response) string {
	return strconv.Itoa(resp.StatusCode) + " " + http.StatusText(resp.StatusCode)
}
