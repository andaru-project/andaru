package identity

import (
	"strings"
	"testing"
	"testing/cryptotest"
)

// The expected hashes are libxcrypt's (openssl passwd -6 and perl's crypt on Debian), the first two the spec's own.
func TestSHA512Crypt(t *testing.T) {
	for _, c := range []struct {
		key, salt string
		rounds    int
		want      string
	}{
		{"Hello world!", "saltstring", 5000, "$6$rounds=5000$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"},
		{"Hello world!", "saltstringsaltst", 10000, "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v."},
		{"", "abc", 1000, "$6$rounds=1000$abc$noBronbzNMcAtG61/dMHzc1H.fuLjHArF9.wCx8LbkVDMMEuChQCPee28tiPcXHL/CMNpCqo6OPTyoEpoCMsY/"},
		// A key longer than a SHA-512 sum.
		{strings.Repeat("x", 130), "0123456789abcdef", 1000, "$6$rounds=1000$0123456789abcdef$21RXf51obznmI4pgPpM07rIvF2LQpGUyySG/gIQpChZ9G1S5qBhWzEgeYXjF4et4TDmXlGbaGq.s9yXPayiE8."},
	} {
		if got := string(sha512Crypt([]byte(c.key), []byte(c.salt), c.rounds)); got != c.want {
			t.Errorf("sha512Crypt(%q, %q, %d) = %s, want %s", c.key, c.salt, c.rounds, got, c.want)
		}
	}
}

func TestConsoleHash(t *testing.T) {
	// A fixed seed: the salts come from crypto/rand, which the test makes deterministic.
	cryptotest.SetGlobalRandom(t, 1)
	a, b := ConsoleHash([]byte("violet-lemur-2026")), ConsoleHash([]byte("violet-lemur-2026"))
	if !ValidConsoleHash(a) || !strings.HasPrefix(string(a), "$6$rounds=500000$") {
		t.Fatalf("ConsoleHash = %s, not of the console form", a)
	}
	if !MatchConsoleHash(a, []byte("violet-lemur-2026")) || MatchConsoleHash(a, []byte("violet-lemur-2027")) {
		t.Fatal("ConsoleHash does not verify against its own salt")
	}
	if strings.Split(string(a), "$")[3] == strings.Split(string(b), "$")[3] {
		t.Fatal("two hashes, one salt")
	}
	for _, bad := range []string{
		"", "!", "*", "$argon2id$v=19$m=65536,t=3,p=1$fgKoxi0znklwPs3MOg7xMQ$ivchNjfh9HjMrBaRY2xhfn48o24Z/6K5PGXp8jZXZa0",
		"$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
		string(a) + "\n", string(a) + ":0", "admin:" + string(a),
		// Only what ConsoleHash writes (#538): its rounds, a 16-character salt, a final character of two bits.
		"$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.",
		strings.Replace(string(a), "500000", "999999999", 1),
		"$6$rounds=500000$abc$noBronbzNMcAtG61/dMHzc1H.fuLjHArF9.wCx8LbkVDMMEuChQCPee28tiPcXHL/CMNpCqo6OPTyoEpoCMsY/",
		string(a[:len(a)-1]) + "Z",
	} {
		if ValidConsoleHash([]byte(bad)) {
			t.Errorf("ValidConsoleHash(%q) = true", bad)
		}
	}
}
