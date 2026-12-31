package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

const (
	loginWindowSeconds  = int64(15 * 60)
	sourceExpirySeconds = int64(24 * 60 * 60)
	maximumBackoff      = int64(15 * 60)
	maximumBackoffLevel = 10
	failureWindowSlots  = 5
	failureWindowBytes  = failureWindowSlots * 8
)

// limiterSide is a way to sign in, whose failures limit its own sources only: each side counts its own rows of
// source_limits against the cap, and has its own flag in limiter_overload, so neither can make the other refuse anyone.
type limiterSide struct{ prefix, flag string }

var (
	passwordSide = limiterSide{"", "source_saturated"}
	providerSide = limiterSide{"sso_", "sso_saturated"}
)

// rows is the SQL that counts the side's sources.
func (l limiterSide) rows() string {
	return "SELECT count(*) FROM source_limits WHERE bucket_kind IN ('" + l.prefix + "exact','" + l.prefix + "ipv6_64')"
}

type sourceBucket struct {
	hash [32]byte
	kind string
	side limiterSide
}
type failureTimes [failureWindowSlots]int64

func loadLimiterKey(ctx context.Context, db *sql.DB, allowCreate bool) ([32]byte, error) {
	var key [32]byte
	var stored []byte
	err := db.QueryRowContext(ctx, "SELECT secret FROM limiter_key WHERE id=1").Scan(&stored)
	if err == nil {
		if len(stored) != len(key) {
			return key, errors.New("invalid identity limiter key")
		}
		copy(key[:], stored)
		return key, nil
	}
	if err != sql.ErrNoRows {
		return key, err
	}
	if !allowCreate {
		return key, errors.New("missing identity limiter key")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return key, err
	}
	defer tx.Rollback()
	if err = tx.QueryRowContext(ctx, "SELECT secret FROM limiter_key WHERE id=1").Scan(&stored); err == sql.ErrNoRows {
		if !allowCreate {
			return key, errors.New("missing identity limiter key")
		}
		if _, err = io.ReadFull(rand.Reader, key[:]); err != nil {
			return key, err
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO limiter_key(id,secret) VALUES(1,?)", key[:]); err != nil {
			return key, err
		}
	} else if err != nil {
		return key, err
	} else {
		if len(stored) != len(key) {
			return key, errors.New("invalid identity limiter key")
		}
		copy(key[:], stored)
	}
	if err = tx.Commit(); err != nil {
		return [32]byte{}, err
	}
	return key, nil
}

func (s *store) bucketHash(domain string, value []byte) [32]byte {
	mac := hmac.New(sha256.New, s.limiterKey[:])
	_, _ = io.WriteString(mac, domain)
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(value)
	var hash [32]byte
	copy(hash[:], mac.Sum(nil))
	return hash
}

func limiterLoginKey(login string) string {
	if canonical, err := canonicalLogin(login); err == nil {
		return canonical
	}
	if len(login) > 64 {
		login = login[:64]
	}
	key := []byte(login)
	for i, b := range key {
		if b >= 'A' && b <= 'Z' {
			key[i] = b + ('a' - 'A')
		}
	}
	return string(key)
}

func (s *store) loginBucketHash(login string) [32]byte {
	return s.bucketHash("login", []byte(limiterLoginKey(login)))
}

func (s *store) sourceBuckets(source string) ([2]sourceBucket, int, error) {
	return s.sourceBucketsOf(passwordSide, source)
}

func (s *store) sourceBucketsOf(side limiterSide, source string) ([2]sourceBucket, int, error) {
	var buckets [2]sourceBucket
	if source == "" {
		return buckets, 0, nil
	}
	if len(source) > 64 {
		return buckets, 0, ErrInvalid
	}
	ip := net.ParseIP(source)
	if ip == nil {
		return buckets, 0, ErrInvalid
	}
	if v4 := ip.To4(); v4 != nil {
		buckets[0] = sourceBucket{hash: s.bucketHash(side.prefix+"source_v4", v4), kind: side.prefix + "exact", side: side}
		return buckets, 1, nil
	}
	v6 := ip.To16()
	if v6 == nil {
		return buckets, 0, ErrInvalid
	}
	buckets[0] = sourceBucket{hash: s.bucketHash(side.prefix+"source_v6", v6), kind: side.prefix + "exact", side: side}
	prefix := make(net.IP, net.IPv6len)
	copy(prefix, v6)
	for i := 8; i < len(prefix); i++ {
		prefix[i] = 0
	}
	buckets[1] = sourceBucket{hash: s.bucketHash(side.prefix+"source_v6_64", prefix), kind: side.prefix + "ipv6_64", side: side}
	return buckets, 2, nil
}

func (s *store) beginLogin(ctx context.Context, loginHash [32]byte, sources [2]sourceBucket, sourceCount int, clock func() time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := clock().Unix()
	if err = dropOldLimits(ctx, tx, now); err != nil {
		return err
	}
	limited, err := loginLimited(ctx, tx, loginHash, now)
	if err != nil {
		return err
	}
	if !limited { // a refused login says nothing about its source, whose check could close the sources to everyone
		if limited, err = sourcesLimited(ctx, tx, passwordSide, sources[:sourceCount], now); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if limited {
		return ErrRateLimited
	}
	return nil
}

// dropOldLimits deletes the limits that have expired, and those of a clock that was set back since, which would last as long
// as the step and count no failure until then. now is read once tx has the database: to an earlier one, the limits that came
// during the wait would look like those.
func dropOldLimits(ctx context.Context, tx *sql.Tx, now int64) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM login_limits WHERE expires_at<=? OR expires_at>?", now, now+loginWindowSeconds+sessionAheadSeconds)
	if err == nil {
		_, err = tx.ExecContext(ctx, "DELETE FROM source_limits WHERE expires_at<=? OR expires_at>?", now, now+sourceExpirySeconds+sessionAheadSeconds)
	}
	return err
}

// loginLimited reports whether the login in hash is backing off, or is a new one while the logins are full.
func loginLimited(ctx context.Context, tx *sql.Tx, hash [32]byte, now int64) (bool, error) {
	var rows int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM login_limits WHERE bucket_kind='login'").Scan(&rows); err != nil {
		return false, err
	}
	var backoffUntil int64
	err := tx.QueryRowContext(ctx, "SELECT backoff_until FROM login_limits WHERE bucket_hash=?", hash[:]).Scan(&backoffUntil)
	full := errors.Is(err, sql.ErrNoRows) && rows >= MaxLoginLimitRows
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if full || rows < MaxLoginLimitRows {
		if _, err = tx.ExecContext(ctx, "UPDATE limiter_overload SET login_saturated=? WHERE id=1", full); err != nil {
			return false, err
		}
	}
	return full || backoffUntil > now, nil
}

// sourcesLimited reports whether one of side's sources is backing off, or is a new one while side's rows are full. Once
// a new one found them full, every source is refused until a row expires.
func sourcesLimited(ctx context.Context, tx *sql.Tx, side limiterSide, sources []sourceBucket, now int64) (bool, error) {
	var rows int
	var saturated bool
	if err := tx.QueryRowContext(ctx, "SELECT ("+side.rows()+"),"+side.flag+" FROM limiter_overload WHERE id=1").Scan(&rows, &saturated); err != nil {
		return false, err
	}
	missing, limited := 0, false
	for _, source := range sources {
		var backoffUntil int64
		err := tx.QueryRowContext(ctx, "SELECT backoff_until FROM source_limits WHERE bucket_hash=?", source.hash[:]).Scan(&backoffUntil)
		if errors.Is(err, sql.ErrNoRows) {
			missing++
		} else if err != nil {
			return false, err
		}
		limited = limited || backoffUntil > now
	}
	saturated = saturated && rows >= MaxSourceLimitRows || rows+missing > MaxSourceLimitRows
	if _, err := tx.ExecContext(ctx, "UPDATE limiter_overload SET "+side.flag+"=? WHERE id=1", saturated); err != nil {
		return false, err
	}
	return limited || saturated, nil
}

func encodeFailureTimes(times failureTimes) []byte {
	var encoded [failureWindowBytes]byte
	for i, timestamp := range times {
		binary.LittleEndian.PutUint64(encoded[i*8:(i+1)*8], uint64(timestamp))
	}
	return encoded[:]
}

func decodeFailureTimes(encoded []byte, failures int, windowStarted int64) (failureTimes, error) {
	var times failureTimes
	if len(encoded) != failureWindowBytes || failures < 1 || failures > failureWindowSlots {
		return times, errors.New("invalid stored login failure window")
	}
	for i := range failureWindowSlots {
		timestamp := int64(binary.LittleEndian.Uint64(encoded[i*8 : (i+1)*8]))
		if i < failures {
			if timestamp < 0 || i > 0 && timestamp < times[i-1] {
				return failureTimes{}, errors.New("invalid stored login failure timestamps")
			}
			times[i] = timestamp
		} else if timestamp != 0 {
			return failureTimes{}, errors.New("invalid stored login failure timestamps")
		}
	}
	if times[0] != windowStarted {
		return failureTimes{}, errors.New("stored login window start mismatch")
	}
	return times, nil
}

func nextFailure(times failureTimes, failures, level int, backoffUntil, now int64) (failureTimes, int, int, int64, int64, bool) {
	// Captured failure times can arrive after newer rows when transactions are delayed.
	newest := now
	if failures > 0 && times[failures-1] > newest {
		newest = times[failures-1]
	}
	cutoff := newest - loginWindowSeconds
	var ordered [failureWindowSlots + 1]int64
	count := 0
	for i := 0; i < failures; i++ {
		if times[i] > cutoff {
			ordered[count] = times[i]
			count++
		}
	}
	if now <= cutoff {
		return times, failures, level, times[0], backoffUntil, false
	}
	if backoffUntil <= newest {
		backoffUntil = 0
		if count == 0 {
			level = 0
		}
	}
	insertAt := count
	for i := 0; i < count; i++ {
		if ordered[i] > now {
			insertAt = i
			break
		}
	}
	copy(ordered[insertAt+1:count+1], ordered[insertAt:count])
	ordered[insertAt] = now
	count++
	if count > failureWindowSlots {
		copy(ordered[:], ordered[count-failureWindowSlots:count])
		count = failureWindowSlots
	}
	var recent failureTimes
	copy(recent[:], ordered[:count])
	if count == failureWindowSlots {
		if level < maximumBackoffLevel {
			level++
		}
		delay := int64(8) << (level - 1)
		if delay > maximumBackoff {
			delay = maximumBackoff
		}
		candidate := newest + delay
		if candidate > backoffUntil {
			backoffUntil = candidate
		}
	}
	return recent, count, level, recent[0], backoffUntil, true
}

func (s *store) recordLoginFailure(ctx context.Context, loginHash [32]byte, sources [2]sourceBucket, sourceCount int, now int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "DELETE FROM login_limits WHERE expires_at<=?", now); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM source_limits WHERE expires_at<=?", now); err != nil {
		return err
	}
	if err = recordLoginBucketFailure(ctx, tx, loginHash, "login", now); err != nil {
		return err
	}
	for i := range sourceCount {
		if err = recordSourceBucketFailure(ctx, tx, sources[i], now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// recordLoginBucketFailure counts a failure of kind login, a login's at sign-in, or prompt, an account's at the prompts
// that ask for its password again. Only those of sign-in are capped: prompts have one row an account, and take none
// of sign-in's.
func recordLoginBucketFailure(ctx context.Context, tx *sql.Tx, hash [32]byte, kind string, now int64) error {
	var failures, level int
	var windowStarted, backoffUntil int64
	var encoded []byte
	var times failureTimes
	err := tx.QueryRowContext(ctx, "SELECT failures,failure_times,window_started_at,backoff_level,backoff_until FROM login_limits WHERE bucket_hash=?", hash[:]).Scan(&failures, &encoded, &windowStarted, &level, &backoffUntil)
	if err == sql.ErrNoRows {
		var count int
		if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM login_limits WHERE bucket_kind='login'").Scan(&count); err != nil {
			return err
		}
		if kind == "login" && count >= MaxLoginLimitRows {
			_, err = tx.ExecContext(ctx, "UPDATE limiter_overload SET login_saturated=1 WHERE id=1")
			return err
		}
		times, failures, level, windowStarted, backoffUntil, _ = nextFailure(failureTimes{}, 0, 0, 0, now)
		encoded = encodeFailureTimes(times)
		expiresAt := times[failures-1] + loginWindowSeconds
		_, err = tx.ExecContext(ctx, "INSERT INTO login_limits(bucket_hash,bucket_kind,failures,failure_times,window_started_at,expires_at,backoff_level,backoff_until) VALUES(?,?,?,?,?,?,?,?)", hash[:], kind, failures, encoded, windowStarted, expiresAt, level, backoffUntil)
		return err
	}
	if err != nil {
		return err
	}
	times, err = decodeFailureTimes(encoded, failures, windowStarted)
	if err != nil {
		return err
	}
	var accepted bool
	times, failures, level, windowStarted, backoffUntil, accepted = nextFailure(times, failures, level, backoffUntil, now)
	if !accepted {
		return nil
	}
	encoded = encodeFailureTimes(times)
	expiresAt := times[failures-1] + loginWindowSeconds
	_, err = tx.ExecContext(ctx, "UPDATE login_limits SET failures=?,failure_times=?,window_started_at=?,expires_at=?,backoff_level=?,backoff_until=? WHERE bucket_hash=?", failures, encoded, windowStarted, expiresAt, level, backoffUntil, hash[:])
	return err
}

func recordSourceBucketFailure(ctx context.Context, tx *sql.Tx, bucket sourceBucket, now int64) error {
	var failures, level int
	var windowStarted, backoffUntil, lastSeenAt int64
	var encoded []byte
	var times failureTimes
	err := tx.QueryRowContext(ctx, "SELECT failures,failure_times,window_started_at,backoff_level,backoff_until,last_seen_at FROM source_limits WHERE bucket_hash=?", bucket.hash[:]).Scan(&failures, &encoded, &windowStarted, &level, &backoffUntil, &lastSeenAt)
	if err == sql.ErrNoRows {
		var count int
		if err = tx.QueryRowContext(ctx, bucket.side.rows()).Scan(&count); err != nil {
			return err
		}
		if count >= MaxSourceLimitRows {
			_, err = tx.ExecContext(ctx, "UPDATE limiter_overload SET "+bucket.side.flag+"=1 WHERE id=1")
			return err
		}
		times, failures, level, windowStarted, backoffUntil, _ = nextFailure(failureTimes{}, 0, 0, 0, now)
		encoded = encodeFailureTimes(times)
		lastSeenAt = times[failures-1]
		expiresAt := lastSeenAt + sourceExpirySeconds
		_, err = tx.ExecContext(ctx, "INSERT INTO source_limits(bucket_hash,bucket_kind,failures,failure_times,window_started_at,backoff_level,backoff_until,last_seen_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)", bucket.hash[:], bucket.kind, failures, encoded, windowStarted, level, backoffUntil, lastSeenAt, expiresAt)
		return err
	}
	if err != nil {
		return err
	}
	times, err = decodeFailureTimes(encoded, failures, windowStarted)
	if err != nil {
		return err
	}
	var accepted bool
	times, failures, level, windowStarted, backoffUntil, accepted = nextFailure(times, failures, level, backoffUntil, now)
	if !accepted {
		return nil
	}
	encoded = encodeFailureTimes(times)
	latestFailureAt := times[failures-1]
	if lastSeenAt < latestFailureAt {
		lastSeenAt = latestFailureAt
	}
	expiresAt := lastSeenAt + sourceExpirySeconds
	_, err = tx.ExecContext(ctx, "UPDATE source_limits SET failures=?,failure_times=?,window_started_at=?,backoff_level=?,backoff_until=?,last_seen_at=?,expires_at=? WHERE bucket_hash=?", failures, encoded, windowStarted, level, backoffUntil, lastSeenAt, expiresAt, bucket.hash[:])
	return err
}

func (s *store) recordLoginSuccess(ctx context.Context, loginHash [32]byte, now int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "DELETE FROM login_limits WHERE bucket_hash=?", loginHash[:]); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM login_limits WHERE expires_at<=?", now); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM source_limits WHERE expires_at<=?", now); err != nil {
		return err
	}
	var loginRows, sourceRows int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM login_limits WHERE bucket_kind='login'").Scan(&loginRows); err != nil {
		return err
	}
	if err = tx.QueryRowContext(ctx, passwordSide.rows()).Scan(&sourceRows); err != nil {
		return err
	}
	loginFree, sourceFree := 0, 0
	if loginRows < MaxLoginLimitRows {
		loginFree = 1
	}
	if sourceRows < MaxSourceLimitRows {
		sourceFree = 1
	}
	if loginFree == 1 || sourceFree == 1 {
		if _, err = tx.ExecContext(ctx, "UPDATE limiter_overload SET login_saturated=CASE WHEN ? THEN 0 ELSE login_saturated END,source_saturated=CASE WHEN ? THEN 0 ELSE source_saturated END WHERE id=1", loginFree, sourceFree); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// BeginProviderSignIn refuses a sign-in through the provider from source while its failures limit it: ErrRateLimited.
func (s *store) BeginProviderSignIn(ctx context.Context, source string) error {
	return s.limitProvider(ctx, source, func(tx *sql.Tx, sources []sourceBucket, now int64) (bool, error) {
		return sourcesLimited(ctx, tx, providerSide, sources, now)
	})
}

// ProviderSignInFailed counts a failed sign-in through the provider against source.
func (s *store) ProviderSignInFailed(ctx context.Context, source string) error {
	return s.limitProvider(ctx, source, func(tx *sql.Tx, sources []sourceBucket, now int64) (bool, error) {
		for _, bucket := range sources {
			if err := recordSourceBucketFailure(ctx, tx, bucket, now); err != nil {
				return false, err
			}
		}
		return false, nil
	})
}

// limitProvider runs fn on the live buckets of source, and returns ErrRateLimited when it reports a limit.
func (s *store) limitProvider(ctx context.Context, source string, fn func(tx *sql.Tx, sources []sourceBucket, now int64) (bool, error)) error {
	sources, count, err := s.sourceBucketsOf(providerSide, source)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	if err = dropOldLimits(ctx, tx, now); err != nil {
		return err
	}
	limited, err := fn(tx, sources[:count], now)
	if err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if limited {
		return ErrRateLimited
	}
	return nil
}

// beginPrompt refuses a password prompt of the account in bucket while its wrong answers limit it.
func (s *store) beginPrompt(ctx context.Context, bucket [32]byte, clock func() time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := clock().Unix()
	if err = dropOldLimits(ctx, tx, now); err != nil {
		return err
	}
	var backoffUntil int64
	err = tx.QueryRowContext(ctx, "SELECT backoff_until FROM login_limits WHERE bucket_hash=?", bucket[:]).Scan(&backoffUntil)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if backoffUntil > now {
		return ErrRateLimited
	}
	return nil
}

// recordPrompt counts a wrong answer at a password prompt, or clears the count after a right one.
func (s *store) recordPrompt(ctx context.Context, bucket [32]byte, valid bool, now int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if valid {
		_, err = tx.ExecContext(ctx, "DELETE FROM login_limits WHERE bucket_hash=?", bucket[:])
	} else {
		err = recordLoginBucketFailure(ctx, tx, bucket, "prompt", now)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}
