package postgres

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// This helper has no listener, goroutine, credential, SQL log or payload history.
// pgx v5.11.0 tx.go:191 and conn.go:525 send Commit as Q/"commit\x00".
// pgconn.Config.DialFunc is the supported real-net.Conn injection seam. Startup
// and authentication pass through untouched; parsing starts ONLY at a synchronized
// test transaction's Commit boundary. The only withheld query bytes are a count
// of bytes matching the public constant below, never arbitrary query/auth bytes.
const cuCommit = "commit\x00"
const cuMaxFrame = 64 * 1024

var cuFault = errors.New("fixture transport interrupted")
var cuProtocol = errors.New("fixture protocol refused")

type cuCut uint8

const (
	cuBefore cuCut = iota
	cuResponse
)

type cuConn struct {
	net.Conn
	mu           sync.Mutex
	armed        bool
	ctx          context.Context
	mode         cuCut
	deadline     time.Time
	readDeadline time.Time
	changed      chan struct{}
	closed       chan struct{}
	closeOnce    sync.Once
	reached      chan struct{}
	release      chan struct{}
	writeReady   chan struct{}
	readyOnce    sync.Once
	forwarded    atomic.Bool
	verified     atomic.Bool
	// Write is single-writer, like net.Conn's pgx caller. Headers are not payload.
	header    [5]byte
	hn        int
	remaining int
	candidate bool
	matched   int
}

func cuWrap(c net.Conn) *cuConn {
	return &cuConn{Conn: c, changed: make(chan struct{}), closed: make(chan struct{}), reached: make(chan struct{}), release: make(chan struct{}), writeReady: make(chan struct{})}
}
func (c *cuConn) arm(ctx context.Context, mode cuCut) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.armed || ctx == nil {
		return cuProtocol
	}
	c.ctx, c.mode, c.armed = ctx, mode, true
	return nil
}
func (c *cuConn) Close() error {
	var err error
	c.closeOnce.Do(func() { close(c.closed); err = c.Conn.Close() })
	return err
}
func (c *cuConn) SetWriteDeadline(d time.Time) error {
	c.mu.Lock()
	c.deadline = d
	close(c.changed)
	c.changed = make(chan struct{})
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(d)
}
func (c *cuConn) SetReadDeadline(d time.Time) error {
	c.mu.Lock()
	c.readDeadline = d
	close(c.changed)
	c.changed = make(chan struct{})
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(d)
}
func (c *cuConn) SetDeadline(d time.Time) error {
	if err := c.SetWriteDeadline(d); err != nil {
		return err
	}
	return c.SetReadDeadline(d)
}
func (c *cuConn) wait() error { return c.waitFor(c.release, false) }
func (c *cuConn) waitFor(signal <-chan struct{}, read bool) error {
	for {
		c.mu.Lock()
		ctx, d, changed := c.ctx, c.deadline, c.changed
		if read {
			d = c.readDeadline
		}
		c.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return err
		}
		if !d.IsZero() && !time.Now().Before(d) {
			return os.ErrDeadlineExceeded
		}
		var timer *time.Timer
		var timeout <-chan time.Time
		if !d.IsZero() {
			timer = time.NewTimer(time.Until(d))
			timeout = timer.C
		}
		var err error
		retry := false
		select {
		case <-signal:
		case <-ctx.Done():
			err = ctx.Err()
		case <-c.closed:
			err = cuFault
		case <-timeout:
			err = os.ErrDeadlineExceeded
		case <-changed:
			retry = true
		}
		if timer != nil {
			timer.Stop()
		}
		if !retry {
			if err != nil {
				return err
			}
			if e := ctx.Err(); e != nil {
				return e
			}
			select {
			case <-c.closed:
				return cuFault
			default:
			}
			c.mu.Lock()
			d = c.deadline
			if read {
				d = c.readDeadline
			}
			c.mu.Unlock()
			if !d.IsZero() && !time.Now().Before(d) {
				return os.ErrDeadlineExceeded
			}
			return nil
		}
	}
}
func cuWriteAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if n < 0 || n > len(p) {
			return cuProtocol
		}
		p = p[n:]
		if err != nil {
			return cuFault
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
	return nil
}
func (c *cuConn) Write(p []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, cuFault
	default:
	}
	c.mu.Lock()
	armed := c.armed
	c.mu.Unlock()
	if !armed {
		return c.Conn.Write(p)
	}
	// A failure makes this connection terminal. Counts include accepted header and
	// canonical-prefix bytes buffered in earlier calls; never claim >len(p).
	for i, b := range p {
		if c.hn < 5 {
			c.header[c.hn] = b
			c.hn++
			if c.hn < 5 {
				continue
			}
			length := binary.BigEndian.Uint32(c.header[1:])
			if length < 4 || length > cuMaxFrame {
				_ = c.Close()
				return i + 1, cuProtocol
			}
			c.remaining = int(length) - 4
			c.candidate = c.header[0] == 'Q' && c.remaining == len(cuCommit)
			c.matched = 0
			if !c.candidate {
				if err := cuWriteAll(c.Conn, c.header[:]); err != nil {
					_ = c.Close()
					return i + 1, err
				}
			}
			if c.remaining == 0 {
				c.hn = 0
			}
			continue
		}
		if c.candidate && b != cuCommit[c.matched] {
			// Reconstruct only the known constant prefix; retain no non-COMMIT query.
			if err := cuWriteAll(c.Conn, c.header[:]); err != nil {
				_ = c.Close()
				return i + 1, err
			}
			if err := cuWriteAll(c.Conn, []byte(cuCommit[:c.matched])); err != nil {
				_ = c.Close()
				return i + 1, err
			}
			c.candidate = false
		}
		if c.candidate {
			c.matched++
		} else if err := cuWriteAll(c.Conn, []byte{b}); err != nil {
			_ = c.Close()
			return i + 1, err
		}
		c.remaining--
		if c.remaining != 0 {
			continue
		}
		c.hn = 0
		if !c.candidate {
			continue
		}
		close(c.reached)
		if err := c.wait(); err != nil {
			_ = c.Close()
			c.readyOnce.Do(func() { close(c.writeReady) })
			return i + 1, err
		}
		if c.mode == cuBefore {
			_ = c.Close()
			c.readyOnce.Do(func() { close(c.writeReady) })
			return i + 1, cuFault
		}
		if err := cuWriteAll(c.Conn, c.header[:]); err != nil {
			_ = c.Close()
			c.readyOnce.Do(func() { close(c.writeReady) })
			return i + 1, err
		}
		if err := cuWriteAll(c.Conn, []byte(cuCommit)); err != nil {
			_ = c.Close()
			c.readyOnce.Do(func() { close(c.writeReady) })
			return i + 1, err
		}
		c.forwarded.Store(true)
		c.readyOnce.Do(func() { close(c.writeReady) })
		// No second query may be coalesced behind the armed COMMIT.
		if i+1 != len(p) {
			_ = c.Close()
			return i + 1, cuProtocol
		}
	}
	return len(p), nil
}
func (c *cuConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	armed := c.armed
	c.mu.Unlock()
	if !armed {
		return c.Conn.Read(p)
	}
	// Includes pgconn's deadlock-avoidance background reader, which may start
	// while Write is held at our barrier. SyncConn before arm rules out old reads.
	if c.waitFor(c.writeReady, true) != nil {
		_ = c.Close()
		return 0, cuFault
	}
	if !c.forwarded.Load() {
		return 0, cuFault
	}
	err := cuReadCommitSuccess(c.Conn)
	if err == nil {
		c.verified.Store(true)
	}
	_ = c.Close()
	// Never let pgx see CommandComplete or ReadyForQuery, even when the real
	// server has acknowledged commit. This is a real driver Commit failure.
	if err != nil {
		return 0, cuProtocol
	}
	return 0, cuFault
}

// Bound both frame length and total frames/bytes. Compare C/COMMIT and Z/idle
// incrementally; skip NoticeResponse without retaining its contents. Any E,
// ROLLBACK, bad ordering, unknown message or truncated stream is not success.
func cuReadCommitSuccess(r io.Reader) error {
	complete := false
	total := 0
	var h [5]byte
	var scratch [256]byte
	for frames := 0; frames < 16; frames++ {
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return cuProtocol
		}
		length := binary.BigEndian.Uint32(h[1:])
		if length < 4 || length > cuMaxFrame {
			return cuProtocol
		}
		n := int(length) - 4
		total += n + 5
		if total > cuMaxFrame {
			return cuProtocol
		}
		switch h[0] {
		case 'C':
			if complete || n != len("COMMIT\x00") {
				return cuProtocol
			}
			for _, want := range []byte("COMMIT\x00") {
				var b [1]byte
				if _, err := io.ReadFull(r, b[:]); err != nil || b[0] != want {
					return cuProtocol
				}
			}
			complete = true
		case 'Z':
			var b [1]byte
			if !complete || n != 1 {
				return cuProtocol
			}
			if _, err := io.ReadFull(r, b[:]); err != nil || b[0] != 'I' {
				return cuProtocol
			}
			return nil
		case 'N':
			for n > 0 {
				k := min(n, len(scratch))
				if _, err := io.ReadFull(r, scratch[:k]); err != nil {
					return cuProtocol
				}
				clear(scratch[:k])
				n -= k
			}
		default:
			return cuProtocol
		}
	}
	return cuProtocol
}

// Test recovery policy: absence alone cannot establish abort. A failed observer
// leaves the outcome unresolved and must not invoke any recovery/new-ID command.
func cuRecoveryReady(observationErr error, backendGone bool) bool {
	return observationErr == nil && backendGone
}

// This tests the pinned ACTUAL pgx driver against in-memory protocol bytes,
// not PostgreSQL or a Unix server. It checks our seam without live effects.
func TestCommitUnknownTransportDriverCommit(t *testing.T) {
	if os.Getenv("PADDOCK_COMMIT_UNKNOWN_SYNTHETIC") != "credential-filtered" {
		t.Skip("synthetic driver check requires credential-filtered process environment")
	}
	for _, mode := range []cuCut{cuBefore, cuResponse} {
		script := cuFrame('R', string([]byte{0, 0, 0, 0})) // AuthenticationOk, no password.
		script = append(script, cuFrame('Z', "I")...)
		script = append(script, cuFrame('C', "BEGIN\x00")...)
		script = append(script, cuFrame('Z', "T")...)
		script = append(script, cuFrame('C', "COMMIT\x00")...)
		script = append(script, cuFrame('Z', "I")...)
		fake := cuFake(script, 0)
		fake.readChunk = 1 // No future-response read-ahead.
		wire := cuWrap(fake)
		// Run only under a credential-filtered process environment. Explicit
		// passfile avoids pgx's default password-file access even with empty auth.
		cfg, e := pgx.ParseConfig("host=/paddock-offline-fixture port=5432 user=fixture dbname=fixture sslmode=disable passfile=" + os.DevNull)
		cuRequire(t, e == nil)
		cuRequire(t, cfg.Password == "" && cfg.TLSConfig == nil && len(cfg.Fallbacks) == 0 && len(cfg.RuntimeParams) == 0 && cfg.ValidateConnect == nil)
		cfg.Tracer = nil
		var lookups, dials atomic.Int32
		var unexpected atomic.Bool
		cfg.LookupFunc = func(context.Context, string) ([]string, error) { lookups.Add(1); return nil, cuProtocol }
		cfg.DialFunc = func(_ context.Context, network, address string) (net.Conn, error) {
			attempt := dials.Add(1)
			if network != "unix" || address != filepath.Join("/paddock-offline-fixture", ".s.PGSQL.")+"5432" {
				unexpected.Store(true)
				return nil, cuProtocol
			}
			// pgx asyncClose attempts CancelRequest twice for Unix sockets.
			// Refuse BOTH here; no second connection or cancellation packet.
			if attempt != 1 {
				return nil, cuProtocol
			}
			return wire, nil // In-memory bytes only, no OS dial of any kind.
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		conn, e := pgx.ConnectConfig(ctx, cfg)
		cuRequire(t, e == nil && lookups.Load() == 0 && dials.Load() == 1)
		tx, e := conn.Begin(ctx)
		cuRequire(t, e == nil)
		cuRequire(t, conn.PgConn().SyncConn(ctx) == nil)
		before := fake.output.Len()
		cuRequire(t, wire.arm(ctx, mode) == nil)
		close(wire.release)
		e = tx.Commit(ctx)
		cuRequire(t, e != nil && conn.IsClosed())
		if mode == cuBefore {
			cuRequire(t, fake.output.Len() == before && !wire.forwarded.Load() && !wire.verified.Load())
		} else {
			cuRequire(t, bytes.Equal(fake.output.Bytes()[before:], cuFrame('Q', cuCommit)) && wire.forwarded.Load() && wire.verified.Load())
		}
		_ = conn.Close(ctx)
		select {
		case <-conn.PgConn().CleanupDone():
		case <-ctx.Done():
			t.Fatal("fixture synthetic cleanup timed out")
		}
		cuRequire(t, lookups.Load() == 0 && dials.Load() == 3 && !unexpected.Load())
		cancel()
	}
}

func TestCommitUnknownTransportRecoveryUnavailable(t *testing.T) {
	cuRequire(t, !cuRecoveryReady(cuFault, true))
	cuRequire(t, !cuRecoveryReady(nil, false))
	cuRequire(t, cuRecoveryReady(nil, true))
}

// Fake I/O only: no Unix socket, listener, PostgreSQL or net.Pipe is created.
type cuFakeConn struct {
	input         *bytes.Reader
	output        bytes.Buffer
	chunk         int
	readChunk     int
	zero          bool
	fail          bool
	closed        atomic.Bool
	readDeadline  time.Time
	writeDeadline time.Time
}

func (f *cuFakeConn) Read(p []byte) (int, error) {
	if f.closed.Load() {
		return 0, net.ErrClosed
	}
	if !f.readDeadline.IsZero() && !time.Now().Before(f.readDeadline) {
		return 0, os.ErrDeadlineExceeded
	}
	chunk := f.chunk
	if f.readChunk > 0 {
		chunk = f.readChunk
	}
	if chunk > 0 && len(p) > chunk {
		p = p[:chunk]
	}
	return f.input.Read(p)
}
func (f *cuFakeConn) Write(p []byte) (int, error) {
	if f.closed.Load() {
		return 0, net.ErrClosed
	}
	if f.zero {
		return 0, nil
	}
	if f.fail {
		return 0, cuFault
	}
	if f.chunk > 0 && len(p) > f.chunk {
		p = p[:f.chunk]
	}
	return f.output.Write(p)
}
func (f *cuFakeConn) Close() error { f.closed.Store(true); return nil }
func (f *cuFakeConn) LocalAddr() net.Addr {
	return &net.UnixAddr{Name: "/paddock-offline-fixture/client", Net: "unix"}
}
func (f *cuFakeConn) RemoteAddr() net.Addr {
	return &net.UnixAddr{Name: "/paddock-offline-fixture/server", Net: "unix"}
}
func (f *cuFakeConn) SetDeadline(d time.Time) error {
	f.readDeadline = d
	f.writeDeadline = d
	return nil
}
func (f *cuFakeConn) SetReadDeadline(d time.Time) error  { f.readDeadline = d; return nil }
func (f *cuFakeConn) SetWriteDeadline(d time.Time) error { f.writeDeadline = d; return nil }
func cuFrame(kind byte, body string) []byte {
	b := make([]byte, 5+len(body))
	b[0] = kind
	binary.BigEndian.PutUint32(b[1:], uint32(4+len(body)))
	copy(b[5:], body)
	return b
}
func cuFake(input []byte, chunk int) *cuFakeConn {
	return &cuFakeConn{input: bytes.NewReader(input), chunk: chunk}
}
func cuRequire(t *testing.T, ok bool) {
	t.Helper()
	if !ok {
		t.Fatal("fixture offline assertion failed")
	}
}

func TestCommitUnknownTransportFraming(t *testing.T) {
	commit := cuFrame('Q', cuCommit)
	for split := 0; split <= len(commit); split++ {
		f := cuFake(nil, 1)
		c := cuWrap(f)
		cuRequire(t, c.arm(context.Background(), cuBefore) == nil)
		close(c.release)
		n, e := c.Write(commit[:split])
		if split == len(commit) {
			cuRequire(t, n == split && errors.Is(e, cuFault))
		} else {
			cuRequire(t, n == split && e == nil)
			n, e = c.Write(commit[split:])
			cuRequire(t, n == len(commit)-split && errors.Is(e, cuFault))
		}
		cuRequire(t, f.output.Len() == 0 && f.closed.Load() && !c.forwarded.Load())
	}
	// Coalesced ordinary frames, false COMMIT candidates, short underlying writes.
	ordinary := append(cuFrame('P', "opaque\x00"), cuFrame('Q', "commix\x00")...)
	ordinary = append(ordinary, cuFrame('Q', "COMMIT\x00")...) // exact pgx seam only
	ordinary = append(ordinary, cuFrame('Q', "commit;\x00")...)
	for chunk := 1; chunk <= len(ordinary); chunk++ {
		f := cuFake(nil, 1)
		c := cuWrap(f)
		cuRequire(t, c.arm(context.Background(), cuBefore) == nil)
		for pos := 0; pos < len(ordinary); {
			end := min(pos+chunk, len(ordinary))
			n, e := c.Write(ordinary[pos:end])
			cuRequire(t, e == nil && n == end-pos)
			pos = end
		}
		cuRequire(t, bytes.Equal(f.output.Bytes(), ordinary))
	}
	// Authentication/startup are never interpreted, buffered or retained.
	f := cuFake([]byte("startup"), 0)
	c := cuWrap(f)
	_, e := c.Write([]byte("opaque authentication"))
	cuRequire(t, e == nil)
	b := make([]byte, 7)
	n, e := c.Read(b)
	cuRequire(t, n == 7 && e == nil)
}
func TestCommitUnknownTransportResponse(t *testing.T) {
	success := append(cuFrame('C', "COMMIT\x00"), cuFrame('Z', "I")...)
	for chunk := 1; chunk <= len(success); chunk++ {
		input := append(cuFrame('N', "ignored"), success...)
		f := cuFake(input, chunk)
		c := cuWrap(f)
		cuRequire(t, c.arm(context.Background(), cuResponse) == nil)
		close(c.release)
		n, e := c.Write(cuFrame('Q', cuCommit))
		cuRequire(t, n == 12 && e == nil && c.forwarded.Load())
		b := []byte{99}
		n, e = c.Read(b)
		cuRequire(t, n == 0 && errors.Is(e, cuFault) && b[0] == 99 && c.verified.Load() && f.closed.Load())
		cuRequire(t, bytes.Equal(f.output.Bytes(), cuFrame('Q', cuCommit)))
	}
	for end := 0; end < len(success); end++ {
		cuRequire(t, cuReadCommitSuccess(bytes.NewReader(success[:end])) != nil)
	}
	bad := [][]byte{cuFrame('E', "refused"), cuFrame('C', "ROLLBACK\x00"), cuFrame('Z', "I"), append(cuFrame('C', "COMMIT\x00"), cuFrame('Z', "T")...), append(cuFrame('C', "COMMIT\x00"), cuFrame('C', "COMMIT\x00")...), {'C', 0, 0, 0, 3}, {'C', 255, 255, 255, 255}}
	for _, p := range bad {
		cuRequire(t, cuReadCommitSuccess(bytes.NewReader(p)) != nil)
	}
	notices := bytes.Repeat(cuFrame('N', ""), 17)
	cuRequire(t, cuReadCommitSuccess(bytes.NewReader(notices)) != nil)
}
func TestCommitUnknownTransportReadDeadline(t *testing.T) {
	for _, cancelRead := range []bool{false, true} {
		fake := cuFake(nil, 0)
		wire := cuWrap(fake)
		ctx, cancel := context.WithCancel(context.Background())
		cuRequire(t, wire.arm(ctx, cuResponse) == nil)
		done := make(chan error, 1)
		go func() {
			n, e := wire.Read(make([]byte, 1))
			if n != 0 {
				done <- cuProtocol
				return
			}
			done <- e
		}()
		if cancelRead {
			cancel()
		} else {
			cuRequire(t, wire.SetReadDeadline(time.Now().Add(-time.Second)) == nil)
		}
		select {
		case e := <-done:
			cuRequire(t, e != nil && fake.closed.Load() && !wire.verified.Load())
		case <-time.After(time.Second):
			t.Fatal("fixture read deadline timed out")
		}
		cancel()
	}
}

func TestCommitUnknownTransportCancellation(t *testing.T) {
	for _, mode := range []string{"cancel", "deadline", "close", "deadline-update"} {
		f := cuFake(nil, 1)
		c := cuWrap(f)
		ctx, cancel := context.WithCancel(context.Background())
		cuRequire(t, c.arm(ctx, cuBefore) == nil)
		done := make(chan error, 1)
		go func() { _, e := c.Write(cuFrame('Q', cuCommit)); done <- e }()
		select {
		case <-c.reached:
		case <-time.After(time.Second):
			t.Fatal("fixture barrier timed out")
		}
		switch mode {
		case "cancel":
			cancel()
		case "deadline", "deadline-update":
			cuRequire(t, c.SetWriteDeadline(time.Now().Add(-time.Second)) == nil)
		case "close":
			_ = c.Close()
		}
		select {
		case e := <-done:
			cuRequire(t, e != nil && f.closed.Load())
		case <-time.After(time.Second):
			t.Fatal("fixture cancellation timed out")
		}
		cancel()
	}
	for _, zero := range []bool{true, false} {
		f := cuFake(nil, 0)
		f.zero = zero
		f.fail = !zero
		c := cuWrap(f)
		cuRequire(t, c.arm(context.Background(), cuBefore) == nil)
		_, e := c.Write(cuFrame('P', "ordinary"))
		cuRequire(t, e != nil && f.closed.Load())
	}
	f := cuFake(nil, 0)
	c := cuWrap(f)
	cuRequire(t, c.arm(context.Background(), cuBefore) == nil)
	_, e := c.Write([]byte{'Q', 0, 0, 0, 3})
	cuRequire(t, e != nil && f.closed.Load())
}
