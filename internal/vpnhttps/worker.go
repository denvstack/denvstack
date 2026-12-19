package vpnhttps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/denvstack/denvstack/internal/fsutil"
	"github.com/denvstack/denvstack/internal/wsrelay"
)

// Tunnel is one open connection to the relay (wsrelay.Conn in production).
type Tunnel interface {
	WriteDatagram(p []byte) error
	ReadDatagram(idle time.Duration) ([]byte, error)
	Close(code int) error
	Abort()
}

// Timing of the worker. The relay allows 30 upgrade requests a minute from
// one address; with these values the worker makes at most a few.
const (
	backoffMin   = 2 * time.Second
	backoffMax   = 60 * time.Second
	stableAfter  = 30 * time.Second // a connection this old resets the back-off
	readIdle     = 50 * time.Second // the relay pings every 30 s; silence this long = dead
	sleepGap     = 30 * time.Second // the state timer was this late: the computer slept
	idleClose    = 5 * time.Minute  // no datagram either way: close, reconnect on demand
	pendingMax   = 16               // datagrams kept while a connection is being opened
	pendingFresh = 5 * time.Second
	stateEvery   = 2 * time.Second
	// StateFresh is how recent a state file must be for its worker to count
	// as running.
	StateFresh = 15 * time.Second
)

// State is what the worker writes to FileState for `status`. No secret.
type State struct {
	Version   string `json:"version"`
	PID       int    `json:"pid"`
	StartedAt string `json:"started_at"`
	UpdatedAt string `json:"updated_at"`
	StoppedAt string `json:"stopped_at,omitempty"`
	Listen    string `json:"listen"`
	Relay     string `json:"relay"`
	Target    string `json:"target"`
	MTU       int    `json:"mtu"`

	Connected      bool   `json:"connected"`
	ConnectedSince string `json:"connected_since,omitempty"`
	LastError      string `json:"last_error,omitempty"`
	LastErrorAt    string `json:"last_error_at,omitempty"`
	NextAttemptAt  string `json:"next_attempt_at,omitempty"`
	Connects       int64  `json:"connects"`
	Reconnects     int64  `json:"reconnects"`
	DialFailures   int64  `json:"dial_failures"`

	SentDatagrams     int64  `json:"sent_datagrams"`
	SentBytes         int64  `json:"sent_bytes"`
	ReceivedDatagrams int64  `json:"received_datagrams"`
	ReceivedBytes     int64  `json:"received_bytes"`
	LastSentAt        string `json:"last_sent_at,omitempty"`
	LastReceivedAt    string `json:"last_received_at,omitempty"`
}

// ReadState reads a state file.
func ReadState(path string) (*State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := &State{}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, err
	}
	return s, nil
}

// Running reports whether the state belongs to a live worker: not stopped,
// refreshed recently and its process exists.
func (s *State) Running(now time.Time) bool {
	if s == nil || s.StoppedAt != "" || s.PID <= 0 {
		return false
	}
	t, err := time.Parse(time.RFC3339, s.UpdatedAt)
	if err != nil || now.Sub(t) > StateFresh {
		return false
	}
	return PIDAlive(s.PID)
}

// ErrAddrInUse means the local UDP port is taken.
var ErrAddrInUse = errors.New("the local UDP port is already in use")

// Worker carries datagrams between a loopback UDP socket and the relay.
type Worker struct {
	Params  Params
	Listen  netip.AddrPort // must be a loopback address
	Version string
	// StatePath and StopPath may be empty (no state file, no stop file).
	StatePath string
	StopPath  string
	Logf      func(format string, args ...any)
	// Dial opens a tunnel; nil dials the relay in Params.
	Dial func(ctx context.Context) (Tunnel, error)
	// TLS and proxy hooks for the default Dial.
	Relay wsrelay.Config

	// Test hooks; zero values use the constants above.
	BackoffMin, BackoffMax, StableAfter, ReadIdle, IdleClose, StateEvery time.Duration
	// Ready, when set, receives the bound address once the socket is open.
	Ready chan<- netip.AddrPort

	sentD, sentB, recvD, recvB atomic.Int64
	lastSent, lastRecv         atomic.Int64 // unix nanoseconds
	lastSrc                    atomic.Pointer[netip.AddrPort]

	mu sync.Mutex
	st State
}

type datagram struct {
	data []byte
	at   time.Time
}

type dialResult struct {
	t   Tunnel
	err error
}

type readerExit struct {
	t   Tunnel
	err error
}

func orDur(v, d time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return d
}

func (w *Worker) logf(format string, args ...any) {
	if w.Logf != nil {
		w.Logf(format, args...)
	}
}

// IsAddrInUse reports whether err is "address already in use" on any system.
func IsAddrInUse(err error) bool {
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	var en syscall.Errno
	return errors.As(err, &en) && uintptr(en) == 10048 // WSAEADDRINUSE
}

// CheckListen says whether addr may be used: a loopback address only, so the
// tunnel entrance is never offered to the network.
func CheckListen(addr netip.AddrPort) error {
	if !addr.IsValid() || !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return errors.New("the listen address must be a loopback address with a port, for example 127.0.0.1:51820")
	}
	return nil
}

// Run binds the UDP socket and works until ctx ends or the stop file
// appears. It returns nil on a requested stop.
func (w *Worker) Run(ctx context.Context) error {
	if !w.Listen.IsValid() || !w.Listen.Addr().IsLoopback() {
		return CheckListen(netip.AddrPort{})
	}
	target, err := w.Params.TargetAddr()
	if err != nil {
		return err
	}
	udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(w.Listen))
	if err != nil {
		if IsAddrInUse(err) {
			return ErrAddrInUse
		}
		return fmt.Errorf("cannot listen on UDP %s: %w", w.Listen, err)
	}
	defer udp.Close()
	bound := udp.LocalAddr().(*net.UDPAddr).AddrPort()
	if w.StopPath != "" {
		_ = os.Remove(w.StopPath) // a stop request left over from an earlier worker
	}

	dial := w.Dial
	if dial == nil {
		rc := w.Relay
		rc.Host, rc.Port, rc.PathPrefix, rc.Target = w.Params.Host, w.Params.Port, w.Params.PathPrefix, target
		if rc.UserAgent == "" {
			rc.UserAgent = "denvstack-cli/" + w.Version
		}
		if rc.Proxy == nil && w.Params.Proxy != "" {
			pu, err := w.Params.ProxyURL()
			if err != nil {
				return err
			}
			rc.Proxy = func(*http.Request) (*url.URL, error) { return pu, nil }
		}
		dial = func(ctx context.Context) (Tunnel, error) {
			c, err := wsrelay.Dial(ctx, rc)
			if err != nil {
				return nil, err
			}
			return c, nil
		}
	}
	bMin, bMax := orDur(w.BackoffMin, backoffMin), orDur(w.BackoffMax, backoffMax)
	stable, rIdle := orDur(w.StableAfter, stableAfter), orDur(w.ReadIdle, readIdle)
	iClose, sEvery := orDur(w.IdleClose, idleClose), orDur(w.StateEvery, stateEvery)

	now := time.Now()
	w.mu.Lock()
	w.st = State{Version: w.Version, PID: os.Getpid(), StartedAt: now.UTC().Format(time.RFC3339),
		Listen: bound.String(), Relay: w.Params.RelayURL(), Target: w.Params.Target, MTU: w.Params.MTU}
	w.mu.Unlock()
	w.writeState()
	w.logf("listening on UDP %s; relay %s", bound, w.Params.RelayURL())
	if w.Ready != nil {
		w.Ready <- bound
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	out := make(chan datagram, 64)
	go func() { // local UDP -> out
		buf := make([]byte, 65535)
		for {
			n, src, err := udp.ReadFromUDPAddrPort(buf)
			if err != nil {
				if ctx.Err() == nil {
					w.logf("the local UDP socket failed: %v", err)
					cancel()
				}
				return
			}
			src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
			if !src.Addr().IsLoopback() {
				continue
			}
			w.lastSrc.Store(&src)
			d := datagram{data: append([]byte(nil), buf[:n]...), at: time.Now()}
			select {
			case out <- d:
			default: // the relay is slower than the sender: drop, as UDP does
			}
		}
	}()

	var (
		conn        Tunnel
		connAt      time.Time
		dialing     bool
		pending     []datagram
		backoff     time.Duration
		nextAttempt time.Time
		retry       = time.NewTimer(time.Hour)
		dialDone    = make(chan dialResult, 1)
		readDone    = make(chan readerExit, 4)
		lastAct     time.Time
		ticker      = time.NewTicker(sEvery)
		lastTick    = time.Now()
	)
	retry.Stop()
	defer retry.Stop()
	defer ticker.Stop()

	startDial := func() {
		dialing = true
		w.setState(func(s *State) { s.NextAttemptAt = "" })
		go func() {
			t, err := dial(ctx)
			dialDone <- dialResult{t, err}
		}()
	}
	failed := func(err error, at time.Time) {
		// Grow the back-off; a refusal that will not heal by itself (wrong
		// settings, rate limit) goes straight to the longest wait.
		var ue *wsrelay.UpgradeError
		switch {
		case errors.As(err, &ue) && (ue.Status == 400 || ue.Status == 404 || ue.Status == 429):
			backoff = bMax
		case backoff == 0:
			backoff = bMin
		default:
			backoff = min(backoff*2, bMax)
		}
		wait := time.Duration(float64(backoff) * (0.75 + rand.Float64()/2))
		nextAttempt = at.Add(wait)
		w.setState(func(s *State) {
			s.Connected, s.ConnectedSince = false, ""
			s.LastError, s.LastErrorAt = err.Error(), at.UTC().Format(time.RFC3339)
			s.NextAttemptAt = nextAttempt.UTC().Format(time.RFC3339)
		})
		w.logf("%v; next attempt in %s", err, wait.Round(time.Second))
	}
	send := func(d datagram) bool {
		if err := conn.WriteDatagram(d.data); err != nil {
			return false
		}
		w.sentD.Add(1)
		w.sentB.Add(int64(len(d.data)))
		w.lastSent.Store(time.Now().UnixNano())
		lastAct = time.Now()
		return true
	}
	drop := func(err error) { // the open connection is gone
		c := conn
		conn = nil
		c.Abort()
		at := time.Now()
		if at.Sub(connAt) >= stable {
			backoff = 0
		}
		failed(err, at)
	}
	stop := func() error {
		if conn != nil {
			_ = conn.Close(wsrelay.CloseNormal)
		}
		cancel()
		w.setState(func(s *State) {
			s.Connected, s.ConnectedSince, s.NextAttemptAt = false, "", ""
			s.StoppedAt = time.Now().UTC().Format(time.RFC3339)
		})
		w.writeState()
		w.logf("stopped")
		return nil
	}

	for {
		select {
		case <-ctx.Done():
			return stop()

		case d := <-out:
			if conn != nil {
				if !send(d) {
					drop(errors.New("the connection to the relay broke while sending"))
				}
				continue
			}
			if len(pending) == pendingMax {
				pending = pending[1:]
			}
			pending = append(pending, d)
			if dialing {
				continue
			}
			if wait := time.Until(nextAttempt); wait > 0 {
				retry.Reset(wait)
			} else {
				startDial()
			}

		case <-retry.C:
			if conn == nil && !dialing {
				startDial()
			}

		case r := <-dialDone:
			dialing = false
			if r.err != nil {
				if ctx.Err() != nil {
					return stop()
				}
				w.setState(func(s *State) { s.DialFailures++ })
				failed(r.err, time.Now())
				pending = pending[:0]
				continue
			}
			conn, connAt, lastAct = r.t, time.Now(), time.Now()
			w.setState(func(s *State) {
				s.Connected, s.ConnectedSince = true, connAt.UTC().Format(time.RFC3339)
				s.NextAttemptAt = ""
				s.Connects++
				if s.Connects > 1 {
					s.Reconnects++
				}
			})
			w.logf("connected to the relay")
			go func(t Tunnel) { // relay -> local UDP
				for {
					p, err := t.ReadDatagram(rIdle)
					if err != nil {
						readDone <- readerExit{t, err}
						return
					}
					src := w.lastSrc.Load()
					if src == nil {
						continue
					}
					if _, err := udp.WriteToUDPAddrPort(p, *src); err == nil {
						w.recvD.Add(1)
						w.recvB.Add(int64(len(p)))
						w.lastRecv.Store(time.Now().UnixNano())
					}
				}
			}(conn)
			for _, d := range pending {
				if time.Since(d.at) <= pendingFresh && conn != nil && !send(d) {
					drop(errors.New("the connection to the relay broke while sending"))
				}
			}
			pending = pending[:0]

		case e := <-readDone:
			if e.t != conn { // an older connection, already replaced or closed
				continue
			}
			err := e.err
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				err = errors.New("the relay went silent")
			} else if _, ok := err.(*wsrelay.CloseError); !ok && !errors.Is(err, wsrelay.ErrProtocol) {
				err = fmt.Errorf("the connection to the relay was lost: %w", err)
			}
			drop(err)

		case <-ticker.C:
			if w.StopPath != "" {
				if _, err := os.Stat(w.StopPath); err == nil {
					_ = os.Remove(w.StopPath)
					return stop()
				}
			}
			tick := time.Now()
			if conn != nil && slept(lastTick, tick, sEvery) {
				// After a suspend the TCP connection is dead but may look
				// alive for a long time: open a new one on the next packet.
				c := conn
				conn = nil
				c.Abort()
				backoff, nextAttempt = 0, time.Time{}
				w.setState(func(s *State) { s.Connected, s.ConnectedSince = false, "" })
				w.logf("the computer was asleep; the connection to the relay will be opened again")
			}
			lastTick = tick
			if conn != nil {
				if lr := w.lastRecv.Load(); lr > lastAct.UnixNano() {
					lastAct = time.Unix(0, lr)
				}
				if time.Since(lastAct) > iClose {
					// Nothing to carry: free the relay's side. The next
					// datagram opens a new connection.
					c := conn
					conn = nil
					_ = c.Close(wsrelay.CloseNormal)
					backoff, nextAttempt = 0, time.Time{}
					w.setState(func(s *State) { s.Connected, s.ConnectedSince = false, "" })
					w.logf("idle; closed the connection to the relay")
				}
			}
			w.writeState()
		}
	}
}

// slept reports whether the wall clock moved much further between two timer
// ticks than the timer's period: the computer was suspended. Wall-clock
// readings are compared, because the monotonic clock stops during a suspend.
func slept(prev, now time.Time, every time.Duration) bool {
	return now.Round(0).Sub(prev.Round(0)) > max(sleepGap, 10*every)
}

func (w *Worker) setState(f func(*State)) {
	w.mu.Lock()
	f(&w.st)
	w.mu.Unlock()
}

// Snapshot returns the current state with the counters filled in.
func (w *Worker) Snapshot() State {
	w.mu.Lock()
	s := w.st
	w.mu.Unlock()
	s.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	s.SentDatagrams, s.SentBytes = w.sentD.Load(), w.sentB.Load()
	s.ReceivedDatagrams, s.ReceivedBytes = w.recvD.Load(), w.recvB.Load()
	if t := w.lastSent.Load(); t > 0 {
		s.LastSentAt = time.Unix(0, t).UTC().Format(time.RFC3339)
	}
	if t := w.lastRecv.Load(); t > 0 {
		s.LastReceivedAt = time.Unix(0, t).UTC().Format(time.RFC3339)
	}
	return s
}

func (w *Worker) writeState() {
	if w.StatePath == "" {
		return
	}
	s := w.Snapshot()
	data, err := json.MarshalIndent(&s, "", "  ")
	if err != nil {
		return
	}
	_ = fsutil.WriteFileAtomic(w.StatePath, append(data, '\n'), 0o600)
}
