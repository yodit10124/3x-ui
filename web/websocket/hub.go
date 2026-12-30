// Package websocket provides a WebSocket hub for real-time updates and notifications.
package websocket

import (
	"context"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"sync"
	"sync/atomic"
	"time"
)

// MessageType identifies the kind of WebSocket message.
type MessageType string

const (
	MessageTypeStatus       MessageType = "status"
	MessageTypeTraffic      MessageType = "traffic"
	MessageTypeInbounds     MessageType = "inbounds"
	MessageTypeOutbounds    MessageType = "outbounds"
	MessageTypeNotification MessageType = "notification"
	MessageTypeXrayState    MessageType = "xray_state"
	// MessageTypeClientStats carries absolute traffic counters for the clients
	// that had activity in the latest collection window. Frontend applies these
	// in-place — far smaller than re-broadcasting the full inbound list and
	// scales to 10k+ clients without falling back to REST.
	MessageTypeClientStats MessageType = "client_stats"
	MessageTypeInvalidate  MessageType = "invalidate" // Tells frontend to re-fetch via REST (last-resort).

	// maxMessageSize caps the WebSocket payload. Beyond this the hub sends a
	// lightweight invalidate signal and the frontend re-fetches via REST.
	// 10MB lets typical 2k–8k-client deployments push directly via WS (low
	// latency); larger installs fall back to invalidate.
	maxMessageSize = 10 * 1024 * 1024 // 10MB

	enqueueTimeout    = 100 * time.Millisecond
	clientSendQueue   = 512  // ~50s of buffering for a momentarily slow browser.
	hubBroadcastQueue = 2048 // Headroom for cron-storm + admin-mutation bursts.

	// maxClientsPerSession caps live WebSocket connections per login
	// session (L-20). The UI opens one per tab, so 16 is generous for
	// real use; without a cap a single authenticated session (or a
	// stolen cookie) could open connections until memory and file
	// descriptors ran out, each holding its send queue and pumps.
	maxClientsPerSession = 16

	// minBroadcastInterval throttles per-type broadcasts so cron storms or
	// rapid mutations cannot drown the hub. Bursts within the interval are
	// dropped (not coalesced); the next broadcast outside the window delivers
	// the latest state. Only message types in throttledMessageTypes are gated —
	// heartbeat and real-time signals (status, traffic, client_stats,
	// notification, xray_state, invalidate) bypass this so they are never delayed.
	minBroadcastInterval = 250 * time.Millisecond

	// defaultSessionSweepInterval is how often the hub re-validates live
	// connections against their server-side sessions. A connection must
	// not outlive its login session (expiry), a password change or a user
	// deletion by more than this. Logout closes its connections
	// immediately (see CloseSessionClients); the sweep is the backstop
	// for the paths without an explicit close call.
	defaultSessionSweepInterval = 30 * time.Second

	// hubRestartAttempts caps panic-recovery restarts. After this many
	// consecutive failures we stop trying and log; the panel keeps running
	// (frontend falls back to REST polling) and the operator can investigate.
	hubRestartAttempts = 3
)

// NewClient builds a Client ready for hub registration. sessionID/userID
// bind the connection to the login session that established it, so the
// session's revocation (logout, password change, expiry) can close
// exactly this connection without touching the user's other sessions.
func NewClient(id, sessionID string, userID int) *Client {
	return &Client{
		ID:        id,
		SessionID: sessionID,
		UserID:    userID,
		Send:      make(chan []byte, clientSendQueue),
	}
}

// Message is the wire format sent to clients.
type Message struct {
	Type    MessageType `json:"type"`
	Payload any         `json:"payload"`
	Time    int64       `json:"time"`
}

// Client represents a single WebSocket connection.
type Client struct {
	ID string
	// SessionID/UserID bind the connection to the login session that
	// established it (see NewClient). Empty SessionID means the
	// connection predates session binding and is swept as invalid.
	SessionID string
	UserID    int
	Send      chan []byte
	closeOnce sync.Once
}

// Hub fan-outs messages to all connected clients.
//
// Registration is synchronous: Register inserts the client into the
// map under the hub lock and reports success, Unregister removes it
// the same way. The old design queued both through separate channels
// and the hub loop consumed them in select order, which left three
// holes: an unregister processed before its register left a dead
// client in the registry; a logout missed a connection still queued
// for registration; and Stop closed only registered clients while a
// queued registration was never processed and its goroutines lingered
// after an internal restart. Synchronous registration closes all
// three: the last operation wins deterministically, Register
// re-validates the session at registration time (so a logout that
// lands during the handshake is refused), and Stop refuses new
// registrations and waits for the loop to finish shutting down.
//
// Validation and insertion are one atomic decision with respect to
// revocations. A revocation that lands between Register's validation
// and its insert would otherwise miss the not-yet-registered
// connection, which would then receive broadcasts until the next
// sweep. Every revocation (CloseSessionClients, CloseUserClients,
// sweeper closes) bumps revEpoch under the hub lock — even when it
// matches no registered client, because the revocation itself, not
// the number of clients it closed, is what a concurrent registration
// must observe. Register records the epoch before validating and
// re-checks it under the lock at insert: a changed epoch means the
// validation is stale and must be redone against the revoked
// session. Either the revocation's scan sees the new client (and
// closes it) or the registration sees the revocation (and is
// refused) — there is no ordering in which a revoked session's
// connection joins the broadcast set. Merely re-validating once
// before the insert would leave the same window open.
type Hub struct {
	clients   map[*Client]struct{}
	broadcast chan []byte
	mu        sync.RWMutex
	ctx       context.Context
	cancel    context.CancelFunc

	// revEpoch counts revocation events, guarded by mu. See the Hub
	// comment above: Register re-validates when it changed.
	revEpoch uint64
	// pumpClosed is set by Stop under mu, after the event loop
	// exits, and read by StartPumps under the same lock. Its write
	// is the barrier that orders Stop's pump wait after every
	// reservation made before it: a StartPumps that acquired the
	// lock first has already counted its pumps, and one that
	// acquires it later sees pumpClosed and is refused.
	pumpClosed bool
	// pumps counts the read/write pump goroutines of registered
	// clients; Stop waits for it, so no TCP connection or goroutine
	// outlives the shutdown.
	pumps sync.WaitGroup

	// stopped is set by Stop and refuses every later Register. It is
	// checked before validation and again under the lock at insert,
	// so a stop that lands while a registration is being validated
	// still wins.
	stopped atomic.Bool
	// started reports whether Run has begun; Stop waits for the loop
	// to exit only when it has, so stopping a never-started hub
	// cannot hang.
	started atomic.Bool
	// done closes when Run returns, i.e. after the loop has shut down
	// and closed every registered client.
	done     chan struct{}
	doneOnce sync.Once

	throttleMu    sync.Mutex
	lastBroadcast map[MessageType]time.Time

	// sessionValidator reports whether a (sessionID, userID) pair is
	// still valid. Injected by the web server (it is the same
	// server-side session check HTTP auth uses); nil disables sweeping.
	// Kept behind a mutex because it is set once at startup while the
	// hub loop reads it on every sweep.
	validatorMu      sync.RWMutex
	sessionValidator func(sessionID string, userID int) bool
	// sweepIntervalNs is the session-sweep period in nanoseconds
	// (atomic: set at startup or by tests, read by the hub loop).
	sweepIntervalNs atomic.Int64
}

// NewHub creates a hub. Call Run in a goroutine to start its event loop.
func NewHub() *Hub {
	ctx, cancel := context.WithCancel(context.Background())
	h := &Hub{
		clients:       make(map[*Client]struct{}),
		broadcast:     make(chan []byte, hubBroadcastQueue),
		ctx:           ctx,
		cancel:        cancel,
		done:          make(chan struct{}),
		lastBroadcast: make(map[MessageType]time.Time),
	}
	h.sweepIntervalNs.Store(int64(defaultSessionSweepInterval))
	return h
}

// SetSessionValidator injects the function the hub sweeper uses to decide
// whether a connection's login session is still valid. Called once by
// the web server at startup; nil disables sweeping.
func (h *Hub) SetSessionValidator(fn func(sessionID string, userID int) bool) {
	if h == nil {
		return
	}
	h.validatorMu.Lock()
	h.sessionValidator = fn
	h.validatorMu.Unlock()
}

// SetSessionSweepInterval overrides the session-sweep period (tests use
// a short interval so the sweep fires promptly). Non-positive values
// restore the default.
func (h *Hub) SetSessionSweepInterval(d time.Duration) {
	if h == nil {
		return
	}
	if d <= 0 {
		d = defaultSessionSweepInterval
	}
	h.sweepIntervalNs.Store(int64(d))
}

func (h *Hub) getSessionValidator() func(sessionID string, userID int) bool {
	if h == nil {
		return nil
	}
	h.validatorMu.RLock()
	defer h.validatorMu.RUnlock()
	return h.sessionValidator
}

func (h *Hub) getSweepInterval() time.Duration {
	if h == nil {
		return defaultSessionSweepInterval
	}
	d := time.Duration(h.sweepIntervalNs.Load())
	if d <= 0 {
		return defaultSessionSweepInterval
	}
	return d
}

// revocationEpoch reads the current revocation count.
func (h *Hub) revocationEpoch() uint64 {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.revEpoch
}

// bumpRevocationEpoch records one revocation event. Callers bump
// before scanning for clients to close: a registration racing the
// revocation must observe it even when no client is registered yet,
// because the scan would miss a connection still being validated.
func (h *Hub) bumpRevocationEpoch() {
	h.mu.Lock()
	h.revEpoch++
	h.mu.Unlock()
}

// CloseSessionClients closes every connection bound to one login
// session, e.g. on logout. The hub removes each client (closing its
// Send channel makes the write pump send a close frame and drop the
// TCP connection), so no further broadcasts reach it. Other sessions —
// including other sessions of the same user — are untouched.
func (h *Hub) CloseSessionClients(sessionID string) {
	if h == nil || sessionID == "" {
		return
	}
	h.bumpRevocationEpoch()
	h.mu.RLock()
	var targets []*Client
	for c := range h.clients {
		if c.SessionID == sessionID {
			targets = append(targets, c)
		}
	}
	h.mu.RUnlock()
	for _, c := range targets {
		h.removeClient(c)
	}
}

// CloseUserClients closes every connection of one user, e.g. on a
// password change, when all of the user's sessions are revoked at once.
func (h *Hub) CloseUserClients(userID int) {
	if h == nil || userID == 0 {
		return
	}
	h.bumpRevocationEpoch()
	h.mu.RLock()
	var targets []*Client
	for c := range h.clients {
		if c.UserID == userID {
			targets = append(targets, c)
		}
	}
	h.mu.RUnlock()
	for _, c := range targets {
		h.removeClient(c)
	}
}

// CloseAllClients closes every connection, e.g. on a database import
// that invalidates all sessions at once. Like the other revocation
// calls it bumps the revocation epoch first, so a registration racing
// the close re-validates instead of joining.
func (h *Hub) CloseAllClients() {
	if h == nil {
		return
	}
	h.bumpRevocationEpoch()
	h.mu.RLock()
	clients := make([]*Client, 0, len(h.clients))
	for c := range h.clients {
		clients = append(clients, c)
	}
	h.mu.RUnlock()
	for _, c := range clients {
		h.removeClient(c)
	}
}

// sweepSessions re-validates every live connection against its login
// session and closes the ones whose session is gone: expired, revoked
// by a password change, or belonging to a deleted user. It runs on the
// sweep ticker; logout closes its connections immediately instead, so
// the sweep is only the backstop for paths without an explicit close.
// Validation happens without holding the hub lock, so a slow check
// cannot stall broadcasts.
func (h *Hub) sweepSessions() {
	validate := h.getSessionValidator()
	if validate == nil {
		return
	}
	h.mu.RLock()
	clients := make([]*Client, 0, len(h.clients))
	for c := range h.clients {
		clients = append(clients, c)
	}
	h.mu.RUnlock()
	closedAny := false
	for _, c := range clients {
		if !validate(c.SessionID, c.UserID) {
			h.removeClient(c)
			closedAny = true
			logger.Debugf("WebSocket client %s closed: session no longer valid", c.ID)
		}
	}
	if closedAny {
		h.bumpRevocationEpoch()
	}
}

// throttledMessageTypes is the explicit allow-list of message types subject to
// the per-type rate limit. Everything else (status, traffic, client_stats,
// notification, xray_state, invalidate) is heartbeat- or signal-class and must
// not be delayed. Keeping the set explicit (vs. an exclusion list) makes the
// intent obvious when new message types are added — by default they bypass.
var throttledMessageTypes = map[MessageType]struct{}{
	MessageTypeInbounds:  {},
	MessageTypeOutbounds: {},
}

// shouldThrottle returns true if a broadcast of msgType is rate-limited and
// happened within minBroadcastInterval of the previous one. Only message types
// in throttledMessageTypes are gated.
func (h *Hub) shouldThrottle(msgType MessageType) bool {
	if _, gated := throttledMessageTypes[msgType]; !gated {
		return false
	}
	h.throttleMu.Lock()
	defer h.throttleMu.Unlock()
	now := time.Now()
	if last, ok := h.lastBroadcast[msgType]; ok && now.Sub(last) < minBroadcastInterval {
		return true
	}
	h.lastBroadcast[msgType] = now
	return false
}
