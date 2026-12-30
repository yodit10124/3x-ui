package websocket

import (
	"encoding/json"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"time"
)

// Start launches the event loop in a goroutine. It marks the hub
// started synchronously, before the goroutine exists, so Stop can
// reliably wait for the loop to exit: setting the flag inside Run
// would race with a Stop that lands before the goroutine is first
// scheduled. Callers must use Start, not `go h.Run()`.
func (h *Hub) Start() {
	h.started.Store(true)
	go h.Run()
}

// Run drives the hub. The inner loop is wrapped in a panic-recovery harness
// that retries up to hubRestartAttempts times with backoff so a transient
// panic doesn't permanently kill real-time updates for commercial deployments.
// After the cap, the hub stays down and the frontend falls back to REST polling.
// Run returns once the hub has stopped (see Stop); done closes then, so
// Stop can wait for the shutdown to complete. A Hub runs at most once —
// the web server creates a fresh Hub on every (re)start.
func (h *Hub) Run() {
	h.started.Store(true)
	defer func() {
		h.started.Store(false)
		h.doneOnce.Do(func() { close(h.done) })
	}()
	for attempt := 0; attempt < hubRestartAttempts; attempt++ {
		stopped := h.runOnce()
		if stopped {
			return
		}
		if attempt < hubRestartAttempts-1 {
			wait := time.Duration(1<<attempt) * time.Second // 1s, 2s, 4s
			logger.Errorf("WebSocket hub crashed, restarting in %s (%d/%d)", wait, attempt+1, hubRestartAttempts-1)
			select {
			case <-time.After(wait):
			case <-h.ctx.Done():
				return
			}
		}
	}
	logger.Error("WebSocket hub stopped after exhausting restart attempts")
}

// runOnce drives the event loop once and returns true if the hub stopped
// cleanly (context cancelled). On panic, recover logs and returns false so
// Run can decide whether to retry.
func (h *Hub) runOnce() (stopped bool) {
	defer func() {
		if r := recover(); r != nil {
			logger.Errorf("WebSocket hub panic recovered: %v", r)
			stopped = false
		}
	}()

	sweepTicker := time.NewTicker(h.getSweepInterval())
	defer sweepTicker.Stop()

	for {
		select {
		case <-h.ctx.Done():
			h.shutdown()
			return true

		case <-sweepTicker.C:
			h.sweepSessions()

		case msg := <-h.broadcast:
			h.fanout(msg)
		}
	}
}

// shutdown closes all client send channels and clears the registry.
func (h *Hub) shutdown() {
	h.mu.Lock()
	for c := range h.clients {
		c.closeOnce.Do(func() { close(c.Send) })
	}
	h.clients = make(map[*Client]struct{})
	h.mu.Unlock()
	logger.Info("WebSocket hub stopped")
}

// removeClient deletes a client and closes its send channel exactly once.
func (h *Hub) removeClient(c *Client) {
	h.mu.Lock()
	if _, ok := h.clients[c]; ok {
		delete(h.clients, c)
		c.closeOnce.Do(func() { close(c.Send) })
	}
	n := len(h.clients)
	h.mu.Unlock()
	logger.Debugf("WebSocket client disconnected: %s (total: %d)", c.ID, n)
}

// fanout delivers msg to every client. Each send is non-blocking — a client
// whose buffer is full is collected for direct removal at the end.
func (h *Hub) fanout(msg []byte) {
	if msg == nil {
		return
	}
	h.mu.RLock()
	if len(h.clients) == 0 {
		h.mu.RUnlock()
		return
	}
	targets := make([]*Client, 0, len(h.clients))
	for c := range h.clients {
		targets = append(targets, c)
	}
	h.mu.RUnlock()

	var dead []*Client
	for _, c := range targets {
		if !trySend(c, msg) {
			dead = append(dead, c)
		}
	}

	if len(dead) == 0 {
		return
	}
	h.mu.Lock()
	for _, c := range dead {
		if _, ok := h.clients[c]; ok {
			delete(h.clients, c)
			c.closeOnce.Do(func() { close(c.Send) })
			logger.Debugf("WebSocket client %s send buffer full, disconnected", c.ID)
		}
	}
	h.mu.Unlock()
}

// trySend performs a non-blocking write to the client's Send channel.
// Returns false if the client should be evicted (full buffer or closed channel).
// A defer-recover guards against the rare race where the channel was closed
// concurrently — sending on a closed channel always panics, even with select+default.
func trySend(c *Client, msg []byte) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			ok = false
		}
	}()
	select {
	case c.Send <- msg:
		return true
	default:
		return false
	}
}

// Broadcast serializes payload and queues it for delivery to all clients.
// If the serialized message exceeds maxMessageSize, an invalidate signal is
// queued instead so the frontend re-fetches via REST. Broadcasts of throttled
// message types (see throttledMessageTypes) within minBroadcastInterval of
// the previous one are dropped — the next legitimate mutation will push the
// fresh state.
func (h *Hub) Broadcast(messageType MessageType, payload any) {
	if h == nil || payload == nil || h.GetClientCount() == 0 {
		return
	}
	if h.shouldThrottle(messageType) {
		return
	}
	data, err := json.Marshal(Message{
		Type:    messageType,
		Payload: payload,
		Time:    time.Now().UnixMilli(),
	})
	if err != nil {
		logger.Error("WebSocket marshal failed:", err)
		return
	}
	if len(data) > maxMessageSize {
		logger.Debugf("WebSocket payload %d bytes exceeds limit, sending invalidate for %s", len(data), messageType)
		h.broadcastInvalidate(messageType)
		return
	}
	h.enqueue(data)
}

// broadcastInvalidate queues a lightweight signal telling clients to re-fetch
// the named data type via REST.
func (h *Hub) broadcastInvalidate(originalType MessageType) {
	data, err := json.Marshal(Message{
		Type:    MessageTypeInvalidate,
		Payload: map[string]string{"type": string(originalType)},
		Time:    time.Now().UnixMilli(),
	})
	if err != nil {
		logger.Error("WebSocket invalidate marshal failed:", err)
		return
	}
	h.enqueue(data)
}

// enqueue submits raw bytes to the broadcast channel. Dropped on backpressure
// (channel full for >100ms) or shutdown.
func (h *Hub) enqueue(data []byte) {
	select {
	case h.broadcast <- data:
	case <-time.After(enqueueTimeout):
		logger.Warning("WebSocket broadcast channel full, dropping message")
	case <-h.ctx.Done():
	}
}

// GetClientCount returns the number of connected clients.
func (h *Hub) GetClientCount() int {
	if h == nil {
		return 0
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}

// Register adds a client to the hub and reports whether it was accepted.
// Registration is synchronous (the client is in the map when Register
// returns), so a disconnect immediately afterwards cannot be processed
// before the registration, and a logout or stop cannot miss a
// connection that is still "on its way in".
//
// Registration is refused — and the client's Send channel closed so its
// pumps exit — when the hub is stopped, when the injected session
// validator says the login session is no longer valid, or when the
// session already holds maxClientsPerSession connections (L-20). The validation
// runs before the insert (without holding the hub lock, so a slow
// check cannot stall broadcasts); the stopped flag is re-checked
// under the lock at insert, so a stop landing mid-validation still
// wins. A client with no session ID is accepted without validation
// (the sweeper treats it as invalid and closes it); the validator is
// skipped entirely when none is set, e.g. in unit tests.
//
// The validation and the insert are one atomic decision with respect
// to revocations (see the Hub comment): Register records the
// revocation epoch before validating and re-checks it under the lock
// at insert. A changed epoch means a logout or password change
// landed mid-validation, so the validation is stale and Register
// loops to re-validate against the revoked session instead of
// inserting a connection the revocation's scan could not see.
func (h *Hub) Register(c *Client) bool {
	if h == nil || c == nil {
		return false
	}
	if h.stopped.Load() {
		c.closeOnce.Do(func() { close(c.Send) })
		return false
	}
	for {
		epoch := h.revocationEpoch()
		if validate := h.getSessionValidator(); validate != nil && c.SessionID != "" {
			if !validate(c.SessionID, c.UserID) {
				c.closeOnce.Do(func() { close(c.Send) })
				return false
			}
		}
		h.mu.Lock()
		if h.stopped.Load() {
			h.mu.Unlock()
			c.closeOnce.Do(func() { close(c.Send) })
			return false
		}
		if h.revEpoch != epoch {
			h.mu.Unlock()
			continue
		}
		// L-20: refuse registrations past the per-session cap. The
		// count runs under the same lock as the insert, so concurrent
		// registrations cannot race past it. Clients with no session
		// ID are exempt: they predate session binding and the sweeper
		// closes them as invalid anyway.
		if c.SessionID != "" {
			n := 0
			for other := range h.clients {
				if other.SessionID == c.SessionID {
					n++
				}
			}
			if n >= maxClientsPerSession {
				h.mu.Unlock()
				logger.Warningf("WebSocket registration refused for session: already %d connections (cap %d)", n, maxClientsPerSession)
				c.closeOnce.Do(func() { close(c.Send) })
				return false
			}
		}
		h.clients[c] = struct{}{}
		logger.Debugf("WebSocket client connected: %s (total: %d)", c.ID, len(h.clients))
		h.mu.Unlock()
		return true
	}
}

// StartPumps reserves n pump goroutines for a registered client and
// reports whether the reservation was accepted. The controller calls
// it right after Register and starts the pumps only on success, so a
// stop landing between Register and the pump start refuses the
// reservation instead of leaving pumps running after Stop returned.
// The reservation and the stopped/pumpClosed checks happen under the
// hub lock, and Stop sets pumpClosed under the same lock before
// waiting for the pumps, so a pump can neither start after Stop
// returned nor be missed by Stop's wait.
func (h *Hub) StartPumps(n int) bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopped.Load() || h.pumpClosed {
		return false
	}
	h.pumps.Add(n)
	return true
}

// PumpDone marks one pump goroutine finished. The controller defers
// it in each pump it started through StartPumps.
func (h *Hub) PumpDone() {
	if h == nil {
		return
	}
	h.pumps.Done()
}

// Unregister removes a client from the hub. Synchronous like Register,
// so the last operation wins deterministically: a disconnect right
// after registration leaves no record behind.
func (h *Hub) Unregister(c *Client) {
	if h == nil || c == nil {
		return
	}
	h.removeClient(c)
}

// Stop signals the hub to shut down, closes all client connections,
// and waits for the event loop and every pump goroutine to finish —
// so no connection or goroutine is left behind when the panel stops
// or restarts in-process. Stopping a hub whose loop never started
// returns at once. A stopped hub refuses every later Register.
//
// Setting pumpClosed under the lock is the barrier for the pump
// wait: StartPumps reserves under the same lock, so any reservation
// made before it is counted by the wait, and any made after it sees
// pumpClosed and is refused. Without it a pump could start between
// the loop exit and the wait and outlive Stop.
func (h *Hub) Stop() {
	if h == nil {
		return
	}
	h.stopped.Store(true)
	if h.cancel != nil {
		h.cancel()
	}
	if h.started.Load() {
		<-h.done
	}
	h.mu.Lock()
	h.pumpClosed = true
	h.mu.Unlock()
	h.pumps.Wait()
}
