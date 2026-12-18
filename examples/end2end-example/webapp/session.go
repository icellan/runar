package main

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"sync"
	"time"
)

// R-152 (CL-BUG-081) — per-visitor game state.
//
// The webapp used to keep `var game = &GameState{Phase: "init"}`: one game for
// the whole process, guarded by a mutex. The mutex made concurrent access safe
// and did nothing about the real problem — every visitor was playing the SAME
// game. Two browsers pointed at one server share a round, a threshold, a pair
// of wallets and a contract UTXO; whoever bets second overwrites the first, and
// `/api/state` hands each of them the other's position.
//
// The server binds `:$PORT` on every interface, so "only one person will ever
// open it" is a deployment assumption the code neither makes nor enforces.
//
// State is now keyed by an opaque cookie. The package-level `game` is gone
// deliberately rather than left as a default: with it deleted, any handler that
// forgets to resolve a session fails to compile instead of silently sharing.

// The name is per demo: cookies are scoped by host, not port, so two demos on
// localhost sharing one name would overwrite each other's session (F-0647).
const sessionCookieName = "runar_pricebet_session"

// sessionTTL bounds how long an idle game is kept. A public endpoint that
// allocates a GameState per unseen cookie is an unbounded memory sink
// otherwise — the same class of problem as the unbounded compile body
// `maxCompileBodyBytes` caps.
const sessionTTL = 2 * time.Hour

// sessionCookieMaxAge is how long a browser keeps the session cookie. It is
// deliberately much longer than sessionTTL: the server decides when an idle
// game is gone, and a game with live contract keys outlives the TTL. A cookie
// that expired with the TTL would leave such a game retained but unreachable
// (F-0099).
const sessionCookieMaxAge = 30 * 24 * time.Hour

// maxSessions caps concurrent games regardless of TTL. Reaching it evicts the
// least recently used game that holds no live contract keys (see
// sessionHoldsLiveKeys): a visitor whose idle game is reclaimed simply starts
// again. When every slot holds live keys, a new session is refused with 503
// rather than evicting one (F-0099).
const maxSessions = 256

type session struct {
	state *GameState
	seen  time.Time
	// pins counts handlers currently running against this game. A pinned
	// session is never evicted, so a handler that resolved it and has not yet
	// taken game.mu (it may be reading the request body) cannot end up acting
	// on a game the map no longer holds (F-0099). Guarded by sessionsMu.
	pins int
}

var (
	sessionsMu sync.Mutex
	sessions   = map[string]*session{}
)

// newSessionID returns an opaque 256-bit identifier.
//
// Not a counter and not a timestamp: either would let one visitor address
// another visitor's game by setting the cookie by hand, which is the same
// shared-state bug with an extra step.
func newSessionID() string {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		// crypto/rand failing is not a condition this demo can paper over with
		// a weaker id — that would hand out guessable sessions silently.
		panic("session: crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(buf)
}

// sessionHoldsLiveKeys reports whether dropping s would discard the only copy
// of signing keys a deployed contract still needs (F-0099).
// A PriceBet in phase "deployed" can only be spent with the Alice/Bob keys
// and the oracle key in this GameState (F-056); nothing else holds them.
// Neither TTL expiry nor the capacity cap may delete such a session.
//
// A session pinned by a running handler counts as live whatever its state:
// the handler may be about to deploy.
//
// Called with sessionsMu held. It must not block on the game lock: waiting
// under sessionsMu would stall every session lookup behind whoever holds it.
// An unpinned holder of game.mu (a read handler) is treated as live for the
// moment it holds the lock; that only ever defers an eviction.
func sessionHoldsLiveKeys(s *session) bool {
	if s.pins > 0 {
		return true
	}
	g := s.state
	if !g.mu.TryLock() {
		return true
	}
	defer g.mu.Unlock()
	// F-0100: a funding tx whose broadcast outcome is unknown may already pay
	// into this game's contract script.
	// F-0127: a committed settle spend may be in the mempool; the round's
	// result lives only here until it completes.
	return g.Phase == "deployed" || g.pendingFundingTx != "" || g.pendingSettle != nil
}

// lookupSessionLocked returns the live session for the request's cookie, or
// nil. An expired session still resolves while it holds live keys: pruning
// keeps it, so the lookup must too. Caller holds sessionsMu.
func lookupSessionLocked(r *http.Request, now time.Time) (string, *session) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return "", nil
	}
	s, ok := sessions[c.Value]
	if !ok {
		return "", nil
	}
	if now.Sub(s.seen) > sessionTTL && !sessionHoldsLiveKeys(s) {
		return "", nil
	}
	return c.Value, s
}

// setSessionCookie (re)issues the session cookie. It is sent on every request
// that resolves a session, not only the first, so the browser's copy never
// runs out while the visitor keeps playing; see sessionCookieMaxAge for why
// its lifetime is not sessionTTL.
func setSessionCookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionCookieMaxAge / time.Second),
	})
}

// acquireSession returns the caller's game, creating one and setting the
// cookie on first contact, and pins it until release is called. Every handler
// that changes game state must start with this, after its method check (so a
// request it will reject allocates nothing), and defer release: the pin keeps
// the session from being evicted for the whole handler, including the time
// before it takes game.mu.
//
// It returns a nil game, having written a 503, when a new session is needed
// and every slot holds live contract keys (F-0099). Callers must return on nil.
func acquireSession(w http.ResponseWriter, r *http.Request) (*GameState, func()) {
	now := time.Now()

	sessionsMu.Lock()
	id, s := lookupSessionLocked(r, now)
	if s != nil {
		s.seen = now
	} else {
		pruneSessionsLocked(now)
		if len(sessions) >= maxSessions {
			sessionsMu.Unlock()
			jsonError(w, "server at capacity: every session holds a live contract, try again later",
				http.StatusServiceUnavailable)
			return nil, func() {}
		}
		id = newSessionID()
		s = &session{state: &GameState{Phase: "init"}, seen: now}
		sessions[id] = s
	}
	s.pins++
	sessionsMu.Unlock()

	setSessionCookie(w, id)
	return s.state, func() {
		sessionsMu.Lock()
		s.pins--
		sessionsMu.Unlock()
	}
}

// sessionFor is acquireSession without the pin: it resolves or creates the
// caller's game and releases it at once. Handlers use acquireSession; this
// serves callers that do not run against the game afterwards.
func sessionFor(w http.ResponseWriter, r *http.Request) *GameState {
	game, release := acquireSession(w, r)
	release()
	return game
}

// readSessionFor resolves the caller's game for a read-only request. A caller
// with no live session gets a fresh, unstored default game and a fresh cookie:
// an anonymous read allocates nothing, so a flood of cookie-less GETs can
// neither grow the map nor push other visitors' games out (F-0099). The cookie
// is not adopted later — the first state-changing request mints its own id.
func readSessionFor(w http.ResponseWriter, r *http.Request) *GameState {
	now := time.Now()

	sessionsMu.Lock()
	if id, s := lookupSessionLocked(r, now); s != nil {
		s.seen = now
		sessionsMu.Unlock()
		setSessionCookie(w, id)
		return s.state
	}
	sessionsMu.Unlock()

	setSessionCookie(w, newSessionID())
	return &GameState{Phase: "init"}
}

// pruneSessionsLocked drops expired games, then the oldest ones if the map is
// still at capacity, skipping every game that holds live contract keys. It may
// leave the map at capacity when all remaining games hold live keys; the
// caller refuses the new session then. Caller holds sessionsMu.
func pruneSessionsLocked(now time.Time) {
	for id, s := range sessions {
		if now.Sub(s.seen) > sessionTTL && !sessionHoldsLiveKeys(s) {
			delete(sessions, id)
		}
	}
	for len(sessions) >= maxSessions {
		oldestID := ""
		var oldest time.Time
		for id, s := range sessions {
			if (oldestID == "" || s.seen.Before(oldest)) && !sessionHoldsLiveKeys(s) {
				oldestID, oldest = id, s.seen
			}
		}
		if oldestID == "" {
			return
		}
		delete(sessions, oldestID)
	}
}
