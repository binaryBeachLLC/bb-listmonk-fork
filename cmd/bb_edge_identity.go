package main

import (
	"net/http"
	"os"

	"github.com/knadh/listmonk/internal/auth"
	"github.com/labstack/echo/v4"
	"github.com/zerodha/simplesessions/v3"
)

// binarybeachio: per-app edge-identity validation. Detect when the platform
// edge identity (oauth2-proxy's `_bb_oauth2` cookie, surfaced via the
// `X-Auth-Request-User` header) has been swapped to a different Zitadel `sub`
// since this listmonk session was minted, and force a re-OIDC by destroying
// the listmonk session.
//
// Without this, signing in as identity A then switching the edge to B (via
// `bridge.binarybeach.io/logout` + signing in as B at Zitadel) leaves the
// listmonk session cookie pointing at A's user record. listmonk's own
// `/api/logout` doesn't kick in until the user clicks "sign out" inside the
// SPA, and the session TTL (7 days, see internal/auth/auth.go) is way too
// long for the platform's centralized-revocation guarantee to mean anything.
//
// Per docs/conventions/per-app-edge-identity-validation.md.

const (
	bbEdgeIdentityCookieName = "_bb_edge_sub"
	bbEdgeIdentityHeaderName = "X-Auth-Request-User"
)

// bbLogoutRedirect, if set, is returned by the /api/logout handler so the SPA
// hard-navigates to the platform bridge's `/logout` endpoint after the local
// session is destroyed. Without it, the SPA falls back to navigating to "/"
// → /admin/ → bridge `/handoff` (SSO flow), which silently re-logs the user
// in because the Zitadel session at the edge is still active.
//
// Read once at process startup; safe to use bare. Configured via the
// BB_LOGOUT_REDIRECT_URL env (no LISTMONK_ prefix — this is a binarybeachio
// platform-integration knob, not a koanf-config one).
var bbLogoutRedirect = os.Getenv("BB_LOGOUT_REDIRECT_URL")

// bbEdgeIdentityMiddleware compares the `_bb_edge_sub` cookie to
// `X-Auth-Request-User`. Mismatch → destroy the listmonk session, clear the
// marker cookie, mark the user-context as forbidden so the existing inline
// middleware in handlers.go triggers redirect-to-login (admin group) or
// 401 JSON (api group).
//
// Inserted after `a.auth.Middleware` in BOTH authenticated groups in
// initHTTPHandlers. Pre-auth groups (login, OIDC callback, public webhooks,
// subscriber-facing pages) don't run this — they don't have `a.auth.Middleware`
// either, so a request that reaches them by definition isn't holding a
// listmonk session yet.
func (a *App) bbEdgeIdentityMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		// a.auth.Middleware ran first; if it didn't authenticate, skip this
		// check entirely and let the existing inline middleware handle it.
		u := c.Get(auth.UserHTTPCtxKey)
		if u == nil {
			return next(c)
		}
		if _, isErr := u.(*echo.HTTPError); isErr {
			return next(c)
		}
		if _, ok := u.(auth.User); !ok {
			return next(c)
		}

		edgeSub := c.Request().Header.Get(bbEdgeIdentityHeaderName)
		if edgeSub == "" {
			// Not behind oauth2-proxy (e.g., Authorization-header API users,
			// /api/health probed directly, dev). Pass through.
			return next(c)
		}

		cookie, err := c.Cookie(bbEdgeIdentityCookieName)
		if err != nil || cookie.Value == "" {
			// Legacy session pre-dating this patch: lazy-populate. Set the
			// marker cookie now so the next request is gated.
			setEdgeIdentityCookie(c, edgeSub)
			return next(c)
		}

		if cookie.Value != edgeSub {
			// Edge identity changed. Destroy the listmonk session, clear the
			// marker, and replace the user-context with a forbidden HTTPError
			// so the existing redirect-vs-JSON inline middleware kicks in.
			a.log.Printf("bb_edge_identity: edge identity changed (cookie=%q header=%q path=%q); destroying session",
				cookie.Value, edgeSub, c.Request().URL.Path)
			if sess, ok := c.Get(auth.SessionKey).(*simplesessions.Session); ok && sess != nil {
				if dErr := sess.Destroy(); dErr != nil {
					a.log.Printf("bb_edge_identity: revoke session failed: %v", dErr)
				}
			}
			clearEdgeIdentityCookie(c)
			c.Set(auth.UserHTTPCtxKey, echo.NewHTTPError(http.StatusForbidden, "edge identity changed"))
		}

		return next(c)
	}
}

// setEdgeIdentityCookie sets the `_bb_edge_sub` cookie with the given Zitadel
// sub. Called from internal/auth/auth.go SaveSession() after a session is
// minted (covers OIDC, password-form, 2FA, password-reset, and first-time
// setup login pathways via the single SaveSession choke-point), AND from
// the middleware's lazy-populate branch.
func setEdgeIdentityCookie(c echo.Context, sub string) {
	c.SetCookie(&http.Cookie{
		Name:     bbEdgeIdentityCookieName,
		Value:    sub,
		Path:     "/",
		HttpOnly: true,
		Secure:   c.Request().TLS != nil || c.Scheme() == "https",
		SameSite: http.SameSiteLaxMode,
	})
}

// clearEdgeIdentityCookie expires the `_bb_edge_sub` cookie. Called from
// listmonk's own /api/logout (Logout handler) AND from the middleware's
// mismatch branch.
func clearEdgeIdentityCookie(c echo.Context) {
	c.SetCookie(&http.Cookie{
		Name:     bbEdgeIdentityCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   c.Request().TLS != nil || c.Scheme() == "https",
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}
