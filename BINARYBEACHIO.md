# bb-listmonk-fork — binarybeachio decision log

This file is required reading for any future work on this fork. It captures
why this fork exists, what changed from upstream, and what triggers re-evaluation.

## Bucket assignment

**Bucket 1** in the binarybeachio platform-architecture taxonomy
(`docs/architecture/01-platform-architecture.md`). Listmonk supports OIDC
natively in the free tier — no bridge adapter required.

The platform also fronts the listmonk hostname (`mailcampaign.binarybeach.io`)
with oauth2-proxy at the Traefik edge for defense in depth. OIDC happens twice
on first login (proxy + listmonk's own session); Zitadel session sharing makes
the second round-trip near-silent.

## License posture

License: AGPL-3.0 (upstream + fork additions).

Permits multi-tenant SaaS hosting with the **source-publication obligation**
(AGPL §13). This fork is therefore **public** on both Forgejo
(`git.binarybeach.io/binarybeach/bb-listmonk-fork`) and the GitHub mirror
(`github.com/binaryBeachLLC/bb-listmonk-fork`) per
`feedback_default_private_fork_visibility`'s AGPL carve-out.

## Fork status

**Yes, fork required**, but the modifications are minimal:

### Source-level patches

1. **`i18n/en.json`** — single-string change for the OIDC sign-in button label.
   - Was: `"users.loginOIDC": "Login with {name}"`
   - Is:  `"users.loginOIDC": "Sign in with {name}"`
   - 4-character substitution; preserves the `{name}` placeholder so the live
     button label is interpolated from the OIDC provider name set at
     `Settings → Security → OIDCName=BinaryBeach.io`. Result: the live
     button reads `Sign in with BinaryBeach.io`.
   - Per `feedback_sso_button_label`: user-visible label only; internal
     identifiers (env var names, route paths, enum values) remain unchanged.
   - **Merge surface:** essentially zero. The string is in the locale file,
     not in business logic; upstream rarely touches verb choices.

2. **`cmd/handlers.go`** — added `g.GET("/auth/oidc/start", a.OIDCLogin)` next
   to upstream's `g.POST("/auth/oidc", a.OIDCLogin)`. The platform's bridge
   handoff (`bridge.binarybeach.io/handoff?app=listmonk&...`) 302s into this
   GET initiator with `next` as a query param so users hitting `/admin/login*`
   bypass listmonk's native login form entirely. Critical: do NOT add
   `g.GET("/auth/oidc", ...)` — that route MUST remain bound to OIDCFinish
   (Zitadel's authorization-code callback destination).
   - **Merge surface:** small. The `Public API endpoints` block is rarely
     restructured; if upstream re-orders or splits it, the patch is a
     two-line move.

3. **`cmd/auth.go`** — three additive blocks:
   - `OIDCLogin`: bypass the cookie+form-value nonce CSRF check on GET-method
     invocations (which only come from `/auth/oidc/start`, the bridge-handoff
     route). On GET, generate a fresh nonce + cookie and proceed; on POST,
     keep upstream's CSRF check exactly. The bridge IS the authorization
     boundary for the GET path — the user already passed through oauth2-proxy
     edge + bridge tenant allowlist, so the original CSRF threat model
     doesn't apply.
   - `OIDCFinish`: after by-email lookup misses with NotFound, fall back to
     by-username lookup with the email value AND update the email field to
     the OIDC claim. Defends against the upstream `--install` pattern where
     `email = username + "@listmonk"` placeholder makes the by-email lookup
     miss for the bb-admin row on first SSO. Runs regardless of
     `auto_create_users` so operator-pre-provisioned users sign in cleanly
     even when JIT user-creation is intentionally OFF.
   - `Logout`: clear the `_bb_edge_sub` marker cookie alongside the listmonk
     session, AND if `BB_LOGOUT_REDIRECT_URL` env is set, return it in the
     JSON response so the SPA hard-navigates to the platform bridge's
     `/logout` endpoint (which clears `_bb_oauth2` at the edge AND
     back-channels Zitadel `end_session`). Without this, "sign out" only
     drops the listmonk session — Zitadel session at the edge is still active
     and the next visit silently re-logs the user in via the existing
     handoff flow.
   - `createOIDCUser`: link instead of insert when a user already exists with
     the SSO email as their USERNAME (same `--install` placeholder defense
     as the OIDCFinish fallback). Avoids `users_username_key` duplicate-key
     errors on first SSO for operator-pre-provisioned users.
   - **Merge surface:** moderate. `OIDCFinish` is the most-likely-to-conflict
     spot if upstream changes the by-email lookup or auto-create gate.

4. **`internal/auth/auth.go`** — two additive blocks:
   - `GetOIDCAuthURL`: comment-only block documenting that we DO NOT pass
     `prompt=select_account` (Zitadel's default behavior already matches
     platform UX requirement; explicit override would force the picker
     even on the silent second-dance after oauth2-proxy edge).
   - `SaveSession`: after the existing session-cookie-mint, set the
     `_bb_edge_sub` marker cookie to the value of `X-Auth-Request-User` (the
     Zitadel sub injected by oauth2-proxy at the platform edge). Read on
     every authenticated request by `bbEdgeIdentityMiddleware` to catch
     active identity-switching at the edge that the listmonk session would
     otherwise outlast for up to 7 days. SaveSession is the single
     choke-point all login pathways converge through (OIDC, password form,
     2FA, first-time setup, post-password-reset auto-login) — single
     insertion covers them all. Per
     `docs/conventions/per-app-edge-identity-validation.md`.

5. **`cmd/bb_edge_identity.go`** (new file) — `bbEdgeIdentityMiddleware` plus
   `setEdgeIdentityCookie` / `clearEdgeIdentityCookie` helpers + a startup-
   read `bbLogoutRedirect` env var. Wired into both authenticated route
   groups in `cmd/handlers.go` between `a.auth.Middleware` and the existing
   inline redirect-vs-JSON middleware. On mismatch with
   `X-Auth-Request-User`: destroys the listmonk session, clears the marker,
   replaces `UserHTTPCtxKey` with `*echo.HTTPError`, and returns next() —
   the existing inline middleware then handles redirect-to-login (admin
   group) or 401 JSON (api group) without duplication.
   - **Merge surface:** zero (new file).

6. **`frontend/src/App.vue`** `doLogout()` — honor a `redirectTo` field
   returned by `/api/logout` when `BB_LOGOUT_REDIRECT_URL` is set on the
   backend. Falls back to upstream's hard-nav-to-root for unconfigured
   deployments.
   - **Merge surface:** trivial. `doLogout` is two lines.

### Build-config additions

1. **`Dockerfile.bb`** — self-contained multi-stage build that runs both the
   frontend (Yarn → Vite) and backend (Go → stuffbin) build steps inside
   Docker. Upstream's `Dockerfile` expects the binary to already exist on the
   host (host needs Go + Node + Yarn). Our `Dockerfile.bb` targets a clean
   Docker-only build path so any laptop with Docker can produce a release
   image — no host toolchain.

   Upstream's `Dockerfile` is preserved as-is for upstream parity.

2. **`.gitattributes`** — extends upstream's existing `* text=auto eol=lf` line
   with explicit binary types (PNG, JPG, fonts, etc). Per
   `feedback_fork_repo_lf_pin`, this prevents Windows clones from accidentally
   converting line endings on entrypoint scripts (`docker-entrypoint.sh`),
   which would crashloop containers.

### License of additions

All bb-listmonk-fork additions inherit AGPL-3.0 from the surrounding code.
Compatible with upstream merges.

### Triggers for re-evaluation

- **Upstream button label changes.** If upstream rewrites `i18n/en.json` and
  the conflict surface grows beyond a one-line patch, consider promoting the
  patch to a runtime "Custom translations" entry in listmonk's admin DB
  (Settings → Custom translations supports per-key locale overrides as of
  v3.x — would obviate the source patch entirely).
- **Upstream Dockerfile becomes self-contained.** If upstream merges a
  multi-stage Dockerfile that builds frontend+backend in one shot, drop
  `Dockerfile.bb` and use upstream's directly.
- **Upstream OIDC config moves out of dashboard into env vars.** If listmonk
  exposes env-driven OIDC config (currently #2209), `services-bootstrap.md`
  §listmonk's Tier-3 OIDC dashboard step can move to Tier 1 in
  `bootstrap-listmonk.py`.

## Bridge adapter

**Not used.** Listmonk is Bucket 1 — direct OIDC against Zitadel; no bridge.

## Open questions / known limitations

- **No "OIDC-only" flag.** The local password login form remains visible on the
  listmonk login page even when OIDC is enabled. Same posture as Vaultwarden /
  Forgejo — bb-admin retains a master password as visible-but-unused break-glass.
- **Multi-tenancy is via per-Messenger SES creds, not per-listmonk-instance.**
  One listmonk instance hosts multiple tenants; per-tenant SES pipes are added
  via Settings → Messengers (one Messenger per tenant). If a tenant ever
  requires hard isolation (compliance, contractual), promote to a second
  listmonk via the per-tenant abstraction — see
  `feedback_per_tenant_deploy_abstraction`.

## Tag history

The `git log` on `main` was squashed during an upstream-rebase pass at some
point, so commit-level history of the `mine.X` tags is not in git. This table
is the source of truth for what's in each shipped tag.

| Tag | Date | What changed |
|---|---|---|
| `v6.1.0-mine.1` | 2026-05-03 | Fork created. `i18n/en.json` label rebrand ("Sign in with {name}"); `.gitattributes` LF pin; `Dockerfile.bb` self-contained multi-stage build. |
| `v6.1.0-mine.2` | 2026-05-04 | Initial bridge-handoff GET initiator (added `g.GET("/auth/oidc/start", a.OIDCLogin)` + GET-method nonce-bypass in `OIDCLogin`). Also briefly added `prompt=select_account` override in `GetOIDCAuthURL` — reverted in mine.4 after confirming Zitadel default matches platform UX. |
| `v6.1.0-mine.3` | 2026-05-04 | Burned bug: `g.GET("/auth/oidc", a.OIDCLogin)` accidentally overwrote the OIDCFinish callback registration in echo's route table → "Invalid auth request" with no nonce cookie. Renamed to `/auth/oidc/start`; commented warning added at the route registration. |
| `v6.1.0-mine.4` | 2026-05-04 | OIDC sign-in stabilization: by-username fallback in `OIDCFinish` for the `--install` placeholder (`email = username + "@listmonk"`); same fallback in `createOIDCUser` so first SSO for operator-pre-provisioned users links rather than insert-fails on `users_username_key`; reverted the `prompt=select_account` override (Zitadel default already matches platform UX). |
| `v6.1.0-mine.5` | 2026-05-04 | (Live tag at session start.) Coalesced fixes from mine.2-4; rebuilt + pushed. No new patches; checkpoint after the bridge-handoff stack stabilized. |
| `v6.1.0-mine.6` | 2026-05-05 | Per-app edge-identity validation (`_bb_edge_sub` marker cookie + middleware in both auth groups + cookie set in `internal/auth/auth.go SaveSession`); platform `/logout` redirect bundled (`BB_LOGOUT_REDIRECT_URL` env → JSON `redirectTo` field → SPA hard-nav). Per `docs/conventions/per-app-edge-identity-validation.md`. |

## History

- **2026-05-03** — Fork created; v6.1.0-mine.1 patches (`i18n/en.json` label
  rebrand + `.gitattributes` LF pin + `Dockerfile.bb` self-contained build).
  Initial deploy: oauth2-proxy edge + native Zitadel OIDC, AGPL-public on both
  Forgejo + GitHub. Multi-tenant via per-Messenger SES pipes provisioned by
  `binarybeachio/infrastructure/_shared/provision-tenant-ses-stream.py`.
- **2026-05-04** — Bridge handoff GET initiator stack (mine.2-4) + checkpoint
  rebuild (mine.5). Adds `/auth/oidc/start` GET route so `/admin/login*` can
  302 through the bridge → silent SSO without ever rendering listmonk's
  native login form. By-username fallback in `OIDCFinish` recovers
  operator-pre-provisioned `--install` rows on first SSO.
- **2026-05-05** — v6.1.0-mine.6: per-app edge-identity validation
  (marker-cookie pattern per `docs/conventions/per-app-edge-identity-validation.md`)
  + platform `/logout` redirect via `BB_LOGOUT_REDIRECT_URL`. Closes the
  active-identity-switching gap (without it, swapping the edge identity to a
  different Zitadel sub leaves the listmonk session alive for up to 7 days).
  Also reconciled BINARYBEACHIO.md to reflect the actual mine.2-5 history,
  which had not been captured in git due to a prior squash pass.
