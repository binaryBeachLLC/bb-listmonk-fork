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

## History

- **2026-05-03** — Fork created; v6.1.0-mine.1 patches (`i18n/en.json` label
  rebrand + `.gitattributes` LF pin + `Dockerfile.bb` self-contained build).
  Initial deploy: oauth2-proxy edge + native Zitadel OIDC, AGPL-public on both
  Forgejo + GitHub. Multi-tenant via per-Messenger SES pipes provisioned by
  `binarybeachio/infrastructure/_shared/provision-tenant-ses-stream.py`.
