# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.0] - 2026-12-14

### Breaking Changes

- fix(guard)!: spare double-loss orphan tokens instead of revoking the session (opt-in) ([#42](https://github.com/A-Line-Services/session-guard/pull/42)) by @Arthurdw

### Chores

- ci: check semver against the PR's base ([#44](https://github.com/A-Line-Services/session-guard/pull/44)) by @Arthurdw
- deps: update to latest versions ([#43](https://github.com/A-Line-Services/session-guard/pull/43)) by @Arthurdw

## [0.5.0] - 2026-12-03

### Chores

- chore: replace dependabot with renovate ([#41](https://github.com/A-Line-Services/session-guard/pull/41)) by @Arthurdw
- chore(deps): update all dependencies ([#40](https://github.com/A-Line-Services/session-guard/pull/40)) by @Arthurdw

## [0.4.2] - 2026-11-30

### Chores

- chore(deps): bump EmbarkStudios/cargo-deny-action from 2.1.3 to 2.1.4 ([#36](https://github.com/A-Line-Services/session-guard/pull/36)) by @dependabot[bot]
- chore(deps): bump sha2 from 0.11.1 to 0.11.2 ([#38](https://github.com/A-Line-Services/session-guard/pull/38)) by @dependabot[bot]
- chore(deps): bump rovo from 0.4.17 to 0.4.18 ([#39](https://github.com/A-Line-Services/session-guard/pull/39)) by @dependabot[bot]
- chore(deps): bump taiki-e/install-action from 2.90.6 to 2.90.10 ([#37](https://github.com/A-Line-Services/session-guard/pull/37)) by @dependabot[bot]

## [0.4.1] - 2026-11-24

### Bug Fixes

- fix(deps): update lockfile for RUSTSEC-2026-0594 ([#35](https://github.com/A-Line-Services/session-guard/pull/35)) by @Arthurdw

## [0.4.0] - 2026-11-23

### Breaking Changes

- feat!: replace chrono with time ([#34](https://github.com/A-Line-Services/session-guard/pull/34)) by @Arthurdw

### Bug Fixes

- fix(deps): bump url and ignore chrono advisory ([#33](https://github.com/A-Line-Services/session-guard/pull/33)) by @Arthurdw

### Chores

- chore(deps): bump rovo from 0.4.16 to 0.4.17 ([#32](https://github.com/A-Line-Services/session-guard/pull/32)) by @dependabot[bot]
- chore(deps): bump uuid from 1.29.2 to 1.29.3 ([#29](https://github.com/A-Line-Services/session-guard/pull/29)) by @dependabot[bot]
- chore(deps): bump taiki-e/install-action from 2.90.3 to 2.90.6 ([#28](https://github.com/A-Line-Services/session-guard/pull/28)) by @dependabot[bot]
- chore(deps): bump sqlx from 0.9.0 to 0.9.1 ([#30](https://github.com/A-Line-Services/session-guard/pull/30)) by @dependabot[bot]
- chore(deps): bump EmbarkStudios/cargo-deny-action from 2.1.1 to 2.1.3 ([#27](https://github.com/A-Line-Services/session-guard/pull/27)) by @dependabot[bot]
- chore(deps): bump zeroize from 1.9.1 to 1.9.2 ([#31](https://github.com/A-Line-Services/session-guard/pull/31)) by @dependabot[bot]

## [0.3.3] - 2026-11-16

### Bug Fixes

- fix: stop step-up loops from reissues, soft headers and dual-stack clients ([#23](https://github.com/A-Line-Services/session-guard/pull/23)) by @Arthurdw

### Chores

- chore(deps): bump deps and ignore unfixable advisories ([#24](https://github.com/A-Line-Services/session-guard/pull/24)) by @Arthurdw

### Other Changes

- deps: update versions ([#26](https://github.com/A-Line-Services/session-guard/pull/26)) by @Arthurdw

## [0.3.2] - 2026-11-02

### Chores

- chore(deps): bump rovo from 0.4.14 to 0.4.15 ([#14](https://github.com/A-Line-Services/session-guard/pull/14)) by @dependabot[bot]
- chore(deps): bump taiki-e/install-action from 2.87.30 to 2.88.0 ([#15](https://github.com/A-Line-Services/session-guard/pull/15)) by @dependabot[bot]
- chore(deps): bump Swatinem/rust-cache from 2.9.2 to 2.9.3 ([#11](https://github.com/A-Line-Services/session-guard/pull/11)) by @dependabot[bot]
- fix: update to latest version ([#13](https://github.com/A-Line-Services/session-guard/pull/13)) by @Arthurdw
- chore(deps): bump taiki-e/install-action from 2.87.28 to 2.87.30 ([#12](https://github.com/A-Line-Services/session-guard/pull/12)) by @dependabot[bot]

## [0.3.1] - 2026-10-26

### Chores

- deps: update deps to prevent cert vuln ([#10](https://github.com/A-Line-Services/session-guard/pull/10)) by @Arthurdw
- chore(deps): bump dtolnay/rust-toolchain from e2a55d2ffb04f378e9626c28d38b36d230d1e12f to 683b588c487a69d01f6c6ddf40f036ff682cc2c8 ([#9](https://github.com/A-Line-Services/session-guard/pull/9)) by @dependabot[bot]

## [0.3.0] - 2026-10-15

### Features

- feat(valkey): Valkey Cluster support ([#7](https://github.com/A-Line-Services/session-guard/pull/7)) by @Arthurdw

### Chores

- ci: harden workflow credentials and permissions ([#8](https://github.com/A-Line-Services/session-guard/pull/8)) by @Arthurdw

## [0.2.1] - 2026-10-13

### Features

- fix: log token_reissued at debug, not warn ([#6](https://github.com/A-Line-Services/session-guard/pull/6)) by @Arthurdw

## [0.2.0] - 2026-10-13

### Features

- feat!: session-guard 0.2 ([#5](https://github.com/A-Line-Services/session-guard/pull/5)) by @Arthurdw
- ci: add CodeQL, Codecov and fix cargo-deny ([#4](https://github.com/A-Line-Services/session-guard/pull/4)) by @Arthurdw

## [0.1.4] - 2026-10-11

- No notable changes in this release

## [0.1.3] - 2026-10-11

- No notable changes in this release

## [0.1.2] - 2026-10-11

- No notable changes in this release

## [0.1.1] - 2026-10-11

### Chores

- chore(deps): bump actions/upload-artifact from 6 to 7 ([#1](https://github.com/A-Line-Services/session-guard/pull/1)) by @dependabot[bot]
- chore(deps): bump actions/create-github-app-token from 2 to 3 ([#2](https://github.com/A-Line-Services/session-guard/pull/2)) by @dependabot[bot]
- chore(deps): bump actions/checkout from 6 to 7 ([#3](https://github.com/A-Line-Services/session-guard/pull/3)) by @dependabot[bot]

## [0.1.0] - 2026-10-11

Initial release.

### Added

- Rotating session tokens with reuse detection: replaying a rotated token
  revokes the session family. Tokens are 32 random bytes; only their SHA-256
  hash is stored, and comparisons are constant time. A token whose
  successor never arrived is reissued once, then treated as reuse.
- Token prefixes: `GuardConfig::token_prefix` (for example `sess_`) marks
  session tokens so they are distinguishable from other credentials and
  recognisable by secret scanners. `Guard::is_session_token` checks the shape
  without touching the store.
- Risk scoring with step-up, configured through `StepUpPolicy`
  (`Require`, `Revoke`, `Allow`), over IP prefix (/24, /48), country, ASN,
  User-Agent and Accept-Language changes.
- Shadow mode to log and measure decisions without enforcing them. Shadow
  events are deduplicated per session and kind within a window (default 10
  minutes), and across instances through the new `SessionStore::claim_event`
  (atomic in the Postgres, Valkey and in-memory stores; the default always
  succeeds, leaving deduplication to each process).
- Login revokes the session behind the token the client presented
  (`Guard::login(.., previous_token)`), so a token planted before login
  (session fixation) never becomes authenticated.
- Generic, opaque subject type; no user payload stored.
- Configurable cookie (`CookieConfig`: name, path, domain, `Secure`,
  `HttpOnly`, `SameSite`, persistent or session). The default is a
  `__Host-sid` cookie.
- Client context extraction with trusted-proxy aware `X-Forwarded-For`
  parsing and bounded header lengths.
- Step-up completion, logout, single-session and per-subject revocation,
  session listing, `peek`, `requires_reauth` and `purge_expired`.
- GDPR controls: event retention (default 90 days, enforced by
  `purge_expired`) and `minimize_event_ip`, which stores only the IP prefix
  in events instead of the full address.
- Parsed User-Agents are cached in a bounded cache, so repeated strings are
  parsed once.
- Convenience constructors: `Guard::new(store)` for default configuration and
  `PgStore::migrated(pool)`, which runs the embedded migrations and returns the
  store.
- axum integration (`axum` feature): tower layer and `AuthSession` extractor.
  Rejections are 401 JSON responses that clear the cookie, and revocation also
  sends `Clear-Site-Data: "cookies"`.
- axum bypass: `bypass_bearer_prefixes` skips requests whose
  `Authorization: Bearer` token starts with a configured prefix (such as API
  keys handled by other middleware), and `bypass_when` takes any predicate over
  the headers. Bypassed requests get no authentication and no `AuthSession`.
- `Sessions` axum extractor for routes outside the layer: `login`,
  `logout` and `complete_step_up` for the session the request presented.
  `NewSession`, `IssuedToken` and `LoggedOut` are response parts that set or
  delete the cookie; `GuardError` and `StepUpError` convert into JSON error
  responses.
- OpenAPI support (`aide` feature, works with rovo): `AuthSession` adds the
  `session_cookie` security requirement and documents its 401 rejections,
  the error types document their responses, and `aide::security_scheme`
  (or `aide::register`) adds the cookie scheme to the spec.
- `Guard::spawn_purge` (`tokio` feature, enabled by `axum`): runs
  `purge_expired` periodically in the background.
- Examples (the `examples` workspace crate): `axum_simple`, a minimal app in
  one file; one axum and rovo app (`examples/app/`) with Swagger UI, run on
  the in-memory, Postgres and Valkey stores (`axum_memory`, `axum_postgres`,
  `axum_valkey`); and `core_only` without a framework.
- PostgreSQL store with embedded migrations (`postgres` feature).
- Valkey / Redis store with atomic Lua rotation (`valkey` feature).
- In-memory store for tests and single-process use.
- MaxMind GeoLite2 / GeoIP2 country and ASN IP intelligence with hot reload
  (`maxmind` feature). `IpIntel` is implemented for `Arc<T>`, so the guard can
  share a source the app reloads.
- Metrics via the `metrics` facade (`metrics` feature).
- `store_conformance!` test suite and helpers for custom stores (`testing`
  feature).
- cargo-fuzz targets for cookie parsing, `X-Forwarded-For` resolution and
  User-Agent parsing (`fuzz/`, with seed inputs), and criterion benchmarks for
  authentication, risk scoring, User-Agent parsing and token hashing
  (`benches/`).

[0.1.0]: https://github.com/A-Line-Services/session-guard/releases/tag/v0.1.0
