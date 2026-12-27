# legion-rbac — Agent Notes

`legion-rbac` is the **optional role-based access control** layer for the LegionIO framework. It
uses a Vault-style **flat** policy model (no inheritance) with **deny-always-wins** semantics:
resolve a caller to a `Principal`, expand its roles, then evaluate **deny → permit → team-scope**.
Enforcement happens in two layers — a Rack middleware on the HTTP API and an `authorize_execution!`
guard on task execution. The whole gem is opt-in; LegionIO guards every call site with
`if defined?(Legion::Rbac)`. See `CLAUDE.md` for invariants and the file map; `README.md` for the
user-facing tour.

## Fast Start

```bash
bundle install
bundle exec rspec     # 0 failures required before commit
bundle exec rubocop   # 0 offenses required
```

Run both in full and fix everything before committing. Tests boot the gem standalone — no LegionIO
stack, no external infrastructure.

## Primary Entry Points

- `lib/legion/rbac.rb` — facade: `setup`, `authorize!`, `authorize_execution!`,
  `authorize_capability!`, `audit_extension`, `role_index`, `enabled?`/`enforcing?`
- `lib/legion/rbac/policy_engine.rb` — the decision engine (`evaluate`, `evaluate_execution`,
  `evaluate_capability`); role resolution, deny/permit checks, grant lookups, event emission
- `lib/legion/rbac/permission.rb` — `Permission` + `DenyRule` glob matching (`*`, `+`, `above_level`)
- `lib/legion/rbac/role.rb` + `config_loader.rb` + `settings.rb` — role model, loading, defaults
- `lib/legion/rbac/principal.rb` — `Principal` and its `from_claims`/`local_admin`/`anonymous` factories
- `lib/legion/rbac/store.rb` — dual-mode store (Sequel via `legion-data`, or static settings)
- `lib/legion/rbac/middleware.rb` — Rack enforcement middleware (route→permission map, default-deny)
- `lib/legion/rbac/routes.rb` — self-registering `/api/rbac/*` management routes
- `lib/legion/rbac/{entra,kerberos}_claims_mapper.rb` + `group_role_mapper.rb` — identity → roles
- `lib/legion/rbac/capability_audit.rb` + `capability_registry.rb` — extension source capability gating

## Guardrails / Gotchas (these prevent real bugs)

- **Never reorder the decision**: deny rules → permission union → team scope. No implicit allow, no
  role inheritance. A deny on any of the caller's roles short-circuits.
- **`enabled` ≠ `enforce`.** `enabled: false` full-bypasses. `enabled: true, enforce: false` is
  dry-run audit mode: still evaluates, logs `[RBAC audit] would_deny`, but does not block. Use
  `Legion::Rbac.enabled?` / `enforcing?` — don't add a private `enforce?` helper back.
- **Glob**: `*` = any number of segments, `+` = exactly one; patterns compile to anchored regex.
- **`authorize_execution!`** derives `runners/<lex>/<runner>/<function>` from the runner class; DB
  runner/cross-team grants apply only when `legion-data` is connected.
- **`Legion::JSON` only** (symbol keys; `.dump` takes one positional arg) — never bare `::JSON`.
- **No `defined?(Legion::Settings)` / `defined?(Legion::Logging)` guards** — both are hard deps and
  always present (dead code). `defined?(Legion::Data)` / `Legion::Events` / `Legion::API` guards are
  fine — those are optional integrations.
- **Never swallow exceptions** — every `rescue` re-raises or `handle_exception`s; use `log.*`, never
  `puts`. Debug logs stay diagnostic-complete: `RBAC <component> <verb> key=value`.
- **No personal/company identifiers in VCS**; never force-push.
- Policy decisions, glob matching, and middleware routing are contract-sensitive and deterministic —
  changes require spec updates (see `spec/legion/rbac/`).

## Validation

Run targeted specs for the area you touched (`spec/legion/rbac/policy_engine_spec.rb`,
`permission_spec.rb`, `middleware_spec.rb`, the claims-mapper specs, etc.), then full `rspec` +
`rubocop` before handoff.
