# legion-rbac

Optional role-based access control for LegionIO. Vault-style **flat** policy model
(no inheritance) with **deny-always-wins** semantics. Resolves a caller to a `Principal`, expands
its roles, then evaluates **deny → permit → team-scope** to produce a structured decision. Enforced
in two layers: a Rack middleware on the HTTP API and an `authorize_execution!` guard on task
execution. Identity claims (Entra ID, Kerberos/AD) map onto principals via dedicated mappers. The
whole gem is opt-in — every LegionIO call site is guarded by `if defined?(Legion::Rbac)`.

## Testing

Tests run without the full LegionIO stack; `spec/spec_helper.rb` boots the gem standalone.

## Where things live (most-touched)

| Path | What |
|------|------|
| `lib/legion/rbac.rb` | Facade: `setup`, `authorize!`, `authorize_execution!`, `authorize_capability!`, `audit_extension`, `role_index`, `enabled?`/`enforcing?`, `AccessDenied` |
| `lib/legion/rbac/policy_engine.rb` | Core decision logic: `evaluate`, `evaluate_execution`, `evaluate_capability`, role resolution, deny/permit checks, grant lookups, event emission |
| `lib/legion/rbac/permission.rb` | `Permission` and `DenyRule` — glob → regex matching (`*`, `+`), `above_level` threshold |
| `lib/legion/rbac/role.rb` | `Role` value object: permissions, deny rules, `cross_team?`, capability grants/denials |
| `lib/legion/rbac/settings.rb` | `Settings.default` + the four built-in role templates and Entra defaults |
| `lib/legion/rbac/config_loader.rb` | Builds the role index from `rbac.roles` settings |
| `lib/legion/rbac/principal.rb` | `Principal` struct, `PROFILE_KEYS`, `from_claims`/`local_admin`/`anonymous` |
| `lib/legion/rbac/store.rb` | Dual-mode store: Sequel models when `legion-data` connected, else `static_assignments` |
| `lib/legion/rbac/team_scope.rb` | `TeamScope.allowed?` — same-team vs `cross_team` role |
| `lib/legion/rbac/middleware.rb` | Rack middleware: route→permission map, default-deny, dry-run audit mode |
| `lib/legion/rbac/routes.rb` | Self-registering `/api/rbac/*` Sinatra routes (roles, check, assignments, grants) |
| `lib/legion/rbac/entra_claims_mapper.rb` | Entra ID roles/groups → Legion roles, team derivation |
| `lib/legion/rbac/kerberos_claims_mapper.rb` | AD principal+groups → roles, with Entra fallback |
| `lib/legion/rbac/group_role_mapper.rb` | Additive role enrichment from group memberships (exact-string map) |
| `lib/legion/rbac/capability_audit.rb` | Source scan for dangerous patterns → capabilities; enforce/warn |
| `lib/legion/rbac/capability_registry.rb` | Thread-safe registry of audited extension capabilities |

## Gotchas & invariants (these prevent bugs)

- **Decision order is fixed**: deny rules → permission union → team scope. Never reorder. There is
  **no implicit allow** and **no role inheritance** — effective policy is the union of a principal's
  roles' permissions minus any deny on any of those roles.
- **`enabled` vs `enforce` are different switches.** `enabled: false` full-bypasses (returns
  `allowed: true`). `enabled: true, enforce: false` runs **dry-run audit mode**: `PolicyEngine`
  still evaluates and logs `[RBAC audit] would_deny`, but `authorize!`/middleware do not block. Use
  `Legion::Rbac.enabled?` / `enforcing?` — do not reintroduce a private `enforce?` helper.
- **Glob semantics**: `*` = any number of segments, `+` = exactly one. Patterns compile to anchored
  regex once at construction (`pattern_to_regex`).
- **Resource path derivation**: `authorize_execution!` builds `runners/<lex-name>/<runner>/<function>`
  from the runner class via `build_runner_path` (strips `Legion`/`Extensions`, snake-cases, kebabs
  the lex segment). Cross-team/runner grants only apply when `legion-data` is connected.
- **`role_resolution_mode`**: `merge` (default, principal roles ∪ store assignments), `assignments_only`,
  or `principal_only`. Invalid values warn and fall back to `merge`.
- **Store is dual-mode**: `Store.db_available?` requires `Legion::Data` connected **and** the
  `RbacRoleAssignment` model defined; otherwise reads `rbac.static_assignments`.
- **Middleware default-denies** unmapped routes and unauthenticated requests when enforcing; reads
  `env['legion.rbac_principal']` then falls back to `env['legion.principal']`. `SKIP_PATHS` and the
  runner-invoke pattern bypass (the latter is covered by `authorize_execution!`).

## Conventions (Legion-wide, enforced in review)

- `legion-settings` and `legion-logging` are hard dependencies — **no `defined?(Legion::Settings)`
  guards** (dead code). `defined?(Legion::Data)` / `defined?(Legion::Events)` / `defined?(Legion::API)`
  guards are legitimate (optional integrations).
- Every module/class includes/extends `Legion::Logging::Helper`; use `log.debug/info/warn/error`,
  never `puts`. Debug logs are diagnostic-complete: `RBAC <component> <verb> key=value`.
- **No personal/company identifiers** in code, specs, commits, or docs.

## Integration points

- `Legion::Service#setup_rbac` — called after `setup_data` in the boot sequence
- task ingress — `authorize_execution!` guard on every execution source
- `Legion::API` — mounts the middleware and `/api/rbac` routes via `register_library_routes`
- `legion-data` — `RbacRoleAssignment`, `RbacRunnerGrant`, `RbacCrossTeamGrant` Sequel models
- All LegionIO call sites guarded by `if defined?(Legion::Rbac)`
