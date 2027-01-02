# Changelog

## Unreleased

### Fixed

- Argument pattern names with surrounding whitespace (`" path"`) are
  rejected at load time; they never match a call argument, so the
  pattern was silently disabled.
- Calls with a padded tool name (`" fs.read"`) are denied instead of
  falling through exact rules to a wildcard allow or the default.
- Numeric arguments match in plain decimal form: a JSON amount of
  1000000 now matches `^1000000$` instead of rendering as `1e+06`.
- The `eval`, `demo` and `serve` subcommands reject stray positional
  arguments instead of silently running with default flags.

- Calls with a blank tool name are denied instead of matching wildcard
  allow rules or a default allow.
- Unsupported policy versions, rule names/tool patterns with
  surrounding whitespace, and empty argument patterns (which match
  every value) are rejected at load time.
- Opening a pre-existing audit log tightens its permissions to 0600;
  previously only newly created logs got that mode.
- CLI and HTTP call JSON is decoded strictly: unknown fields and
  trailing data are errors, so a typo cannot silently drop arguments.
- Policy-authoring guide corrected: rate limits apply to
  require-approval rules as well as allow rules.

- Deny reasons are deterministic when several deny patterns match the
  same call: the alphabetically first argument is always reported,
  instead of whichever the map iteration happened to visit first.

### Added

- Rate limits now apply to require-approval rules as well as allow
  rules, so a looping agent is denied instead of flooding the human
  reviewers. Previously a limit on an approval rule (such as the email
  rule in the example policy) was silently ignored.
- Operations guide for rate limits and the audit log
  (`docs/rate-limits-and-audit-log.md`): sliding-window semantics, what
  consumes a slot, rotation, permissions, and failure behaviour.
- Tests for non-string argument matching, middle-glob tool patterns,
  and audit log append-on-reopen with 0600 permissions.

## v0.1.0 - 2026-12-23

- YAML policy rules with allow / deny / require-approval decisions.
- Argument pattern matching and dangerous-argument deny patterns.
- Per-rule sliding-window rate limits.
- JSONL audit log of every decision.
- CLI (`eval`, `demo`, `serve`) and HTTP evaluation service.
- Example policy covering filesystem, shell, email, and database tools.
