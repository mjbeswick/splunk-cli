---
name: splunk-cli
description: Use the Splunk CLI to run SPL searches, inspect saved searches, fired alerts, indexes, and dashboard panels.
---

# Splunk CLI

Use the installed `splunk` command to investigate the configured Splunk instance.
The CLI is read-oriented: it can run searches, dispatch saved searches, inspect
alerts/indexes/dashboards, and manage local auth profiles. It does not create or
edit Splunk objects.

## Discover commands

```sh
splunk --help
splunk <command> --help
```

The available top-level commands are `search`, `search-async`,
`saved-searches list|run`, `alerts`, `indexes`, `dashboards list|panels`,
`config set-token|set-cookie|show|use-profile`, and `completions`.

## Examples

```sh
splunk --json search 'index=ghs_ppe level=ERROR' -e -1h -n 100
splunk search-async 'index=ghs_ppe | stats count by level' -n 500
splunk saved-searches list --app SHC_tesco_app_ghs-next-genration
splunk saved-searches run 'ghs-mango-journey-errors' -e -1h
splunk alerts --count 20
splunk indexes
splunk dashboards list --app ghs_app
splunk dashboards panels 'GHS Overview'
```

`--json` is a global option (for example, `splunk --json search ...`) and emits
machine-readable data; default output is a human-oriented table. Prefer bounded
time ranges and result limits for searches. Use `search-async` for long-running
queries.

## Authentication and safety

Search commands need a working credential: a configured profile, a token/cookie
environment variable, or a browser session from `--chrome-auth`. Do not request,
print, or echo secrets in chat or command output. `splunk config show` redacts
secrets.

Authenticate automatically when a command needs it:

1. Use the configured profile or environment credentials first. Do not add
   `--chrome-auth` when a working credential already exists.
2. If the command fails with `Not authenticated`, `Authentication failed (401/403)`,
   or `Splunk session expired or was rejected`, retry the same command once with
   `--chrome-auth` (for example, `splunk --chrome-auth search '...'`). The CLI
   opens its dedicated Chrome window at the Splunk login page and waits up to
   five minutes for the user to sign in. Tell the user a sign-in window is open,
   then wait for the command to finish.
3. If the command reports `Chrome session was refreshed; rerun this command`,
   rerun the same command once. Do this for `search-async` and other commands
   that dispatch jobs too, so the refreshed session is used.
4. If the retry still fails, or the sign-in window times out, stop and report the
   exact error. Do not loop and do not try other auth paths.

Never type, request, or store credentials yourself. Do not run
`splunk config set-token` or `splunk config set-cookie` with values from the
agent, and do not use the bearer token or cookie in command arguments. The user
completes sign-in in the browser. Only the user should configure a long-lived
profile, by running `splunk config set-token <TOKEN>` or `splunk config
set-cookie --cookie <COOKIE> --form-key <KEY>` themselves.

Skill listing, showing, and installation are local operations and require no
Splunk credentials or network access.
