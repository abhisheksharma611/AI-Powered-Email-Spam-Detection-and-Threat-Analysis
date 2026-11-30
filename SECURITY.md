# Security Policy

## Supported Versions

Latest `main` only. This is a college major project; security fixes land on `main` without backports.

## What This App Touches

- Gmail modification access (`gmail.modify`). Scanning reads mail; label, quarantine, block, undo, and delayed delete happen only after an authenticated owner reviews and explicitly consents to each action.
- OAuth access/refresh tokens stay in the server-side session cache. Refresh tokens are also stored in the local SQLite `oauth_store` table for later scans and the delete worker. These local stores are not encrypted at rest; protect the host and never commit or attach them.
- SQLite `emails.db` and `flask_session/` may contain real subjects, senders, or tokens. Never attach either to issues.

## Do Not Post in Issues

`.env`, `credentials.json`, `token.pickle`, access/refresh tokens, `emails.db`, or full email bodies with personal data. If you posted one by accident, tell us immediately so we can rotate keys.

## Reporting a Vulnerability

Email the maintainer (see GitHub profile) with steps to reproduce. Expect a first response within 7 days. Do not open a public issue for unpatched secrets or auth bypasses.

## Revoking Access

Google Account → Security → Third-party access → remove the app. Then delete local `emails.db` and `flask_session/` if you want a clean slate.
