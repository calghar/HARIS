---
title: Set up a local dashboard
description: Start a fresh HARIS dashboard on loopback and sign in as the first administrator.
---

[Install HARIS with the web extra](https://calghar.github.io/HARIS/how-to/install/). Use a new private working directory for this setup. HARIS creates its SQLite database at `data/HARIS.db` relative to that directory. Do not start a copy of an existing dashboard database for a no-target preview. Startup can dispatch jobs already queued in the database.

## Create the first account

Supply these variables in the server process environment. HARIS creates the first administrator when both account variables are set and the user table is empty.

- `HARIS_ADMIN_EMAIL`: the administrator's email address.
- `HARIS_ADMIN_PASSWORD`: a strong, unique password.
- `HARIS_SECRET_KEY`: a random secret for this instance. Store it privately and reuse it across restarts.

Keep the bootstrap password out of shell history and tracked files. Remove both bootstrap variables from the launch environment after account creation. Changing them does not reset an existing account.

## Start on loopback

```bash
haris --web
```

Open `http://127.0.0.1:8000` in a browser on the same machine. Sign in with the first account. Keep this listener on loopback, and leave the setup token and organisation-wide report sharing unset.

On an existing dashboard, open **Scans** to review records already visible to your account. Administrators can see every record. Ordinary users see their own records unless the instance enables shared read access.

For a shared instance, use HTTPS and restrict network access. The [configuration reference](https://calghar.github.io/HARIS/reference/configuration/) describes dashboard host checks and report sharing.
