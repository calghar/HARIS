---
title: Configuration reference
description: HARIS configuration precedence, report defaults and dashboard access settings.
---

## CLI configuration

The CLI reads one YAML file. In order, it selects the path from `--config`, the path from `HARIS_CONFIG`, `./config/default_config.yaml` if present, or the packaged default. A missing explicitly selected file produces a warning and uses built-in defaults with applicable overrides. HARIS does not try the next file or merge files.

Supported CLI flags override their matching settings. Mapped environment variables override YAML values. Built-in defaults supply values missing from those sources.

| YAML key | Environment override | CLI override | Default |
| --- | --- | --- | --- |
| `output_dir` | `HARIS_OUTPUT_DIR` | `--output` | `./reports` |
| `report_formats` | None | `--formats` | Markdown and JSON |
| `log_level` | `HARIS_LOG_LEVEL` | `--log-level` | `INFO` |

The table gives built-in defaults. The packaged YAML also selects HTML output.

The packaged configuration contains assessment defaults. Its presence does not confer [authorisation](https://calghar.github.io/HARIS/explanation/authorized-use/). The help and report comparison commands in the [CLI reference](https://calghar.github.io/HARIS/reference/cli/) do not load assessment settings.

## Dashboard settings

The dashboard reads server and account settings from the process environment. `--config` does not select a dashboard server configuration. HARIS does not load a local `.env` file itself.

| Variable | Effect |
| --- | --- |
| `HARIS_ADMIN_EMAIL`, `HARIS_ADMIN_PASSWORD` | Create the initial administrator on startup when both are set and there are no users. |
| `HARIS_SECRET_KEY` | Supplies the session signing and CSRF secret. If unset, HARIS generates a new value at startup. |
| `HARIS_SETUP_TOKEN` | Enables token-based first-account setup on an empty instance. The setup page is unavailable when unset or when a user exists. |
| `HARIS_ALLOWED_HOSTS` | Restricts accepted HTTP Host headers to a comma-separated list. When unset, HARIS applies no host allowlist. |
| `HARIS_FORCE_HTTPS` | Redirects HTTP requests to HTTPS. This does not provide TLS termination. |
| `HARIS_COOKIE_SECURE` | Controls the Secure flag on session and CSRF cookies. The default, `auto`, follows the request scheme. |
| `HARIS_SHARE_SCANS_ORG_WIDE` | Allows signed-in users to read other users' scan records. The default is off. |

Passwords, setup tokens and signing keys belong in private runtime configuration. The [dashboard guide](https://calghar.github.io/HARIS/how-to/dashboard/) covers the local setup.
