# Configuration

HARIS reads one YAML file and a set of environment variables. Command-line flags override both.

## Config file

HARIS loads the first file that exists. Files are not merged.

1. `--config <path>`
2. `HARIS_CONFIG`
3. `./config/default_config.yaml` in the working directory
4. The packaged `src/haris/resources/config/default_config.yaml`

A missing file logs a warning and HARIS runs on built-in defaults. The web dashboard and `haris llm` skip entry 1.

## Precedence

Highest first:

1. Command-line flags: `--url`, `--profile`, `--output`, `--formats`, `--log-level`
2. Environment variables that override YAML keys, listed in [Scan defaults](#scan-defaults) and [Target auth](#target-auth)
3. The YAML file
4. Built-in defaults

Only the nine variables in those two groups override YAML keys. Every other variable is read from the process environment when used and has no YAML key.

## Setting variables

`.env.example` lists the scan and web variables. Docker Compose passes `.env` to the `web` and `cli` services. HARIS code has no `.env` loader, so outside Docker export the variables in the shell.

Flags accept `1`, `true` or `yes`, in any case, except where noted.

## Secrets

No default, except `HARIS_SECRET_KEY`. Never commit these values. Target auth values are in [Target auth](#target-auth). The LLM key is in [LLM](#llm). `HARIS_SETUP_TOKEN` is in [Accounts and OIDC](#accounts-and-oidc).

| Variable | Default | Effect |
| -------- | ------- | ------ |
| `HARIS_SECRET_KEY` | random 64-character hex value per process start | Session signing secret. Generate one with `python -c "import secrets; print(secrets.token_hex(32))"` |
| `HARIS_ADMIN_PASSWORD` | unset | Bootstrap admin password. Used with `HARIS_ADMIN_EMAIL` |
| `HARIS_OIDC_CLIENT_SECRET` | empty | OIDC client secret |
| `HARIS_SMTP_PASSWORD` | empty | SMTP password |

## Scan defaults

Each variable overrides the YAML key shown. The default is the value in `default_config.yaml`, which equals the built-in default.

| Variable | Default | Effect |
| -------- | ------- | ------ |
| `HARIS_CONFIG` | unset | Path of the YAML file. Read before `./config/default_config.yaml`. Not a YAML override |
| `HARIS_TARGET_URL` | `https://example.com` | Default scan target. YAML `target.url` |
| `HARIS_PROFILE` | `full` | Default scan profile. YAML `profile`. `haris --list-profiles` lists the names |
| `HARIS_OUTPUT_DIR` | `./reports` | Report directory. YAML `output_dir` |
| `HARIS_LOG_LEVEL` | `INFO` | Log level. YAML `log_level`. The `--log-level` flag accepts `DEBUG`, `INFO`, `WARNING` and `ERROR` |
| `HARIS_TEMPLATE_DIR` | `./templates` | Scanner template directory. YAML `template_dir` |

## Target auth

Values for the target under test. Set `target.auth.method` in YAML to `none`, `cookie`, `header` or `form`. The default is `none`.

| Variable | Default | Effect |
| -------- | ------- | ------ |
| `HARIS_AUTH_HEADER` | empty | Auth header value for the target. YAML `target.auth.header_value`. The header name is `target.auth.header_name`, default `Authorization` |
| `HARIS_AUTH_COOKIE` | empty | Auth cookie value for the target. YAML `target.auth.cookie_value`. The cookie name is `target.auth.cookie_name` |
| `HARIS_AUTH_USERNAME` | empty | Auth username for the target. YAML `target.auth.username`. Form field names default to `username` and `password` |
| `HARIS_AUTH_PASSWORD` | empty | Auth password for the target. YAML `target.auth.password` |

## Web server and access

Read by `haris --web` and the container. The bind address defaults to `127.0.0.1` and the port to `8000`. Change them with `--host` and `--port`.

| Variable | Default | Effect |
| -------- | ------- | ------ |
| `HARIS_WEB_VERIFY_DEFAULT` | `replay` | Verification mode for web scans when the request sets none: `off`, `replay` or `llm`. Any other value stops startup. See [verification](verification.md) |
| `HARIS_TARGET_ALLOWLIST` | empty | Comma-separated host globs that skip ownership proof. Patterns and hosts are lowercased before matching |
| `HARIS_ALLOW_PRIVATE_TARGETS` | `false` | Allow private and loopback target addresses. Only the value `true` enables it, in any case. The CLI uses `--allow-private` |
| `HARIS_SHARE_SCANS_ORG_WIDE` | `false` | Every user can read all scans. Only owners and admins can change them |
| `HARIS_AGENT_DISABLED` | unset | The value `1` stops the agent from running on any scan. See [agent safety](agent_safety.md) |
| `HARIS_MAX_CONCURRENT_SCANS` | `2` | Scans that run at once. At least 1. A non-integer or a value below 1 stops startup |
| `HARIS_FORCE_HTTPS` | `false` | Redirect `http://` requests to `https://`. Also marks the Starlette session cookie HTTPS-only |
| `HARIS_ALLOWED_HOSTS` | unset | Comma-separated hosts. When set, any other Host header is rejected and www redirect is off. When unset, there is no host check |
| `HARIS_COOKIE_SECURE` | `auto` | `true` forces the Secure flag and `false` omits it. Any other value, including `1` and `yes`, follows the request scheme. Applies to the session cookie and the CSRF seed cookie |

## Accounts and OIDC

See [authentication](authentication.md) for roles, registration and OIDC setup.

| Variable | Default | Effect |
| -------- | ------- | ------ |
| `HARIS_ADMIN_EMAIL` | unset | Bootstrap admin email. Startup creates the admin, role `admin`, when this and `HARIS_ADMIN_PASSWORD` are set and the user table is empty |
| `HARIS_SETUP_TOKEN` | unset | `/auth/setup` answers 404 until this is set, and once a user exists. The form field `setup_token` is compared with this value |
| `HARIS_ALLOWED_EMAIL_DOMAINS` | `example.com` | Comma-separated registration domains. Empty allows any |
| `HARIS_OIDC_ENABLED` | `false` | Turn on OIDC sign-in. Needs `HARIS_OIDC_ISSUER` and `HARIS_OIDC_CLIENT_ID`; with either empty, OIDC stays off |
| `HARIS_OIDC_ISSUER`, `HARIS_OIDC_CLIENT_ID` | empty | OIDC provider issuer URL and client ID |

## SMTP

Email verification. With SMTP off, the verification link is logged and an admin activates accounts.

| Variable | Default | Effect |
| -------- | ------- | ------ |
| `HARIS_SMTP_ENABLED` | `false` | Send verification email. Otherwise the link is logged |
| `HARIS_SMTP_HOST`, `HARIS_SMTP_PORT` | `localhost`, `587` | SMTP server |
| `HARIS_SMTP_USERNAME` | empty | SMTP username for email verification. Login runs when a username is set |
| `HARIS_SMTP_USE_TLS` | `true` | Any value other than `false` keeps TLS on. TLS means STARTTLS |
| `HARIS_SMTP_FROM`, `HARIS_SMTP_FROM_NAME` | `noreply@example.com`, `HARIS Security Platform` | Sender address and name |
| `HARIS_PUBLIC_URL` | unset | When set, the only base for emailed verification links. When unset, SMTP does not send and the link is logged from the request base URL |

## LLM

The LLM features need the `llm` extra and `llm.model`. See [LLM integration](llm_integration.md) for backends and [upgrading](upgrading.md) for migration.

| Variable | Default | Effect |
| -------- | ------- | ------ |
| `LITELLM_API_KEY` | unset | LLM gateway key. The variable name is `llm.api_key_env`, so a different name works. Logs and errors hide the value. An empty value counts as no key |

YAML keys under `llm`:

| Key | Default | Effect |
| --- | ------- | ------ |
| `llm.model` | empty | Model as `<route>/<id>`, for example `ollama_chat/llama3.1`. Required for LLM features |
| `llm.api_base` | empty | Gateway URL. Empty for direct provider calls |
| `llm.api_key_env` | `LITELLM_API_KEY` | Name of the variable that holds the key |
