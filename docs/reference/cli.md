---
title: CLI reference
description: Common HARIS help, local report and dashboard options, with scan exit codes.
---

## Local commands and options

| Command or option | Effect |
| --- | --- |
| `haris --help` | Prints help and exits without contacting a target. |
| `haris --list-profiles` | Lists predefined profiles and their scanners. |
| `haris --list-scanners` | Lists registered scanners and checks. Registration does not confirm that an external executable is installed. |
| `haris diff earlier.json later.json` | Reads two local HARIS JSON reports and prints changes by finding ID. It does not contact the target. |
| `--web` | Starts the dashboard instead of a CLI assessment. An existing database can contain queued jobs. See [local dashboard setup](https://calghar.github.io/HARIS/how-to/dashboard/). |
| `--host`, `--port` | Set the dashboard bind address and port. The defaults are `127.0.0.1` and `8000`. |

## Report and log options

These options affect report generation in a CLI assessment. They do not operate on a saved report by themselves.

| Option | Effect |
| --- | --- |
| `--config` | Selects a YAML file for the CLI assessment. |
| `--output` | Sets the report directory. |
| `--formats` | Takes a comma-separated list of `json`, `markdown`, `html`, `sarif`, `csv` or `junit`. |
| `--log-level` | Accepts `DEBUG`, `INFO`, `WARNING` or `ERROR`. |
| `--fail-on` | Sets the minimum severity of active findings that trigger exit code `1`. |

See the [configuration reference](https://calghar.github.io/HARIS/reference/configuration/) for precedence and defaults.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | A scan finished without crossing a configured severity threshold, or a local command such as help or diff succeeded. A completed scan can still have findings. |
| `1` | An active finding met or exceeded `--fail-on` in a completed scan. Refuted and suppressed findings do not count. |
| `2` | The scan was incomplete, failed or was cancelled. This takes precedence over the severity threshold. |
| `3` | Invalid usage or setup. For `diff` this includes an unreadable or invalid report. |
