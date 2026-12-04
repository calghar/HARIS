<p align="center">
  <img src="assets/haris_logo.png" alt="HARIS" width="400"><br>
  <em>Black-box web security audit framework. Scan, correlate, prioritise, remediate.</em><br><br>
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License"></a> <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.13+-blue.svg" alt="Python"></a> <a href="https://owasp.org/www-project-top-ten/"><img src="https://img.shields.io/badge/OWASP-Top%2010%202025-red.svg" alt="OWASP"></a>
</p>

> Testing requires explicit, written permission from the system owner.
> The [legal notice](https://github.com/calghar/HARIS/blob/main/LEGAL_NOTICE.md) states the terms.
> The [authorised-use guide](https://calghar.github.io/HARIS/explanation/authorized-use/) explains scope.

HARIS combines duplicate findings from security checks and ranks them in one report. LLM analysis is optional.

## Install

This command installs the CLI from [PyPI](https://pypi.org/project/haris/) with `uv`.
HARIS requires Python 3.13 or later.

```bash
uv tool install --python 3.13 haris
```

The [installation guide](https://calghar.github.io/HARIS/how-to/install/) covers other install methods.

## Quickstart

The CLI help works without contacting a scan target.

<!--quick-start-begin-->

```bash
haris --help
```

The help output includes this line:

```text
HARIS: black-box web application security auditor
```

<!--quick-start-end-->

The [first-look tutorial](https://calghar.github.io/HARIS/tutorials/first-look/) introduces the CLI.

## Documentation

The [documentation home](https://calghar.github.io/HARIS/) links to guides and reference pages.

- How-to: [Dashboard](https://calghar.github.io/HARIS/how-to/dashboard/), [troubleshooting](https://calghar.github.io/HARIS/how-to/troubleshooting/)
- Reference: [CLI](https://calghar.github.io/HARIS/reference/cli/), [configuration](https://calghar.github.io/HARIS/reference/configuration/)
- Concepts: [Overview](https://calghar.github.io/HARIS/explanation/overview/), [reading reports](https://calghar.github.io/HARIS/explanation/reading-reports/), [benchmarks](https://calghar.github.io/HARIS/explanation/benchmarks/)

## Contributing

The [contributor guide](https://github.com/calghar/HARIS/blob/main/CONTRIBUTING.md) covers development setup, checks and pull requests.

## Security

The [security policy](https://github.com/calghar/HARIS/security/policy) explains how to report a vulnerability in HARIS privately.

## License

HARIS is available under the [MIT License](https://github.com/calghar/HARIS/blob/main/LICENSE).
