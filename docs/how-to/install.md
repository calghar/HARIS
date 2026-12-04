---
title: Install HARIS
description: Install the published HARIS CLI with uv and choose optional dashboard and reporting dependencies.
---

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) first. The [HARIS package on PyPI](https://pypi.org/project/haris/) requires Python 3.13 or later. These commands ask uv to use Python 3.13 in an isolated tool environment.

## Install the CLI

For command help and local report comparison, install the base package:

```bash
uv tool install --python 3.13 haris
```

## Add the dashboard or formatted HTML reports

Use the following install command for both extras. For the dashboard alone, use only the `web` extra. The `reporting` extra renders the Markdown content of new HTML reports as HTML.

```bash
uv tool install --python 3.13 'haris[web,reporting]'
```

You do not need external scanners to print help, compare saved reports or open the dashboard. The Python package does not install their executables.

Follow [First look at HARIS](https://calghar.github.io/HARIS/tutorials/first-look/) to check the installation. If the shell cannot find `haris`, see [Troubleshooting](https://calghar.github.io/HARIS/how-to/troubleshooting/).
