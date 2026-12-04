---
title: Troubleshoot HARIS
description: Resolve installation and local dashboard issues, and identify gaps in a saved report.
---

## The shell cannot find the command

Run `uv tool list` to check that uv installed HARIS. If the tool is installed but its executable directory is missing from `PATH`, run `uv tool update-shell` and open a new terminal. Use [the help check](https://calghar.github.io/HARIS/tutorials/first-look/) to confirm the command works.

## The dashboard does not open

- If startup reports a missing web module, check that the installed package includes the [web extra](https://calghar.github.io/HARIS/how-to/install/).
- If the server reports that the address is in use, choose a free port with `--port`. Keep the loopback bind and use the same port in the browser.
- If the local URL redirects to HTTPS, check for an inherited `HARIS_FORCE_HTTPS` setting. Use the plain HTTP URL only for the fresh loopback setup. Keep HTTPS on shared services.
- If the first administrator cannot sign in, check the working directory and both bootstrap variables. A database that already contains users keeps those accounts. A disabled account cannot sign in, even with the correct password.

## A saved report has gaps

Check the scan state, scanner statuses and notes before treating missing findings as good news. An external tool missing from the runner's `PATH` can leave gaps even when HARIS wrote a report. A `partial` or `skipped` scanner also limits coverage, even when the overall state is `completed`.

See [Reading reports](https://calghar.github.io/HARIS/explanation/reading-reports/) for verification tiers and report comparisons.
