---
title: First look at HARIS
description: Check that the HARIS command works without contacting a target.
---

HARIS is a black-box web application security auditor. This tutorial opens its local command help and stops before any assessment.

1. [Install HARIS](https://calghar.github.io/HARIS/how-to/install/).
2. In your terminal, run:

   ```bash
   haris --help
   ```

3. Look for this line in the output:

   ```text
   HARIS: black-box web application security auditor
   ```

The command exits successfully after printing help. It needs no target, scanner tools or dashboard. Keep `--help` in the command. A bare `haris` invocation takes the assessment path and can load a target from configuration.

For an existing report, see [Reading reports](https://calghar.github.io/HARIS/explanation/reading-reports/). Before any assessment, read [Authorised use](https://calghar.github.io/HARIS/explanation/authorized-use/).
