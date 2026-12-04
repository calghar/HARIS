---
title: What HARIS does
description: How HARIS turns black-box observations into a prioritised report and where its coverage ends.
---

HARIS is a black-box web application security auditor. It uses built-in checks and adapters for external tools to collect observations about a running application. It does not inspect application source code.

HARIS groups observations that share a finding fingerprint and retains their sources. Agreement between tools can increase confidence. The report separates estimated severity from [verification status](https://calghar.github.io/HARIS/explanation/reading-reports/). It maps findings to OWASP Top 10 categories where applicable and groups suggested fixes by effort.

## Coverage limits

Coverage depends on the authorised scope, the application and the tools that ran. A skipped tool or failed check can leave a gap even when other checks succeed. A report without active findings does not establish that the application is secure.

OWASP labels classify observations. They do not show that HARIS checked every weakness in a category. The report supports security review and remediation planning alongside source review, design review and application-specific testing.
