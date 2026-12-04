---
title: Reading HARIS reports
description: Interpret scanner status, finding severity, verification and changes between saved reports.
---

A report records observations from one assessment. The target, profile and run state give those observations context. In JSON, `scanner_status` and `scanner_notes` help distinguish completed, failed, partial and skipped checks. A partial or skipped scanner does not necessarily make the overall run incomplete.

## Severity, confidence and verification

Severity describes the potential impact. Confidence describes how strongly HARIS scores the available signal. The verification tier records the evidence state of a finding.

| Tier | Meaning |
| --- | --- |
| `unverified` | HARIS lacks verification for the observation. It can still warrant review. |
| `replay_verified` | A verification check reproduced the signal it tested. |
| `exploit_validated` | HARIS recorded a successful proof check for that finding. The tier applies to the tested case. |
| `refuted` | A verification check found evidence against the observation. |

A model verdict can affect confidence without changing the verification tier. The model verdict's abstention threshold is uncalibrated. Its confidence score is not a measured probability that a finding is correct.

A suppression excludes a finding from active counts without refuting it. Markdown and HTML keep refuted and suppressed findings in an appendix. JSON retains them with their status or suppression metadata.

## Changes between reports

The [local diff command](https://calghar.github.io/HARIS/reference/cli/) compares stable finding IDs. `new` and `unchanged` describe which IDs appear in the later report. An unchanged ID can still have a different verification tier.

For an ID absent from the later report, `fixed` means all scanners that originally reported it completed later. `not_retested` means at least one of those scanners did not complete, or the earlier report names no source. A `fixed` label is a comparison result, not proof that a particular change resolved the issue.

A qualified reviewer weighs the evidence and application context before acting on the remediation checklist. Report evidence may contain sensitive details, so the [authorised-use guidance](https://calghar.github.io/HARIS/explanation/authorized-use/) also applies to report sharing.
