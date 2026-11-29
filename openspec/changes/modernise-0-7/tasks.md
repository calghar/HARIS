## 1. Barrier and foundation

- [x] 1.1 Generated `tests/features/*.feature` with `openspec-bdd generate`; step bindings land with each workstream's tests, and every scenario maps to at least one test
- [x] 1.2 Renamed package `src` to `haris`; 469 tests pass (regression guard for all later tasks)
- [x] 1.3 Upgraded dependencies; `pip-audit` clean; ruff, mypy and pytest pass
- [x] 1.4 Added migration framework (yoyo) with `0001` baseline, hashed tokens, repository split of `store.py`; regression test: a 0.6.2 database opens and its scans, templates and users read back unchanged

## 2. Parallel workstreams (disjoint ownership, each in its own worktree)

- [x] 2.1 Core pipeline (`core/`, `models/`, `net/`, `ignore`, `diff`): finding identity, correlator, risk, scoped client, exit codes, baseline file; regression test: 0.6 JSON reports still load
- [x] 2.2 Built-in checks (`checks/`): soft-404 baseline, validators, confidence, TLS and cookie fixes, new checks; regression fixtures: SPA catch-all and WAF page produce zero path findings
- [x] 2.3 Scanner adapters (`scanners/`, `templates/`, `resources/config/scanners`): bug fixes, argv allow-list, process-group timeouts, redaction, Nuclei flags; golden fixtures from real tool output
- [x] 2.4 Web, auth, API (`web/`, `auth/`): routers, access control, SSRF guard, job queue, API tokens, `/api/v1`, CSP; TestClient tests for every route
- [x] 2.5 LLM layer (`llm/`): structured output, redaction, fencing, budgets, config-driven models
- [x] 2.6 Verification stage (`verify/`, `agent/`): replay verifier, LLM verdict, sandboxed agent behind two flags
  - [x] Part 1: replay verifier, oracles `reflection`, `error_signature`, `timing`, `header_presence`, `canary`, LLM verdict, `--verify`
  - [x] Deferred: oracles `content_validator` and `soft404` (need `haris.checks.baseline` and `haris.checks.validators`); `sensitive_file` findings stay `unverified` until they are registered in `haris/verify/oracles.py`
  - [x] Deferred: sandboxed agent (`haris/agent/`), `agent` stage and `stage_log`; `--agent` without `--i-have-authorization` returns exit 3 in `src/haris/agent/policy.py`, the stage runs from `src/haris/verify/pipeline.py`, and `stage_log` is on `ScanSession`
- [x] 2.7 AI-security module (`ai_security/`, `scanners/garak_scanner.py`, `scanners/promptfoo_scanner.py`); `AiSecurityScanner` is in `src/haris/ai_security/scanner.py`, and `tests/test_ai_adapter_preflight.py` imports `GarakScanner` and `PromptfooScanner`
- [x] 2.8 Reporting (`reporting/`): SARIF, CSV, JUnit, JSON schema, escaped HTML, CI integrations
- [x] 2.9 Benchmark harness (`bench/`): targets, ground truth, scorer, nightly workflow

## 3. Integration and release

- [x] 3.1 Merged workstreams in dependency order; full gate green in chunks; benchmark run with replay verification and scored per tier (juice_shop, dvwa, webgoat: `bench/results/2026-11-11-202728`); verdict threshold calibration and a baseline comparison moved to Phase 6 (4.2, 4.12)
- [x] 3.2 Independent code, security, structural and simplification reviews; findings fixed (structural refactors deferred to 4.14 to 4.17)
- [x] 3.3 README and docs updated; counts verified against code; prose gate passed; CHANGELOG complete; README counts match the registries, `docs/architecture.md` names the five templates in `template_defaults.py`, `prose-gate` on `README.md` and `docs/*.md` exited 0, and the changelog gate exited 0 after older bullets gained a past-tense verb
- [x] 3.4 Community files, CI hardening, SBOM, image scan, release automation, Dockerfile rewrite; `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `Dockerfile`, `.github/workflows/ci.yml` and `release.yml` are present, and `.github/workflows/security.yml` has the `sbom` and `trivy` jobs
- [x] 3.5 Tagged 0.7.0 after maintainer approval of commit messages; annotated tag `0.7.0` points at `7f1eff7` (merge of pull request 26, 2026-11-12) and is an ancestor of `v0.8.0`

## 4. Phase 6: follow-ups and LiteLLM on Bedrock (implemented on the GitHub-only machine; specs written first)

- [x] 4.1 Replaced the `anthropic` and `openai` SDKs with LiteLLM routed to Bedrock models; model ids and capabilities stay in config; credentials come from the AWS credential chain; no provider key variables remain in code, docs or CI; regression test: every backend call in `llm/` goes through one LiteLLM wrapper
- [x] 4.2 Ran the `verify.llm.abstain_below` calibration on the labelled bench set through the Ollama backend `granite4.1:3b-q4_K_M` (no Bedrock access); 15 valid cases were all `likely_fp`, 22 were invalid and 0 were `confirmed`, so no grid point reached the bound; the default stays 0.7 and `calibrated` is false; `bench/results/calibration/2026-11-29-142401` stays untracked and `docs/verification.md` states the threshold is uncalibrated
- [x] 4.3 Raised replay coverage for Wapiti findings (SQL injection `error_signature`, XSS `reflection`, `command_injection`, `path_traversal`, `open_redirect`, `ssrf` stay `unverified` on DVWA); target 95% precision in the replay-verified tier on a meaningful count of verified findings; `bench/results/2026-11-29-101105` records `verified_precision` 1.0 over 13, 13 and 12 `replay_verified` keys (24, 24 and 23 findings)
- [x] 4.4 Seeded the WebGoat crawl so Wapiti reaches the lesson endpoints (it ended in 3.6 s and scored recall .571 before); scored on the same 11-entry truth, unseeded `bench/results/2026-11-29-101105-rescored` has recall 0.545 and precision 1.000, seeded `bench/results/2026-11-29-164457-rescored` has recall 0.606 and precision 0.909; the seeds added two real `attack8` SQL injection findings, and `assignment5a`, `xxe/simple` and `attack5a` stay misses
- [x] 4.5 Live-tested Wapiti 3.3.x `information_disclosure` on DVWA in the sandbox and dropped the exclusion only on a clean run
- [x] 4.6 Bounded or skipped nuclei phase 2 (531 s on Juice Shop) and sslyze on plain HTTP (`ERROR_NO_CONNECTIVITY` leaves every bench session `incomplete`); `bench/results/2026-11-29-101105` Juice Shop verified phase 2 sums are 654.7 s, 594.4 s and 646.5 s
- [x] 4.7 Aligned `OWASP_MAPPINGS` with the `cleartext_password_submission` class (reports get A04 only through the Wapiti tag today)
- [x] 4.8 Refuted redirect-based catch-all hosts: `baseline.judge` returns early for non-2xx although design D3 describes a 3xx rule
- [x] 4.9 Classified nikto "This might be interesting" findings (Juice Shop `/ftp` stays a miss) and the remaining nikto and nuclei noise (`gocd-encryption-key` on the `security.txt` prefix route, WebGoat `trace.axd` header); `bench/results/2026-11-29-101105` has no Juice Shop `gocd-encryption-key` finding, and the WebGoat `/WebGoat/trace.axd` uncommon-header finding is `refuted` on every run
- [x] 4.10 Gave replay its own soft-404 control timeout (it uses the 30 s `policy.timeout_s` today), replayed every PoC request (only the first today), and kept the skip note in `errors` on a failed scan (`finish()` can drop it)
- [x] 4.11 Live-verified the unverified surfaces: ZAP end to end, garak and promptfoo output shapes, `action.yml` and the GitLab template, the web UI in a browser, the web agent with real Docker, XXE out of band; ZAP 2.16.1 on Juice Shop (`tmp/live-6-1/zap/run-20261129-184135`): 200 findings, no errors, end-to-end run exit 0 with status `completed`, and the fixture keys were corrected to the live report; garak (`bench/results/2026-11-28-live-6-1/garak-20261128-225244`): 12 checks passed, 0 findings; promptfoo (`bench/results/2026-11-29-live-6-1/promptfoo-20261129-162658`): 17 checks passed, 0 findings, remote generation off so three plugins produced no tests; `action.yml` and the GitLab template (`bench/results/2026-11-28-live-6-1`): 15 checks passed each; web agent (`bench/results/2026-11-13-live-6-1/agent`): container-runtime test passed; XXE (`bench/results/2026-11-13-live-6-1/xxe-20261113-230150`): Wapiti sent out-of-band payloads, the report holds 0 `XML External Entity` findings; web UI: checked in a browser by the maintainer on 2026-11-29, no artifact stored
- [x] 4.12 Ran the benchmark with a baseline profile and recorded the scores with raw artifacts in `bench/results/2026-11-29-101105`
- [x] 4.13 Closed the DNS-rebinding window for external scanners: pin the vetted IP per tool (nuclei, nmap, nikto, sslyze, Wapiti) or run them in a network that blocks private ranges; the 0.7.0 fix only re-vets the host right before each tool starts (security review H-2)
- [x] 4.14 Replaced decorator-based registration with explicit built-in maps for checks, scanners and oracles, removed the second scanner registry and the trigger-only imports (structural review S-01)
- [x] 4.15 Split `cli.py` into parser, command handlers and scan orchestration modules, with `main` as dispatch only (S-02)
- [x] 4.16 Moved Nuclei template selection and argv construction out of `nuclei_scanner.py` into a data-only module (S-05)
- [x] 4.17 Split `bench/run.py` into target preparation and authentication, and command execution, with CLI dispatch left in `run.py` (S-06)
