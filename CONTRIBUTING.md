# Contributing to HARIS

[Governance](GOVERNANCE.md) lists changes that need an issue before a pull request.

## Setup

Local development requires Python 3.13 or later and `uv`.

```bash
git clone https://github.com/calghar/HARIS
cd HARIS
uv sync --extra web --extra reporting --extra llm
```

`uv sync` installs the `dev` dependency group by default.

## Documentation

The docs build requires npm and the Node.js version pinned in [`docs/.node-version`](docs/.node-version).
The check builds the site and validates its links.

```bash
npm ci --prefix docs
npm --prefix docs run check
```

## Running Tests

```bash
uv run pytest tests/ -m "not docker"
```

The standard test run excludes Docker tests and needs no live scanners.

## Code Style

- Python 3.13+ with type hints
- Pydantic `BaseModel` for data models
- `logging` module for output (no bare `print`)
- Keep modules under ~300 lines
- Lint with `ruff check src/haris/ tests/`

## Adding a Scanner

1. Create `src/haris/scanners/{name}_scanner.py` subclassing `BaseScanner`
2. Implement `scan()` and `parse_results()`
3. Add it to `SCANNER_REGISTRY` in `src/haris/scanners/__init__.py`
4. Add config in `src/haris/resources/config/default_config.yaml`
5. Add tests in `tests/test_{name}_scanner.py`

See `src/haris/scanners/nuclei_scanner.py` for a complete example.

## Adding a Check

Same pattern as scanners, but in `src/haris/checks/` and added to `CHECK_REGISTRY` in `src/haris/checks/__init__.py`.

## Adding an LLM Prompt

1. Create a `.j2` template in `src/haris/llm/templates/qa/` or `src/haris/llm/templates/enrichment/`
2. Add a method to `PromptBuilder` or `EnrichmentPromptBuilder` that calls `render_template()`
3. All prompt methods return `(system_prompt, user_prompt)` tuples

## Commit Messages

Use conventional style: `fix:`, `feat:`, `refactor:`, `test:`, `docs:`.
Keep the first line under 72 characters.

## Pull Requests

- One feature or fix per PR
- Include tests for new functionality
- Update `CHANGELOG.md` under an `Unreleased` section
- The [standard test run](#running-tests) must pass before submission
