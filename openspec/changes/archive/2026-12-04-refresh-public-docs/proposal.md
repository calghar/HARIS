## Why

The README mixes onboarding with reference material. The hosted docs render raw repository Markdown without a shared navigation.

## What Changes

- **ADDED** A searchable docs site with getting started, concepts, guides and reference.
- **MODIFIED** The README introduces HARIS and routes readers to the docs.
- **REMOVED, BREAKING** The old flat Markdown pages and their hosted URLs. The new site replaces them without redirects.

## Capabilities

### New Capabilities

- `public-docs`: public documentation, verification and deployment.

## Blast radius

The README feeds the GitHub project page and PyPI package description through `pyproject.toml`. `GOVERNANCE.md` refers to the current agent safety page. The changelog and historical OpenSpec records retain their original paths as historical evidence. GitHub Pages switches from the repository root to a static build. `mkdocs.yml` and the Python docs dependency group have no other build callers.

## Impact

A locked Node toolchain is required to build the docs. The Python runtime, scanner behavior, API, database, report schema and benchmark data do not change.
