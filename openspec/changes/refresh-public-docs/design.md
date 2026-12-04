## Context

GitHub Pages renders the repository root. MkDocs is configured but does not publish it. PyPI renders `README.md` as the package description.

## Goals / Non-Goals

Replace the public docs and make their build reproducible. Leave the Python runtime, release workflow, historical records and local calibration data alone.

## Decisions

- Use Starlight with a locked Node toolchain. Stage the canonical Markdown directories into Starlight's content tree at build time.
- Use the existing `/HARIS/` base. Retire the flat Markdown paths and their hosted URLs without redirects.
- Exercise CLI examples with help output only. The site build and its checks contact no scan target.

## Risks / Trade-offs

- PyPI does not share the GitHub Markdown base. README assets and reader links use public absolute URLs.
- Governance links would break when the old pages are deleted. Retarget the current reference without changing policy.
- Local files could leak into Pages. Publish only the static build artifact.

## Migration Plan

Validate the build in a pull request before moving Pages to GitHub Actions. If deployment fails, restore branch publishing and revert the docs commit through the usual review process.
