# public-docs Specification

## Purpose
TBD - created by archiving change refresh-public-docs. Update Purpose after archive.
## Requirements
### Requirement: Reader entry points
The public documentation SHALL provide a short README and a hosted site with onboarding, configuration, troubleshooting and report interpretation. The quickstart SHALL display its expected output without contacting a scan target.

#### Scenario: New user previews the CLI
- **GIVEN** HARIS is installed
- **WHEN** a reader runs the documented quickstart
- **THEN** the command exits successfully and prints the documented output excerpt

### Requirement: Replacement site
The published docs SHALL work below the repository's existing Pages base path. Old flat paths SHALL be retired without redirects. Current repository entry points SHALL use the new pages.

#### Scenario: Pages serves the replacement site
- **WHEN** the docs build finishes
- **THEN** the landing page and every linked local page, asset and fragment resolve under the configured base
- **AND** the output contains no legacy flat documentation routes

### Requirement: Reviewed publication
The docs pipeline SHALL validate pull requests without changing the public site. Only a successful build from the default branch SHALL be eligible for publishing.

#### Scenario: A docs pull request runs checks
- **WHEN** a pull request changes the docs
- **THEN** the build and link checks run and publication does not run

