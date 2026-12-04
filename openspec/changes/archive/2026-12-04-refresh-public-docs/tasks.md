## 1. Requirements

- [x] 1.1 Generate the executable scenarios and confirm that the new scenarios fail before implementation.

## 2. Documentation

- [x] 2.1 Replace the README, docs and current repository links.
- [x] 2.2 Build and check the new site below `/HARIS/`.
- [x] 2.3 Retire MkDocs and verify that the Python dependency lock still resolves.

## 3. Publication

- [x] 3.1 Run the docs and package checks. Obtain approval before pushing the docs PR.
- [x] 3.2 Switch Pages to GitHub Actions after merge and verify the site.

`litellm==1.108.3` allows `filelock` 4.x. The lock takes `filelock` 4.3.2, which fixes `CVE-2026-112913`.
