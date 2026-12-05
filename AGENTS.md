# AGENTS.md

Rules for anyone, human or automated, who changes this repository.

## Delivery

- Run the fast local checks before pushing. The full gate runs only in CI.
- `main` takes changes only through pull requests that pass the `gate` check and the required review check. Branches are named `<ISSUE-ID>-<slug>`.
- Nothing is deployed from this repository. Users install it themselves.

## Publication

- This repository will become public. Its files never contain internal hostnames, internal tool or orchestrator names, assistant or persona names, private paths, credentials, or data from a real password vault.
- Example vault names in docs and tests are neutral and synthetic.
- The same rule covers pull request titles, bodies and comments, including automated review comments. Paths in them are relative to the repository root, never absolute local paths.
- This rule covers the files of the repository and pull request text, not commit author or committer names or `Co-Authored-By` trailers.

## Tests

- Tests use only synthetic data or sanitised recordings from a dedicated test account.
