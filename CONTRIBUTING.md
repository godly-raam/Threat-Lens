# Contributing to Threat Lens

Thanks for taking the time to improve the project.

Threat Lens is a research prototype. Contributions should improve correctness, explainability, maintainability, or test coverage without overstating the product's security guarantees.

## Before you start

- Check existing issues and pull requests for related work.
- For a larger change, open an issue first and describe the problem and proposed approach.
- Never include real malware, confidential attachments, personal data, secrets, or production credentials in issues or commits.

## Development workflow

1. Create a focused branch from the current base branch.
2. Make the smallest change that addresses the problem.
3. Add or update tests for the behavior.
4. Run `ruff check .`, `mypy main.py modules scripts`, and the tests in `docs/DEVELOPMENT.md`.
5. Update the relevant docs and changelog.
6. Open a pull request with a summary, test results, limitations, and manual browser checks where relevant.

## Code and documentation expectations

- Keep Python and JavaScript readable and consistently formatted.
- Prefer explicit result states over implying that an unclassified file is benign.
- Preserve inspection-coverage and extension-mismatch information.
- Do not turn heuristic output or softmax confidence into a malware-probability claim.
- Do not silently loosen the browser release policy.
- Explain any change to file permissions, host permissions, upload behavior, or retention.
- Update README/docs when behavior changes.

## Tests and demo data

Use generated fixtures from python create_test_samples.py. These files are synthetic and are not a representative malware evaluation dataset. Do not add live malware to the repository.

## Pull request checklist

- [ ] The change has a clear purpose and limited scope.
- [ ] Tests were added or updated.
- [ ] Python and Node checks pass.
- [ ] Dashboard/extension behavior was manually checked where applicable.
- [ ] Docs and changelog were updated.
- [ ] No secrets, private data, or real malware were added.
- [ ] Security claims are supported by measured evidence.
