# leakwatch

A small, dependency-free (Python 3.10+) scanner that finds hardcoded secrets (API keys, tokens, private keys) in files and repositories. Secrets are always redacted in the output.

## Install

```sh
pip install git+https://github.com/atg06/leakwatch
```

Or from a clone: `git clone https://github.com/atg06/leakwatch && cd leakwatch && pip install .`

> **Install only from this GitHub repository.** We have no PyPI account, so `leakwatch` is not on PyPI. A package with the same name there is not ours; do not use `pip install leakwatch`.

## Usage

```
leakwatch                 # scan current directory
leakwatch src/ config.py  # scan specific paths
leakwatch --json          # machine-readable output
leakwatch -e 'tests/*'    # skip files matching a glob (repeatable)
```

Exit code is `1` if anything is found, `0` otherwise, so it works in CI and as a pre-commit hook. A path that does not exist is an error (exit code `2`), so a typo in CI can't pass silently.

## Ignoring things

- Add `leakwatch:ignore` in a comment on a line to skip it.
- Put glob patterns in a `.leakwatchignore` file (one per line), or pass them with `--exclude`.
- `.git`, `node_modules`, virtualenvs, binary files and files over 1 MB are skipped.

## Pre-commit hook

```
#!/bin/sh
leakwatch $(git diff --cached --name-only --diff-filter=ACM) || exit 1
```

## What it detects

AWS access keys, GitHub tokens, Slack tokens, Google API keys, Stripe live keys, private key blocks, and generic `password/secret/token = "..."` assignments with high-entropy values.

## Development

```
python -m unittest discover -s tests
```

## Contributing

Issues and pull requests are welcome, especially new detection rules with tests.

## License

Apache-2.0

Previously released under MIT; since 2026-12-17 licensed under Apache-2.0.
