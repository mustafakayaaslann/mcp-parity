## Summary

Describe the change and link the related issue (for example, `Fixes #123`).

> [!CAUTION]
> Do not open public pull requests for unpatched security vulnerabilities. Follow `SECURITY.md` to report them privately.

## Contributor License Agreement (CLA)

`mcp-parity` is licensed under `AGPL-3.0-only` with a parallel commercial license option. Every contributor must sign the CLA via GitHub CLA Assistant before a pull request can merge (see `CONTRIBUTING.md`).

## Verification checklist

- [ ] Added a regression test before writing the fix, confirmed it failed first, and verified it passes after the fix
- [ ] Did not add `@pytest.mark.skip`, `@pytest.mark.xfail`, relaxed thresholds, or fixture-specific strings in sanitizer rules
- [ ] Ran `pytest -m "not perf"` locally and observed all non-perf tests pass
- [ ] Recorded test environment below (OS and Python version)

## Local test environment

- OS:
- Python version:
- Command run: `pytest -m "not perf"`
