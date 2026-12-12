# Governance (`mcp-parity`)

`mcp-parity` is a small project with a single maintainer. This document says how decisions are made, which roles exist, who holds them, and what happens if the maintainer can no longer work on the project.

## Governance model

The project uses a **single-maintainer ("benevolent dictator") model**. The maintainer makes the final decision on every question: what gets merged, what goes into a release, the roadmap, the security policy and the license.

Decisions are made in public where possible:

- Feature and design discussions happen in GitHub Issues and Pull Requests.
- Security reports are handled privately as described in [`SECURITY.md`](SECURITY.md) and disclosed after a fix.
- The direction of the project is written down in [`docs/ROADMAP.md`](docs/ROADMAP.md).

Disagreements are discussed in the relevant issue or pull request. If they cannot be resolved there, the maintainer decides and records the reason in that thread. Anyone can fork the project under the terms of the AGPL-3.0.

If the project gains regular contributors, this model will be revisited and the change recorded in this file.

## Roles and responsibilities

| Role | Who | Responsibilities |
| :--- | :--- | :--- |
| **Maintainer** | Mustafa Kayaaslan ([@mustafakayaaslann](https://github.com/mustafakayaaslann)) | Reviews and merges pull requests; triages issues; keeps CI, dependencies and documentation current; cuts releases following [`docs/RELEASING.md`](docs/RELEASING.md); owns the PyPI project and the GitHub repository; enforces the [Code of Conduct](CODE_OF_CONDUCT.md). |
| **Security contact** | The maintainer | Receives private vulnerability reports (GitHub private vulnerability reporting, or `mcpparity@gmail.com`), triages them within the times in [`SECURITY.md`](SECURITY.md), prepares fixes and advisories, and credits reporters. |
| **Release manager** | The maintainer | Bumps versions, updates `CHANGELOG.md`, tags releases and approves the protected `pypi` deployment environment. |
| **Contributor** | Anyone who opens an issue or pull request | Follows [`CONTRIBUTING.md`](CONTRIBUTING.md): tests first for fixes, tests for new features, DCO sign-off on every commit, and the Code of Conduct. |

## Continuity

The project must be able to keep working (create and close issues, accept changes and publish releases) within a week if the maintainer is unable or unwilling to continue.

The access that this requires:

- **GitHub repository:** administered through the maintainer's personal GitHub account. A GitHub account successor has not been designated yet; this is planned.
- **PyPI project:** releases are published only by the repository's `release.yml` workflow through PyPI Trusted Publishing, so whoever controls the repository can publish a release. The `pypi` deployment environment's required reviewer must be updated by the new administrator.
- **Project e-mail (`mcpparity@gmail.com`):** used for security reports and conduct reports.
- **Keys and recovery codes:** planned: the PyPI, GitHub and project e-mail recovery codes will be kept in a password manager with emergency access for a trusted person. This is not in place yet, so the project does not meet this continuity goal today.

<!-- TODO (maintainer): set a GitHub account successor, set up password-manager emergency access for the PyPI and e-mail recovery codes, then remove this comment. Until both are done, do not mark `access_continuity` as Met. -->
