# Repository naming and discoverability

Status: **evaluation only**. No repository rename is performed in this task. The
installed command names `admin` and `admind` stay stable regardless of the repository
name decision.

## Options

| Option | Searchability | Namespace fit | Migration cost | Assessment |
| --- | --- | --- | --- | --- |
| Retain `admin` | Low: `admin` is a generic term shared by many repositories, packages, and topics; searches need extra terms such as `admind`, `FIDO2`, or `Fedora` | Matches the repository's current role as a personal administration project and the existing `admind` package/command | None now; links, remotes, packaging URLs, and issue references continue to resolve | Lowest risk for the 0.2.0 release candidate |
| Rename to `fido-admin` | High: names the FIDO2 capability and admin purpose directly; less ambiguity in GitHub and web search | Describes the security model clearly, while `admin`/`admind` executable/package names remain stable | Moderate: repository URL, README/docs links, packaging URL/Source0, release and CI links, git remotes, issue/PR references, bookmarks, and any downstream automation need review or redirects | Attractive long-term identity, but unnecessary for this release |

## Affected references

If the repository is renamed later, the owner should audit and update:

- **Repository and git metadata:** `origin` remotes, local clone instructions,
  GitHub issue/PR links, branch protection or automation hooks, and any badges or
  release links.
- **Packaging:** `packaging/admind.spec` `URL`, `Source0` archive naming/build
  instructions, RPM changelog/source references, and any COPR/dist-git repository
  names. Package name `admind` and command names `admin`/`admind` do not change.
- **Documentation:** `README.md` links (design, protocol, runbook, security,
  changelog), `SECURITY.md`, `docs/*.md`, issue templates/roadmap references, and
  links in release notes.
- **Scripts and tooling:** `scripts/hardware-smoke.py` paths/messages, CI
  checkout/workflow references, virtual-key testing instructions, and any external
  automation or bookmarks.
- **Downstream consumers:** package maintainers, mirror/fork references, security
  report instructions, and links in prior issues/PRs. GitHub usually redirects old
  repository URLs, but redirects are not a substitute for updating source-controlled
  references and cannot cover non-GitHub mirrors or archive names.

## Recommendation for owner review

**Retain `admin` for the 0.2.0 release candidate.** The repository is still gated on
hardware and independent review, and a rename adds link/packaging migration work
without changing the security or recovery properties under test. Keep
`admin`/`admind` executable and package names stable. If discoverability becomes a
priority after the release gates pass, consider renaming only the repository to
`fido-admin` in a separate owner-approved change with redirects, packaging URL
updates, and a full link audit; do not rename the executables as part of that move.
