# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.3.x | yes |
| 0.2.x and older | no |

## Reporting a vulnerability

Please do not open a public issue for a vulnerability. Use GitHub's private vulnerability
reporting on this repository ("Security" tab, "Report a vulnerability"). If that option is not
available, open an issue that asks the maintainer for a private contact, without technical
details.

Include the RuleGate version (`rulegate --version`), the command, the configuration and, where
possible, a minimal rule or manifest that reproduces the problem. You should receive an
acknowledgement within seven days. This is a personal research project: there is no bug bounty
and no service-level commitment.

## What counts as a vulnerability

RuleGate reads untrusted inputs: Sigma rules from pull requests, dataset manifests, downloaded
archives and EVTX files, Git revisions, and JSON results. Examples of reportable problems:

- a file written outside the cache or report folder (path traversal, links in archives);
- code from a dataset, rule or manifest being executed;
- a dataset accepted without matching its SHA-256 pin;
- a download that ignores the size limit or a non-HTTPS scheme being followed;
- a command-line option injected into `git` through a revision name;
- a YAML input that is accepted with aliases or above the 1 MiB limit, or a converted rule query
  that can write to SQLite or read anything but the events table;
- script or external content executed by the HTML report;
- a wrong input producing PASS instead of ERROR.

A detection rule that misses an attack, or a statistical limitation documented in
[docs/METHODOLOGY.md](docs/METHODOLOGY.md) and [docs/LIMITATIONS.md](docs/LIMITATIONS.md), is a
quality issue, not a vulnerability.

## Handling attack datasets

The attack recordings are logs of real offensive tools. RuleGate only parses them as event data;
it never runs anything they contain. Keep `data/` out of Git (it is ignored) and do not open the
archives with tools that execute content. The threat model is in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
