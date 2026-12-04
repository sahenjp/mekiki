# Selection rubric

## Priority profiles

| Profile | Emphasize | Acceptable trade-off |
|---|---|---|
| `production-safe` | release cadence, maintainer continuity, security history, license fit, small attack surface | slower adoption and more dependencies |
| `fast-modern` | current runtime support, active releases, feature velocity, ecosystem integration | shorter maturity history |
| `minimal-deps` | dependency count, transitive risk, binary size, simple build | fewer integrations and manual feature work |

Score each candidate from 0 to 5 per dimension. Weight the selected profile first, then report raw evidence. A score is a decision aid, not a fact.

## Mature, stable, or abandoned

Maturity is supported by sustained releases, responsive issue triage, more than one maintainer, compatible recent runtime support, and documentation that matches the current release. A repository is a warning sign when releases stop while issues accumulate, links rot, manifests target unsupported runtimes, or the latest changelog contains no migration path. Do not label a project abandoned from one quiet month alone.

## License compatibility

MIT, BSD, ISC, and Apache-2.0 are generally permissive for proprietary and open-source consumers, subject to notice and attribution obligations. LGPL may require dynamic-linking or relinking compliance review. GPL and AGPL can impose reciprocal source obligations. SSPL is often unsuitable for ordinary product distribution. Confirm the SPDX identifier and the actual package metadata before deciding.

## Slopsquatting red flags

Reject or quarantine a candidate when package spelling differs subtly from the claimed project, the registry has no verified repository backlink, the package is extremely new with implausibly high activity, publisher identity is inconsistent, the archive is yanked or unavailable, install hooks are unexpected, or package metadata and repository metadata disagree. A warning requires an explicit explanation. Never infer legitimacy from a name alone.
