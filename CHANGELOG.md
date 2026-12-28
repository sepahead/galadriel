# Changelog

## Abbreviations

| Short form | Meaning |
|---|---|
| ACL | access control list |
| AR(1) | first-order autoregressive model |
| API | application programming interface |
| ASCII | American Standard Code for Information Interchange |
| AUC | area under the receiver operating characteristic curve |
| CA | certificate authority |
| CI | continuous integration |
| CLI | command-line interface |
| CN | certificate common name |
| CUSUM | cumulative sum |
| DoF | degrees of freedom |
| DOI | digital object identifier |
| `et al.` | and others |
| EuroS&P | European Symposium on Security and Privacy |
| FAR | false-alarm rate |
| IEEE | Institute of Electrical and Electronics Engineers |
| JSON | JavaScript Object Notation |
| JSONL | JavaScript Object Notation Lines |
| KSG | Kraskov–Stögbauer–Grassberger |
| mTLS | mutual Transport Layer Security |
| MSRV | minimum supported Rust version |
| NaN | not a number |
| NCP | Neuro-Cybernetic Protocol |
| NIS | normalized innovation squared |
| PID | partial information decomposition |
| ROS / ROS 2 | Robot Operating System / Robot Operating System 2 |
| SBOM | software bill of materials |
| SHA | Secure Hash Algorithm |
| SHA-256 | Secure Hash Algorithm 256 |
| SoK | systematization of knowledge |
| SPKI | Subject Public Key Info |
| SSH | Secure Shell |
| TTL | time to live |
| URL | Uniform Resource Locator |
| UTF-8 | 8-bit Unicode Transformation Format |
| WebPKI | Web Public Key Infrastructure |
| XOR | exclusive OR |

This file documents all notable project changes.
It uses the [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format.
The project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Before `1.0`, minor releases can contain breaking changes.

## [Unreleased]

### Security

- Raise `pin-project-lite` from yanked 0.2.17 to 0.2.19 in the root lock. Only
  pin-project-lite's version and checksum change. Its license record continues the projection
  chain; counts stay at 381 packages and 705 assignments.
- Raise `tokio` from 1.53.1 to 1.54.1 in the root lock for RUSTSEC-2026-0386 (the safe
  `AsyncFd` constructors violate I/O safety). Only tokio's version and checksum change. The
  tokio license record continues the projection chain; counts stay at 381 packages and 705
  assignments.

### Fixed

- Detect changes to file contents even when the size and timestamps stay the same.
  Recheck the open file and compare digests across the publication guard and final rename.
  These checks do not exclude concurrent writers.

### Changed

- Update the optional `ncp-loop` reader to `sepahead-ncp-core` `2.0.0-rc.8` at
  `52716db0f7448b1caf7ddc1bb9ddd788d34f69a0` (revision 8 of the NCP 2 specification).
  Check the locked SDK version and the direct runtime import. Keep the recorded CREBAIN runs
  and the root workspace's separate NCP 1 and PID pins unchanged.
- Update the independent `galadriel-local-adapter` NCP 2 pin from `sepahead-ncp-core` `2.0.0` at
  `2e24ef5b89feb3f1e4f4972e290201d93e2d0a8d` (revision 4) to `2.0.0-rc.7` at
  `51de40f4ba00d39da3d9f55898903bb7bde256dd` (revision 7 of the NCP 2 specification) in its
  manifest, lockfile, source profile, source verifier, and documentation. The root workspace keeps
  its separate NCP 1.0.0-rc.1 dependencies.
- Move the independent `galadriel-local-adapter` from the `ncp-local` private-pipe owner to NCP 2:
  the `ncp-loop` feature and the `galadriel-ncp-loop` binary assess the recorded world transcripts
  of a CREBAIN NCP 2 loop run. They use the NCP 2 Rust core `sepahead-ncp-core` 2.0.0 at commit
  `2e24ef5b89feb3f1e4f4972e290201d93e2d0a8d` (revision 4 of the NCP 2 specification). The reader
  checks each world transcript with the NCP 2 verifier, the state chain of its steps, and the
  manifest, and then feeds each drone's observed innovations to one scalar monitor; a missing
  innovation after activation retires that drone's track. Seven tests read three recorded CREBAIN
  runs (`tests/fixtures`). The manifest, lockfile, source profile, source verifier and its tests,
  the local-adapter workflow, and the documentation follow. The root workspace keeps its NCP
  1.0.0-rc.1 dependencies.
- Move the independent `galadriel-local-adapter` to the released `ncp-local` 1.0.1 SDK at
  commit `99e9adce147fe5bc770d2dcfe5f21cbd2274efeb`, the NCP tag `sdk-v1.0.1`, in its manifest,
  lockfile, source profile, and source verifier. The SDK patch release keeps every byte on the
  wire and every public interface. The root workspace keeps its NCP 1.0.0-rc.1 dependencies.
- Rewrite the agent contract. `AGENTS.md` gains an authority-and-workflow section
  (agents may merge CI-green pull requests to `main`; tags, releases, reference
  deletion, and settings stay release-operator actions) and an artifact-classes
  section. `CLAUDE.md` imports `AGENTS.md`. The pin table becomes a pointer to
  `Cargo.lock` and `.ncp-consumer`, which also corrects a stale wire-0.8 statement.
  Maintainer workflows gain the coupled release records and their generators.
- Move the optional NCP integration from the immutable `v0.8.0` commit (wire
  0.8) to the untagged NCP 1.0.0-rc.1 candidate at commit
  `2819dae3b6338bb1df6d105ebb5b7433936a993d` (wire 1.0, compact `CONTRACT_HASH`
  `163acc57d8a62b66`). The observation sidecar and producer-monitor envelopes
  advance from schema 1.0 to 2.0. Their shapes are unchanged; the
  `schema_version` and `ncp_version` constants change, `contract_hash` carries
  the candidate's value, and schema 1.0 envelopes are rejected. The new `galadriel-pid-envelope-v2` and `galadriel-monitor-envelope-v2`
  JSON Schemas define the producer contract; the v1 files remain as the record of
  the retired envelope. A producer such as CREBAIN must emit schema 2.0 with
  `ncp_version` 1.0. The 0.9.0 release records add ecosystem observation
  `ECO-020`, which supersedes the NCP selection in `ECO-002`, and the license
  input record for the added `sha2` 0.10.9. The fuzz lock and seeds follow the
  same pin and schema. Native-1.0 roles and NCP 1.0 qualification remain
  `NOT_CLAIMED`.
- Correct the CREBAIN categorical MGW scientific object model and bump its
  machine output from schema v2 to v3. Version 3 separately binds the paper
  functional, raw-row empirical-PMF sample-estimator route, upstream
  implementation-method/catalog identity, and arity-specific budgeted pid-core
  entry points, with fail-closed role/ID and arity/entry-point constraints. The
  unpublished ambiguous v2 draft is retired. Fixture bytes and output numerics
  are unchanged.
- Correct the dependence geometry contract to mean nearest-neighbor distance /
  mean unordered-pairwise distance, rename the public threshold accordingly,
  and add an unequal-distance denominator control. The MI-consensus report and
  its enclosing dependence-assessment snapshot both advance to wire schema v3.
- Construct one explicit single-thread resource budget before pair geometry and
  pass it unchanged through intrinsic dimension, distance concentration, KSG
  preflight, and KSG execution. Nested evidence retains the exact identity; this
  is per-call evidence and not an aggregate study-wide resource claim.
- Factor the adapter's budget-echo and single-thread obligations into one pure,
  fail-closed predicate with independent hostile fixtures for each conjunct.
  This preserves forward-drift detection while making the logical composition
  mutation-live; excluding the formerly indistinguishable `||` to `&&` mutant
  would instead have hidden a reachable weakening of the adapter contract.
- Add seven static, self-contained, accessible, cross-renderer vector contract
  maps for system evidence flow, detector equations and fusion, lifecycle
  receipts, offline PID estimand provenance, the exact CREBAIN drone-to-MGW
  pipeline, question-first method eligibility, and method-profile decisions.
  Add a reviewed decision record that binds each selected method and numerical
  profile to its question, assumptions, alternatives, evidence ceiling, and
  reopen condition. Expose the selected CUSUM's dimension-dependent lower arm
  and test the exact `dof=3` inert and `dof=4` active cases. Replace the README flow
  sketch with the exact authority-boundary graph and add complete descriptions
  in the statistical, lifecycle, paper, and justification documents. Explicit
  SVG geometry preserves arrow direction and rounded boundaries across librsvg
  and macOS rendering. The figures keep pairwise MI outside fusion, keep
  categorical MGW and continuous Ehrlich PID distinct, and expose the non-edge
  from offline PID to Haldir authority.
- Add a byte-bound 64-row CREBAIN drone fixture and standalone offline
  `galadriel-crebain-mgw` JSON/Markdown evaluator. Reconstruct every ordered
  pre-fusion source and synthetic latent-ENU target, timestamp, factorial cell,
  episode, and bounded six-field fusion summary before invoking categorical MGW
  PID2/PID3. The target branch does not read projections, fusion, Galadriel
  verdicts, or PID, but it is generated inside the producer and is not external
  measured truth. Retain
  all pointwise and averaged informative, misinformative, and signed net fields
  in nats. Check PID2 algebra, all seven PID3 down-set identities, analytic AND
  mutual informations, fixed-source informative invariance, and all 66 averaged
  atom components against a retained standard-library 80-digit event-union/Möbius
  oracle with a canonical 60-place output digest. Classify PID2 as primary
  deterministic conformance and PID3 as exploratory without
  claiming independent flights, field validity, causal meaning, 108-coordinate
  assurance closure, fusion influence, or control authority.
- Add a bounded exact-head cargo-mutants gate for the seven CREBAIN scientific
  contract functions. Freeze a line-insensitive 155-mutant multiset digest and
  require 152 caught mutants, three exact compile-unviable function-return
  substitutions, and no missed, timed-out, or surviving mutant. Retain the
  candidate, toolchain, selector, command, outcome bytes, and GitHub run in a
  fail-closed receipt.
- Replace the PID-named runtime research crate and CLI feature with
  `galadriel-dependence` and `dependence`. Preserve the frozen NCP route, schema,
  `PidObservation`, and historical capture names as compatibility identifiers.
- Make the optional runtime path a report-first pairwise KSG-MI companion. Require
  explicit law and episode declarations, coherent same-row preprocessing, no
  added noise, complete pair evidence, exact row receipts, and checked work.
- Replace the ambient-default-equivalent pair-distance allowance in each KSG
  report budget with the exact 523,264-distance maximum for the admitted
  512-row scalar window. Add a worst-case preflight and one-below-limit control
  so the explicit single-thread policy cannot collapse to pid-core's host-bound
  default on a one-CPU runner.
- Keep categorical Makkeh–Gutknecht–Wibral and continuous Ehrlich PID as distinct
  offline justification studies with fixed source and target questions. Bind each
  question to role-typed primary-literature edges, including the categorical
  MGW definition, original Williams–Beer antichain lattice, later part-whole
  derivation, KSG estimator basis, and explicit non-alias boundary for the
  Schick-Poland general construction. Serialize every complete upstream trial report.
  Separate native evaluator/trial units from aggregate/display units so the
  categorical bit conversion cannot relabel retained pid-core nats. Give Pearson,
  pairwise MI, project-defined `Q`, and PID outputs separate typed identities.
  Bind exact generated laws, trial-arm roles, root-field statistics/units, RNG and
  paired-bootstrap rules in version 3 schemas. Seal aggregates and make
  report-derived summaries mechanically verifiable.
- Move the active pid-core selection from the historical 1.0.0 preregistration
  revision `1cd2424f7967e1752dcc8e53859e8fdad3566f51` to clean remote pid-core
  0.9.0 revision `bc3aa80fb6025e709c2906a08bce25a4fac40578`. The former remains immutable
  CREBAIN preregistration history. It is not the executing dependency. No
  Galadriel resolution profile includes `pid-runlog` at the current pin.
- Update the pinned checkout action to version 7.0.1.
- Update Tokio to version 1.53.1 for the optional live NCP path.
- Keep statrs at version 0.18 until the statistical requalification is complete.
- Bound hosted all-feature regression witnesses at the admitted minimum trial,
  bootstrap, capture, and preregistered-grid sizes while leaving the public
  synthetic study profiles and evidence-runner defaults unchanged.
- Bind every previously surviving sealed dependence-evidence accessor to its
  retained value and add hostile controls for constructor boundaries, exact
  tail selection, two-factor input verification, and even-cardinality
  strict-majority graph semantics.
- Add one-coordinate hostile controls for every geometry screen and upstream KSG
  receipt check, projection row and axis provenance, identity encoding, suite
  work composition, tied largest cliques, deletion plans, and separation margins.
- Record path-anchored mutation exclusions for five contract-equivalent
  comparisons and five constructor-fixed evidence getters whose generated
  replacements are identical over the reachable domain, instead of
  manufacturing unreachable test states to inflate the catch count.
- Add a paired categorical MGW canary: holding the exact source rows fixed while
  permuting only the target preserves every informative partial atom, while a
  hostile control proves that response-specific misinformation does change.
- State scalar-column degeneracy as exact finite-value constancy. For the
  admitted at-most-512 finite binary64 rows this is equivalent to the former
  normalized spread calculation, while removing arithmetic that could not
  change the disposition.

### Documentation

- Add `agent-index.json`, a machine-readable index of the gates, generated and
  frozen artifacts, and ecosystem relations in `AGENTS.md`.
  `scripts/check_agent_index.py` fails when a named path or script is missing, a
  gate identifier repeats, or a machine-specific path appears; CI runs it.
- Added two figures: Gaussian mutual information at correlation plus and minus 0.6,
  which shows why mutual information cannot replace signed consistency, and the
  CREBAIN drone fixture's atoms on the shared-exclusion lattice. Both embed their
  fonts and match the retained PID3 table.

### Fixed

- Raise `quinn-proto` to 0.11.19 (RUSTSEC-2026-0338 to -0342), `rustls` to 0.23.46
  (RUSTSEC-2026-0346 to -0349), `rustls-webpki` to 0.103.16 (RUSTSEC-2026-0382), and
  `webpki-roots` and `webpki-root-certs` to 1.0.10 (RUSTSEC-2026-0381 and -0383) in the root
  lock. Each replacement keeps its license assignments, so the inventory stays at 381 packages
  and 705 assignments; a new append-only record binds the changed package identities.
- Fit every label of the four documentation figures inside its box. In
  `system-boundary.svg`, `detector-evidence.svg`, and `lifecycle-receipts.svg`, text
  crossed box edges and labels sat on arrows when rendered in Arial. The figures
  gain width and spacing, the column-B heading is no longer crossed by an arrow,
  and the intended equation indents are restored. In `crebain-mgw-method-map.svg`,
  the value labels mask the grid lines and the background covers the whole canvas.
  The content of all four figures is unchanged.
- Raise `event-listener` from 5.4.1 to 5.4.2 for RUSTSEC-2026-0221 (unsound `Send` and
  `Sync` for `StackSlot`). The new release drops `concurrent-queue` 2.5.0, so the license
  inventory becomes 381 packages and 705 assignments in a new append-only record. This
  also restores the 436-package lock that the qualification vulnerability report and
  several documents expected after the NCP 1.0 candidate had added `sha2`.
- Correct stale dependency-policy statements: the license-inventory counts and
  digests, the expired `spin` exceptions and the removed `RUSTSEC-2026-0041`
  ignore (both resolved by the 2026-09-29 lock patch), and the crates.io
  `zenoh-transport` source (now the reviewed backport). Correct the workflow
  guide's `pid-core` manifest version to 0.9.0.
- Remove PID atoms and rotating arithmetic-mean targets from the operational
  sensor-consensus report. The previous rows estimated different questions and
  were not comparable PID atoms.
- Prevent optional MI from changing `FusedVerdict` or `ConsistencyEvidence`.
- Replace sampled delete-block "confirmation" with an exhaustive deterministic
  stability envelope that refits preprocessing and reruns geometry, every pair,
  the global threshold, clique, and attribution for each circular start.
- Distinguish an unavailable graph classification from an available complete-pair
  descriptive score; incomplete pair evidence withholds both.
- Serialize every accepted named/custom MI parameter and the fixed KSG evaluator
  contract, including unavailable reports; bind the modality ceiling into config
  identity and distinguish resource rejection from scientific/deletion instability.
- Withhold every channel maximum when any requested MI edge is unavailable, and
  classify impossible pid-rs adapter failures as internal faults instead of
  accepted-configuration rejection.
- Make an ambiguous zero-radius local-MI neighbor shell a typed study failure
  instead of silently substituting numeric zero.
- Count the exact KSG/PID2 constituent pair-distance routes in justification
  preflight, including the full joined-source KSG report, with checked `u128`
  composition and a hostile control against the reports actually executed.
- Label evaluation MI separation latency as oracle-onset-segmented posthoc
  sensitivity, distinct from online accepted-alarm latency.
- Report MI AUC as selection-conditional, recompute correlation on identical
  joint-complete cases, and add sharp worst/best bounds for arbitrarily ranked
  missing scores rather than assuming availability is random.
- Bound direct MI input retention, validation, and cloning to the newest 512 rows;
  distinguish a missed zero-strength adaptive grid point from catching every point;
  reject malformed adaptive-study rows in the formatter.
- Bind the Tokio 1.53.1 graph to its exact qualification license inventory and verify that binding in CI.
- Preserve the primary output-limit result when qualification cleanup crosses the command deadline.
- Classify a root exit first observed at or after the qualification deadline as a timeout, including exit status zero.
- State the release-blocked NCP 1.0 candidate boundary and test that wire-1.0 sidecars fail closed.

## [0.9.0] - UNPUBLISHED CANDIDATE

### Release contract

- Establish the first review-gated GitHub research source release under author Sepehr Mahmoudian.
  Give it an explicit GitHub-source-only scope.
  Make no DOI, Zenodo, crates.io, deployment, or production-support claim.
- Bind the current standalone handoff by the full archive and task-ledger SHA-256 values.
  Adapt all its technical and evidence obligations to the requested 0.9.0 identity.
  Remove the superseded embedded handoff.
  Thus, readers cannot treat inherited prose as evidence.
- Add a generated immutable audit manifest and a four-tier claims matrix.
  Use schema `galadriel.release-audit-manifest.v2`.
  Bind each artifact path, Git mode, blob identifier, SHA-256 value, size, and purpose.
  Use one bounded index capture for all semantic checks.
  Compare the worktree through one held-root regular-file transaction.
  Add an exact statistical contract, threat model, and stable-core API policy.
  Add a requirement and evidence ledger and a protected-main change-control policy.
- Add semantic verification for the signed canonical frozen-input manifest.
  Upgrade the active pair to schema `galadriel.frozen-audit-inputs.v2`.
  Bind each path, Git mode, blob identifier, SHA-256 value, and size.
  Derive source semantics and release-tool coverage from one bounded index capture.
  Bind each external handoff regular-file mode.
- Construct the candidate in one bounded staging transaction.
  Stage the requirements ledger, active signed pair, and audit manifest in that order.
  Abort the transaction if a release input changes.
  Add an acyclic exact-candidate closure protocol.
  The protocol uses bounded no-follow input snapshots and signed qualification, review, decision, and task records.
  It also uses schema-validated local convergence, a signed closure inventory, and checksums.

  It requires flushed same-parent staging and atomic no-replace publication.
  Qualification artifacts cannot occupy the closure `inputs/` or convergence namespaces.
  The NCP feature report records checker-tooling and runtime-pin identities separately.
- Bind every candidate JSON Schema identifier to the intended immutable `v0.9.0` raw-tag URL.
  These identifiers resolve only after the release operator pushes that immutable tag to the canonical repository.
  Release consumers never resolve a published schema identity through the mutable default branch.
- Add deterministic public release packaging for the qualification and closure tiers.
  The package contains two path-preserving uncompressed tar files.
  It also contains a canonical exact-candidate, tree, and tag asset map with a detached SSH signature.

  Build, verification, and reconstruction now authenticate both internal tier signatures.
  They bind each tier to the expected candidate commit and tree.
  They also verify the complete signed inventory and each `SHA256SUMS` file.

  Verification rejects extra, missing, linked, or special input.
  It rejects input with path traversal, duplicates, or incorrect order.
  It also rejects oversized or noncanonical input.
  It rejects input that changes during verification.

  Strict UTF-8 tar names do not depend on locale.
  The bounded reconstruction path never gives path handling to the archive library.
  Release publication pins canonical asset construction, verification, and reconstruction to CPython 3.14.6.
  It compares all four downloaded upload files at the byte level.
- Bind retained supply-chain reports to the exact stream that each pinned tool uses.
  Capture `cargo-deny` 0.19.9 license JSON from stderr with byte-empty stdout.
  Capture `cargo-audit` JSON from stdout and retain its stderr as diagnostics.
  Finalization rejects stream swaps, unexpected deny output, and malformed diagnostics.
  It also rejects report identities that differ from the signed artifact inventory.
- Advance exact-candidate qualification to `galadriel.candidate-qualification.v3`.
  Require an independently obtained allowed-signers file.
  Require a clean external clone of the exact pinned RustSec database.
  Freeze that database identity on 2026-07-23.
  Bind its origin, commit, tree, 1,187-entry inventory, and inventory digest.
  Retain exactly 22 auxiliary command receipts with command, sandbox, exit, log, and stream bindings.

  Add a stop-before-exec launch gate and fixed process resource limits.
  Require macOS `kqueue` and `/usr/bin/sandbox-exec`.
  Bind 19 required command names through one mode-0500 dispatch.
  Bind direct Apple developer Git, its developer tools, and `CPython 3.14.6`.
  Deny direct execution of `/usr/bin/git` and `/usr/bin/python3`.
  Track the original process group and scan for the inherited sandbox identity.
  Signal only the group while the root identity remains waitable.
  Fail on an observed escaped sandbox identity without signaling its numeric identifier.
  Record the non-atomic short-lived process race.
  Record that the scan cannot attribute existing external-service work.
- Run exact-candidate qualification with a 16-key base environment.
  Isolate home, Cargo, target, and temporary state in a private root.
  Remove ambient credentials, proxies, wrappers, loader variables, and compiler flags.
  Reject a file, directory, or link at each Cargo configuration path before and after each retained command.
  Bind the environment policy in the signed qualification record.
- Refresh public `main` before candidate comparisons and again before a result returns.
  Use the literal public repository URL and exact `main` refspec.
  Disable credential use, tags, submodules, pruning, maintenance, commit-graph writes, and `FETCH_HEAD` writes.
  Reject local Git settings that can redirect the fetch, run a helper, or weaken object checks.
- Retain exactly six flat candidate-evidence files after a successful evidence command.
  Apply a 1 GiB per-file limit and a 4 GiB aggregate limit before retention.
  Stream the files into a private host snapshot without following links.
  Compare the source, snapshot, quarantined source, and installed snapshot.
  Use summary schema `galadriel.evidence.summary.v3`.
  Use manifest schema `galadriel.evidence.manifest.v3`.
  Use acceptance profile `galadriel-0.9-frozen-acceptance-metrics-v3`.
  Use bootstrap profile `splitmix64-rejection-group-metric-v1`.
  Sample complete tracks with SplitMix64 and unbiased rejection sampling.

  Build the release evidence runner in a separate retained command.
  Create a private directory with mode `0700`.
  Copy the executable into it through no-follow descriptors with mode `0500`.
  Execute that exact snapshot directly.
  Bind its digest and the exact candidate commit and tree.

  Stream and validate every ordered trial from the verified snapshot.
  Independently rebuild the complete summary and report.
  Verify the accepted configuration, manifest, and exact checksum document.
  Evaluate acceptance only from the rebuilt holdout summary.
  Repeat the complete semantic replay during finalization.

  Only a deep qualification run can have qualification status `PASS`.
- Pin critical host Git and SSH operations to fixed root-owned executable identities.
  Use direct Apple developer Git, `/usr/bin/ssh-add`, and `/usr/bin/ssh-keygen`.
  Verify each no-follow identity before and after execution.
  Pin `sandbox-exec` to `/usr/bin/sandbox-exec` and its expected byte identity.
  Record its resolved path, owner, group, and mode.
  Remove dynamic-loader and toolchain selectors from host command environments.
- Deny candidate signal operations by default in the macOS sandbox.
  Permit signals only to self and children.
- Preserve the structural acceptance failure at the frozen 100-track design.
  `GLD-090-ACC-001` needs at least 369 tracks.
  `GLD-090-ACC-006` needs at least 738 tracks.
  The frozen grid and work ceiling permit at most 248 holdout tracks.
  Record an otherwise passing qualification as `NARROWED_REVIEW_REQUIRED`.
  Require a signed human `NARROWED_GO` or `NO_GO` decision.
  Prohibit `GO` while an acceptance criterion fails.
- Pin current-stable qualification and continuous integration checks to Rust and Cargo 1.97.1.
  Preserve Rust 1.89.0 as the workspace minimum supported Rust version.
- Execute tests for the default, dependence, NCP, and NCP-live CLI feature profiles.
  An all-feature test cannot substitute for feature-disabled behavior.
- Add tracked semantic seeds and a bounded stateful lifecycle fuzz target.
  Build all three fuzz runners once with the pinned nightly toolchain, `--locked`, and `--offline`.
  The deep workflow executes each native runner for 5,000 deterministic cases.
  Qualification validates each macOS runner's Mach-O contract and copies it to a private mode-0500 snapshot.
  Qualification executes each snapshot directly for 5,000 deterministic cases.
- Bind the complete declared CPython version tree and selected Rustup runtime roots around qualification.
  Run retained Python commands with `-B -E -s -S`.
  Deny candidate execution of the retained but unused CMake and pkgconf tools.
  Inventory checkpoints detect persistent drift but do not make user-owned toolchain paths immutable.
- Add exact semantic validation for retained release artifacts.
  Bind the 436-package metadata graph to `Cargo.lock`.
  Bind source-archive types, modes, owners, times, and content to the exact Git tree.
  Bind every package member byte and mode to the exact tracked crate-file map.
  Close each SBOM identity, component, and dependency field against the validated Cargo graph.

  Compare one source archive, seven package archives, and seven SBOM documents across two runs.
  Retain all 15 comparisons.
  Bind the license inventory to the exact 381-package `CARGO_DENY_HOST_FILTERED_GRAPH` subset.
  This host-filtered evidence does not describe the complete 436-package graph on another target.
  The author-operated same-host comparisons do not prove independent or cross-platform reproduction.
- Add a focused 26-mutant acceptance-estimation gate.
  Require 23 caught mutants and three exact compile-unviable replacements.
  Permit no missed, timed-out, or surviving mutant.
- Add exact isolated execution receipts for all mutation gates.
  Retain 13 signed artifacts.
  These artifacts contain seven outcome files, five run receipts, and one exact `git.diff`.
  Four receipts bind the broad shards.
  One receipt binds the three focused outcomes.
- Add environment schema `galadriel.mutation-environment.v2` for exact mutation commands.
  Require the Linux process file system (`procfs`), process file descriptors, and serialized child-subreaper ownership.
  Fail before process creation when a required host control is unavailable.
  Verify the default disposition of the child-status signal (`SIGCHLD`) at each containment checkpoint.
  Also verify the active child-subreaper state.
  Poison the process and prevent verified success after control drift.
  Clean stable process file descriptor (`pidfd`) identities when extinction remains provable.
  Record the unobservable gap between checkpoints and require exclusive trusted-runner ownership.
  Reap the root only after tracked candidate-tree extinction.
- Add a verdict-independent authority-effect validator.
  The validator rejects transitions outside record-only or monotonically restrict-only behavior.
  `Nominal` cannot grant authority, relax a limit, or extend TTL or lease.
  It cannot refresh a watchdog or change capabilities.
  Typed snapshot parameters bind physical-limit units, lease-clock semantics, and policy identity.
  The legacy untyped constructor remains record-only and cannot enter restrict-only validation.
- Remove the accidental public chi-square implementation module.
  Consumers use typed detector reports instead of a numerical backend.

### Security

- Add a deterministic exact-epoch Zenoh profile renderer and checker.
  It configures mTLS-only clients and a default-deny router ACL.
  It uses exact producer and observer certificate CNs.
  Directional rules permit producer `put` and observer subscription and delivery only on the two evidence keys.
  It bounds transport messages and creates a hashed application and registry handoff.

  It checks outputs before it writes them.
  It writes each output atomically with owner-only access.
  It rejects duplicate keys and invalid credential paths.
  It produces a digest manifest and requires absolute deployment credential paths.
  It uses atomic no-replace publication and alias-safe credential identity.

  It requires owner-only private-key modes and a maintained security regression suite.
  The runbook keeps real-router wrong-certificate, no-certificate, allow, and deny results as an external evidence gate.
- Add an mTLS-only operational observer constructor and CLI.
  All Galadriel-owned mTLS live paths load the configuration once.
  They require connector-side client-certificate presentation and the complete local strict profile.
  They open the same parsed value.
  Caller-supplied buses have a separate inherited or unverified label.
  Local validation never proves the active ACL of a remote router.
- Disclose the pinned Zenoh 1.9 client trust asymmetry.
  Server authentication uses built-in public WebPKI roots and the configured deployment CA.
  Thus, exclusive custom-CA router pinning is `NOT_CLAIMED`.
  The configured CA still constrains router-side client mTLS.
  Deployments use a private router name that a public authority cannot issue.
  They control name resolution or add external exact-certificate or SPKI pinning.
- Parse every runtime Zenoh configuration as strict JSON before the Zenoh parser receives it.
  Require one top-level object and reject a trailing document.
  Reject decoded-equivalent duplicate keys at each object depth.
  Reject JSON5 extensions even when the file name ends in `.json5`.
- Refuse `SidecarTap::close()` on a tap that `from_bus` created.
  `ZenohBus` clones share one Zenoh session and one retained-subscriber registry.
  Without this refusal, a close from the tap can silently stop the **host's** complete transport.
  This stop affects all subscriptions, not only Galadriel subscriptions.

  A shared tap now returns a typed error.
  The host closes its own session.
  Taps that the `open*` constructors open still close normally.
- Bound sidecar `session_id` and `producer_id` to 64 bytes.
  The length bound matches the generic NCP 0.8 transport-neutral rule of 1..=64 bytes.
  Galadriel also requires its narrower ASCII core identity grammar.
  Thus, a generic NCP segment can still be invalid for a Galadriel envelope.
  The JSON Schema now uses `maxLength: 64`.
- Widen the CI compression guard for the `RUSTSEC-2026-0041` exception.
  Change it from `-p galadriel-ncp` to `--workspace --all-features --locked`.
  Thus, feature unification cannot silently enable `zenoh-transport/transport_compression` for a workspace member.
  The vulnerable `lz4_flex` decompression path has a `cfg` gate behind that feature.
  The compiler excludes the path while the guard holds.
- Document that `LiveLimits::max_payload_bytes` bounds decode work only.
  The transport copies a received message before the gate.
  Zenoh's own `max_message_size` defaults to 1 GiB.
  Thus, deployments MUST bound peak receive memory in the Zenoh configuration.
- Document the scouting-off property of `TransportMode::QuietDevelopment`.
  It applies to the hardened default NCP configuration.
  A configuration that `NCP_ZENOH_CONFIG` names supersedes it.
- Protect operational callback entry, startup activation, and shutdown with one ingress-state lock.
  Drain registered startup callbacks before activation.
  Retain the first terminal fault.
  Discard post-close payloads that already started materialization.

  Asynchronous close can resume cleanup after cancellation.
  Implicit `Drop` accounts for buffered discards.
  An owned monitor tap refuses transport close while a scoped receiver is active.
  Deterministic race and lifecycle tests pause callbacks before classification and during materialization.
  They also cover the close fence and receiver-before-tap cleanup ordering.

### Added

- Add an immutable, strict, deployment-pinned frame and projection registry.
  It uses canonical JSON SHA-256 and applicability and source-frame bindings.
  It enforces global content-identifier consistency and versioned projection-algorithm identity.
  It also applies deterministic opportunity caps.
  Add a frozen Galadriel-side fixture.
  Historical verification found it byte-identical and hash-identical to Crebain `4c311900ade5668200a48d56fb191be1916b884a`.

  This historical pair does not qualify the current candidate across repositories.
- Add `CrossRouteAssembler` with bounded observation and monitor joining.
  It supplies canonical byte accounting and global prior-reuse rejection.
  It enforces contiguous event sequencing and verifies registry and gate accounting.
  It supplies transactional frame closure and exact frame, reorder, and heartbeat deadlines.

  The initial heartbeat has a separate finite startup grace.
  Immutable summary ledgers support constant-time subsequent joins.
  The component exposes lifetime replay capacity for coordinated pre-exhaustion epoch rollover.
- Add `LifecycleDetector`.
  It evaluates only lifecycle-complete frozen tracks.
  An explicit miss, rejection, or incomparable projection causes immediate abstention and clears a track suffix.
  A cap applies to its aggregate retained-observation state across detector and correlation configurations.
- Add the `ncp-live` `galadriel observe` service and `OperationalLiveReceiver`.
  They use one shared Zenoh session and two exact subscriptions.
  They use one serialized bounded nonblocking ingress and a first-fault delivery boundary.
  They supply coherent health counters.
  In-process tests cover valid, silence, saturation, provenance, decode, and deadline cases.
- Retain exact raw Zenoh subscriber guards in the monitor and operational receivers.
  Close and drop operations undeclare only their selectors.
  Partial startup rolls back, timer state stops, and a host-owned shared session remains open.
- Retain a historical compatibility fixture for an opt-in Crebain normal-runtime producer baseline.
  It has one immutable pre-association prior and registered Cartesian residuals.
  It has explicit lifecycle records, bounded ordered publisher lanes, frame summaries, and a separate heartbeat.
  It also has strict registry, configuration, and executable pins.
  Crebain `4c311900ade5668200a48d56fb191be1916b884a` recorded Galadriel `81437d807ca83b66b45c8353968948e540072d97`.
  Both identities predate this 0.9.0 candidate.

  A current reciprocal pin and final cross-repository qualification are `NOT_CLAIMED`.
  Historical JSONL captures remain baseline-only.
- Add the separate strict `galadriel_producer_event` monitor wire contract on `sensor/galadriel-monitor`.
  It supplies bounded encode and decode and heartbeat health.
  It defines typed modality outcomes and misses with frozen-prior, frame, and context provenance.
  It includes strict gate-method evidence, frame closure counts, and registry digest binding.
  It enforces JSON-safe identities and contiguous operational sequencing.
  It has a matching JSON Schema and golden and negative tests.
- Require the canonical NCP version form and common-frame evidence on every `updated` outcome.
  Require gate evidence on every gate-dependent disposition.
  Detect global prior reuse even for modalities that a requested analysis excludes.
- Record the normative two-route producer and lifecycle contract.
  It includes common-frame frozen-prior semantics and fresh process epochs.
  It defines fail-closed cross-route assembly and backpressure and loss behavior.
  It also defines mTLS/ACL identity binding and five-lens acceptance evidence.
- Add an in-process Zenoh loopback component-integration suite for the live leg.
  The file is `crates/galadriel-ncp/tests/live_zenoh_e2e.rs` and the feature is `zenoh`.
  A real `ZenohBus` round trip uses `SidecarTap` on the multi-segment `engram/ncp` realm.
  The tests verify decoded delivery with complete field fidelity.
  They reject wrong-session provenance.
  They reject duplicate JSON keys during the typed parse.

  The tests verify the size gate before parsing and verify `from_bus` realm derivation.
  They also verify shared-bus close refusal and health-counter semantics.
  This suite provides in-process runtime component evidence for the NCP live leg.
  Previously, only synthetic payload-delivery unit tests covered it.
- Re-export the exact pinned `ncp_core` from `galadriel-ncp`.
  Re-export `ncp_zenoh` when feature `zenoh` is active.
  Thus, hosts can build a shared bus for `SidecarTap::from_bus` without an accidentally divergent NCP revision.
- Document the session-epoch discipline of the sidecar relative to NCP 0.8.
  Control-plane sessions carry server-issued generations. The sidecar deliberately does not carry them.
  A producer restart mints a new `session_id` instead.

- Pin CI actions by commit SHA, grant read-only repository contents permission, disable
  persisted checkout credentials, and cancel superseded runs.
- Add Dependabot and `cargo-deny` policy for advisories, licenses, and sources.
- Remove the global Git credential rewrite that previously supported sibling repositories.
  The pinned `pid-rs` and `NCP` sources are public.
- Add common secret/key/certificate patterns to `.gitignore`.
- Bound JSONL record count and line size, live payload size, and per-stream tracking state.
- Validate NCP realms and identifiers as concrete key segments and count callback panics separately
  from decode failures.
- Make live sequence resets explicit serialized epoch boundaries with typed rejection of
  callback-context and in-flight-delivery reset attempts.
  This prevents reentrant deadlocks.
- Bind live payloads to the subscribed NCP session and expected producer.
  Reject incompatible NCP and sidecar versions and non-exact JSON integer identities.
  Expose advisory contract-hash drift.
  Keep the strength of the NCP version gate.
- Require callers to select strict mTLS `Secure` transport or explicitly unverified `QuietDevelopment` transport.
  The live tap no longer implies that a quiet default is secure.
- Carry a time-bounded exception for `RUSTSEC-2026-0041` only while CI verifies that Zenoh's
  vulnerable transport-compression feature remains disabled.
- Add a simple bounded live-observation handoff with a fixed `DropNewest` policy.
  It supplies reset generations, replay-safe overflow semantics, and queue, drop, and latency health metrics.
  The advanced inline callback API remains available.

### Changed

- Replace the stale producer/runtime roadmap with a truthful split between implemented
  Galadriel consumer components and the historical Crebain/Galadriel compatibility fixture.
  The old commit pair is not a reciprocal pin of the current candidate.
  Current cross-repository qualification remains `NOT_CLAIMED`.
  A real multi-process mTLS/ACL campaign remains `NOT_CLAIMED`.
  A separately obtained recorded stream-calibration study also remains `NOT_CLAIMED`.
- Add a dated exact-cut ecosystem record.
  It covers pid-rs, NCP, Crebain, Haldir, Prisoma, Engram/Paper2Brain, ROS/ROS 2, and external authority.
  It includes explicit non-edges and the acyclic command and dataflow boundary.
  The boundary separates immutable dependency pins from byte and schema fixture compatibility.

  It also separates mutable audit heads, prospective downstream relationships, and missing reciprocal or deployment qualification.
  Record pid-rs activation and its same-revision `pid-runlog` edge.
  Record the absence of a published upstream 1.x claim.
  Clarify that NCP wire 1.0 is unreleased and proposed.
  Clarify that Haldir has no runtime adapter.
  Clarify that Prisoma's base-route observer rejects Galadriel's named sidecars.

  Preserve Haldir's discovery-head observation at `0e94f61cfd5c78482198a765157571746a256181`.
  Preserve the 2026-07-18 reinspection at descendant `dd3d8a1c993721f89a1edb04dec5247761c694ad`.
  Preserve the 2026-07-22 descendant `c0e4b3d156500684329a92bcb16e0609894fd738`.
  Preserve the 2026-07-23 descendant `590ba767b32a27d9dd61a2462968306c1052434e`.

  These changes explicitly record no runtime or external-conformance change.
  Each subsequent value supersedes only the prior mutable-head reference.
  It does not rewrite frozen or historical evidence.

  Preserve the 2026-07-23 Paper2Brain observation at `24e74b781a5bf8af069f69cbc2d0c42d89008211`.
  Record it as mutable provenance and an explicit integration non-edge.
  Bind the same objects and relationship semantics in a machine-readable ecosystem cut.
- Split the unchanged strict changed-Rust mutation set into four deterministic CI shards.
  This split lets feature-sized differences complete within the bounded job window.
  Add exact lifecycle-identity and inclusive-capacity and channel regressions for the pre-merge survivors.
  Add history-clear, nested-endpoint, whitespace-path, and Unix private-key-mode regressions for them.
  Add a noncentral odd-duration maneuver-slope regression for the final subtraction-to-division survivor.
- Close mutation gaps in the receiver, registry, assembler, and observer CLI.
  Add exact size and sequence boundaries and distinct malformed and oversized fault classes.
  Add state-accessor and heartbeat telemetry assertions.
  Add frame-ledger birth, attempt, and miss truth tables and deep registry projection snapshots.
  Add a real process-exit test that verifies observe errors reach `main`.
- Migrate the exact `pid-core` pin from 0.4.0 (`ad489f5…`) to immutable pid-rs revision `1cd2424…`.
  Its manifest declares 1.0.0.
  The inspected source has no public v1 tag or released upstream 1.x artifact.
  Select its explicitly experimental continuous surface.
  Adopt its report-first KSG point gate and caller-declared support contract.
  Attach exact dependency, scientific-status, noise, and seed evidence to PID reports.

  `docs/PID_RS_1_0_MIGRATION.md` and `evidence/pid-rs-1.0-migration.json` record the fixed-seed 0.4→1.0 reproduction and delta dispositions.
- Raise the workspace MSRV to Rust **1.89** and pin that toolchain.
  The pinned pid-rs revision requires Rust 1.89.
  The previous Rust 1.88 pin cannot build the migrated graph.
- Mark every package `publish = false`.
  The project now makes no crates.io release or production-support promise.
- Make public detector, simulator, PID, fusion, and serialization paths fail closed with `Result`.
  Previously, these paths accepted invalid data or configuration or could panic.
- Change the correlation default from absolute best-peer scoring to **signed Pearson
  correlation** with family-wise significance and one unique strict-majority positive
  consensus clique.
- Treat PID as additive, sign-invariant evidence. It no longer substitutes for signed
  geometry or allows a ready pair to hide an unassessable channel.
- Preserve magnitude, consistency, anomaly, and insufficient evidence during fusion.
  Do not silently drop one source. Do not create `Nominal`.
- Align cross-channel observations by exact sequence and track rather than ordinal tail
  position.
- Enforce frozen-prior uniqueness across the complete accepted bounded capture, not only
  the retained correlation tail.
- Require the optional producer-attested `ConsistencyProjection` for cross-channel work.
  Do not accept modality-native innovation vectors as an implicit common frame.
- Move the live sidecar from the unrecognized `.../galadriel/pid` key to NCP's ACL-covered
  named perception route `Keys::sensor_named(session, "galadriel-pid")`.
- Assess every active common-projection axis.
  Split applicable family-wise error budgets across axes.
  Fail closed if axis attribution conflicts or is partly insufficient.
- Use `statrs` for chi-square/gamma tails instead of the cancellation-prone local
  implementation.
- Express Mirror CUSUM slack and threshold in normalized `sqrt(2*dof)` units so one
  configuration has a comparable operating point across innovation dimensions.
- Validate synthetic scenarios and compute multivariate NIS with the full covariance rather
  than a diagonal approximation.
- Validate evaluation/justification command-line trial counts and reject invalid or
  unbounded runs.
- Confirm PID clique and outsider edges with common-plan circular delete-block margins,
  stable modality-derived randomness, explicit family budgets, and estimator-work limits.
- Label Monte Carlo and justification evidence as synthetic. Remove stale exact AUC,
  false-alarm, latency, benchmark, and test-count claims until regenerated against the
  audited implementation.
- Print a mandatory synthetic-evidence banner at the top of `galadriel-eval` and `galadriel-justify` reports.
  The banner includes the seed and a provenance reminder.
  Thus, copied numeric output cannot appear to be an operational detection or false-alarm rate.
- Inherit the workspace `homepage`, `keywords`, and `categories` in every member manifest,
  and reference `galadriel-sim` through the workspace table in `galadriel-pid` dev-dependencies.
- Track the NCP wire through its pre-1.0 changes to the **0.8 wire revision**.
  Pin `ncp-core` and `ncp-zenoh` to the immutable commit for public tag `v0.8.0`.
  The short commit is `2f5bd58`, and the contract hash is `d1b50a2d8a265276`.
  This pin superseded an earlier `v0.7.1` pin in this cycle.

  The sidecar now stamps `ncp_version` `"0.8"`.
  The `PidObservation` payload shape is unchanged.
  Thus, this is a wire-addressing and version change, not payload re-versioning.

  It records the NCP 0.8 compatibility basis for the retained historical Crebain and Prisoma fixture revisions.
  In that fixture, only Crebain published the Galadriel sidecar.
  Prisoma consumed normative NCP sensor frames.
  NCP's `check_version` is an exact major.minor fail-closed gate.

  Thus, 0.8 peers reject a payload stamped with 0.7.
- Document Galadriel's downstream advisory boundary in [`docs/ADVISORY-BOUNDARY.md`](docs/ADVISORY-BOUNDARY.md).
  The contract applies to each consumer.
  A Haldir-style authorization gate is one such consumer.
  The evidence is non-authoritative and record-only until separate calibration and admission.
  It never widens `ALLOW`.

  After separate admission, it permits only monotonic restrictions.
  The contract prohibits a synchronous feedback loop.
  It prohibits self-asserted calibration and a `StateUnusable` verdict.
- Clarify that "signed" (the sign of the correlation) and "producer-attested" (a provenance
  claim on the projection input) are not cryptographic signatures (README intro).
- Remove the former `Mirror::new` and `Mirror::with_modalities` constructors.
  The former `Mirror::new` had no expected-modality set.
  A sensor subset could reach `Nominal`.
  Release code now uses `ReleaseSuite` and `Mirror::from_release_suite`.
  Explicit subset research uses `Mirror::for_exploratory_subset`.
- Align `ReleaseSuite` construction with the NCP lifecycle resource contract.
  Budget all six registered modalities under the 983,040 sample-unit ceiling.
  Reject a correlation family that already contains derived axes.
  This fail-closed correction changes acceptance and suite identities from earlier unpublished drafts.
- Record that the `galadriel-pid` sidecar route and kind name is historical.
  PID is now optional.
  Defer a rename to the next sidecar-schema version change.
- Rename detector verdicts that suggest a cause to evidence-neutral
  `AttributedInconsistency`, `BroadDegradation`, `UnclassifiedAnomaly`, and `Decoupled`.
  Baseline-verdict JSON serialization uses the new tags while deserialization accepts the
  legacy `spoof`, `jam`, and `anomaly` tags for compatibility.
- Replace the contradictory public fusion slice-plus-boolean input with typed `ConsistencyEvidence`.
  Positive attribution is nonempty by construction.
  Explicit conflicts always fail closed.

### Fixed

- Accept monitor outcome and miss track identifier zero across core, runtime, and schema validation.
  The complete JSON-safe unsigned range is `0..=9_007_199_254_740_991`.
  An earlier unpublished monitor-schema draft incorrectly required a positive value.
- Make Wilson binomial intervals conservatively contain the exact rational point estimate for every valid machine count.
  This rule includes counts beyond the exact-integer range of `f64`.
  Use failure-side symmetry and outward-rounded complements.
  These methods prevent the collapse of near-one intervals because of floating-point rounding.
- Fail closed when acceptance evidence supplies a numeric value that finite binary64 cannot represent.
  Also fail closed for a negative rate or delay.
  Reject a probability point estimate or confidence interval outside `[0, 1]`.
  Preserve the distinct nonnegative domains of rates and delays.
- Make release and deployment JSON tools reject duplicate members and nonstandard constants.
  Reject non-finite floats, floats with underflow, and malformed UTF-8.
  Reject integer tokens that exhaust resources through controlled domain errors.
  Exact retained `u64` provenance remains valid.
  Only schemas that require binary64-safe or narrower integers enforce those limits.
- Make monitor gaps expire after a positive bounded receipt-time deadline without a subsequent sample.
  Preserve raw receipt time.
  Expose a nondecreasing ordered time for direct assembler composition.
  Serialize fault and handoff state.
  Thus, queued or concurrent work cannot cross the first terminal boundary.
- Include the initial heartbeat grace in the runtime deadline-overflow guard.
  Construction already rejects an unrepresentable deadline anchor.
- Do not let a lifecycle-complete frame with an explicit per-modality absence reuse the previous fresh detector window.
  Such a frame MUST NOT appear nominal.
- Reject non-finite or negative NIS and invalid degrees of freedom.
  Reject malformed innovation and covariance pairs.
  Reject covariance that is not positive-definite.
  Reject duplicate or out-of-order sequences.
  Reject changed DoF, mixed tracks, and invalid axes.
- Treat a finite degenerate projection column as an unavailable estimand.
  Return `InsufficientEvidence` before correlation or PID can create an attribution.
  Withhold all correlation corroboration values for that axis.
  Preserve independent magnitude evidence in the whole-stream report.
- Bound detector track state and add explicit track removal and clear operations.
- Do not let floating-point overflow or NaN become perfect correlation.
- Do not count negative or sign-flipped correlation as corroboration.
- Require all configured and expected modalities to be fresh and assessable before the detector returns `Nominal`.
- Separate high-direction inflation from lower-direction or otherwise non-attributable
  anomaly evidence.
- Domain-separate PID jitter so constant or duplicate channels cannot acquire fabricated
  dependence from identical noise.
- Validate bootstrap counts and block sizes.
  Keep failed resamples inconclusive. Do not replace them with optimistic values.
- Exclude pre-onset alarms from time-to-detect.
  Stop the presentation of pointwise parameter-grid intervals as simultaneous evidence of a win somewhere.
- Preserve replay histories for alarms and insufficient evidence.
  Preserve them for rejected consistency frames.
  Continue preservation when a subsequent clean tail recovers to a nominal terminal verdict.
- Evaluate CLI replay and PID demo terminal reports across every attested projection axis.
- Separate adaptive-study threshold calibration from clean holdout measurement and make
  bootstrap intervals target the same alarm-ranked AUC statistic as the main report.
- Correct the NCP consumer manifest path and make JSONL serialization fallible.
- Correct rustdoc links that targeted private constants.
- Abstain with `InsufficientEvidence` when a pathologically small `family_alpha` makes the
  Fisher significance floor degenerate.
  The inverse-normal quantile saturates to `+INF`.
  `tanh` already clamped the floor to exactly `1.0`, and it never produced `NaN`.
  Byte-identical replayed channels also clamp to exactly `rho = 1.0`.
  Thus, the degenerate floor could admit a fabricated consensus instead of abstention.
  It could also admit an attribution against the one nonidentical channel.
- Preserve finite signed-negative KSG estimates from the pinned pid-rs revision as
  valid low-dependence evidence.
  The upstream default intentionally allows finite-sample negative estimates.
  Their rejection had converted decoupled edges into false estimator insufficiency.
- Make the fixed-seed XOR study process-reproducible.
  Use deterministic key order instead of randomized `HashMap` entropy reduction.
  The corrected 0.4/1.0 compatibility stdout hashes and reported tables are identical.
- Count raw-scalar bootstrap KSG confirmation work in conservative quadratic scan units.
  Apply these units in the engine and evaluation-suite preflights.
  Do not combine whole-call and inner-scan units in one resource budget.
- Pin the generated Rust 1.89 MSRV action revision and select current stable explicitly.
  The version-specific action encodes 1.89.
  Thus, it receives only its supported component inputs.
  This avoids an ignored `toolchain` warning and installation of the former 1.88 MSRV.
- Keep pull-request mutation testing bounded to runtime packages.
  The unchanged workspace baseline previously timed out before it tested a mutant.
  The deliberate Monte Carlo evaluation and justification harnesses exceed the per-mutant deadline.
  The evidence publisher also correctly rejects the temporary dirty worktree from cargo-mutants.
  The standard all-feature CI matrix and dedicated assertions still cover those harnesses.
- Add mutation-resistant regressions for KSG report classification and observation-noise boundaries.
  Add them for deterministic PID atom diagnostics and partial-PID and signed-default fusion.
  Add them for CLI evidence labels and demo output.
  Remove an observationally redundant fusion condition that the audit exposed.
- Bind the pid-rs migration evidence to the actual squash commit and tree on `main` from pull request #16.
  Retain the audited source-snapshot identities that produced the paired compatibility run.
- Remove the former partial-PID fusion path. The opt-in pairwise-MI companion
  cannot erase, override, or enter the separately accepted signed default.
- Reject duplicate JSON keys on the live sidecar path.
  Payloads now deserialize directly into the typed envelope.
  They do not pass through a `serde_json::Value` intermediate.
  That intermediate collapsed repeated keys with the last value before `deny_unknown_fields` could reject them.
  This behavior differed from first-value JSON consumers on a security boundary.
- Print the advisory `calibrated_posterior=false` footer on `replay` output to match the demo.
  A real-capture replay previously ended with bare per-track verdicts.
- Apply explicit policy ceilings to alignment sequence gaps and timestamp skew.
  Document zero as exact timestamp equality.
  Thus, `u64::MAX` cannot silently disable temporal comparability in streaming or direct extraction APIs.
- Bind each accepted whole-stream default assessment to the complete release-suite identity
  and every exact ordered observation field.
  Require an `AssessmentScope` with producer, session, epoch, stream, state generation,
  terminal sequence, terminal timestamp, and clock domain.
  Validate the two terminal coordinates against the stream before assessment work.
  Advance the core digest domain to `galadriel-assessment-binding-v2`.
  Sealed default reports and all component axes share the opaque `AssessmentBinding`.
  Scope labels provide internal identity integrity. They do not authenticate a producer.
  Compatibility component fusion remains explicitly unbound.
  It cannot create an accepted report.
  PID assessments add a nested binding to the complete research suite.
- Keep transport-free JSONL replay unbound and diagnostic-only.
  Raw replay lacks producer, session, epoch, stream, generation, and clock scope.
  It cannot create a sealed `DefaultReport` or PID `FusedReport`.
- Add `galadriel.observe.lifecycle.v1` as the review-gated live standard-output record.
  Each line carries `calibrated_posterior=false`, one complete receipt, and ordered assessments.
  Evaluated reports match the receipt producer and position.
  The CLI emits a newly committed rejection or fault receipt before it exits with failure.
  It never emits a stale receipt for an error that did not commit one.
- Strengthen lifecycle assessment verification.
  Reject impossible receipt shapes before assessment hashing.
  Bound assessment counts and abstention modality sets before serialization.
  Reject cross-suite, cross-position, wrapper, track-order, and abstention-shape mismatches.
  Verification remains an unauthenticated recomputation check.
- Replace implicit lifecycle clear operations on accepted paths with typed positioned admission.
  Add explicit reset, timeout, and rollover operations and bounded hash-linked receipts.
  Legacy convenience entry points are compatibility adapters and do not claim new NCP wire
  fields or durable receipt persistence.
- Freeze strict-JSON lifecycle receipt interchange behind a 16 KiB-inclusive decode gate.
  Assessment digests bind the accepted suite and complete serialized reports.
  `Faulted { reason }` binds the exact returned reason.
  Internal digest verification supplies neither writer authentication nor durable chain retention.
- Bound security-sensitive startup inputs before foreign parsing.
  Cap standalone strict-JSON configuration at 256 KiB inclusive.
  Reject Zenoh `__config__` external includes.
  Cap each credential file at 1 MiB inclusive during validation.
- Advance generated trial records to `galadriel.evidence.trial.v3`.
  Every synthetic per-trial seed is an exact decimal string with a fixed-width hexadecimal mirror.
  Candidate `base_seed` input is also a decimal string.
  Accept legacy JSON integer input only for the retained historical configuration.
  Normalized accepted output carries canonical decimal and hexadecimal seed strings.
- Parse the release feature graph as strict UTF-8 from raw subprocess bytes with terminal
  color disabled explicitly. Reject lone carriage returns, terminal controls, Unicode
  line/paragraph separators, and other unsafe non-printable characters so ambient terminal
  settings cannot alter dependency identities.
- Report exploratory confidence-interval sweeps in both directions that favor a detector and
  name empty sampled partitions explicitly. Attacker-gain summaries no longer invent a
  boundary when one class is absent.
  Disclose and omit malformed public formatter rows.
  Alarm-ranked AUC tests pin half-weight tie handling.
- Check maneuver grids and complete exposure before generation.
  Require unique bounded lags and a finite positive magnitude.
  Require a duration of at least two frames and checked per-modality window ends.
  Fixed grid, trial, and observation work ceilings reject malformed studies.
  They also reject zero-exposure or right-censored studies.
- Sample odd-duration maneuver profiles through mirrored integer distance.
  Their two central samples are bit-identical.
  Retain the established even-duration `D=90` trace exactly.

### Documentation

- Add an explicit README ecosystem-boundary matrix for pid-rs, NCP, Crebain, Haldir, and Prisoma.
  Distinguish optional build dependencies from upstream transport and producer relationships.
  Identify the unimplemented downstream advisory-publisher boundary.
  Identify the absence of a direct Prisoma sidecar edge.
  Do not upgrade a cross-repository claim.
- Use one `{epoch}` route template.
  Label false-alert exposure consistently per track-hour.
  Align the NCP feature declaration and accepted API-snapshot text with the code and retained release records.
- Replace claims about production readiness, feature completeness, and mutable test counts.
  Replace claims about private sibling repositories and split MSRVs with the current research-prototype status.
- Correct the Crebain integration claim. Normal `CREBAIN_PID_JSONL` captures do not enable
  innovation/covariance research fields. Radar residuals are polar while visual/acoustic
  residuals are Cartesian.
  Sequential filter updates do not share a common frozen prior.
  Association and gating censor misses and rejected measurements.
- Reclassify the bundled Crebain fixture as bounded parsing and basic baseline-test evidence.
  It is not a valid cross-modal correlation or PID validation capture.
  Unbound correlation and PID diagnostics return `InsufficientEvidence`.
  Raw replay cannot construct an accepted fused report without a complete scope.
- Document that the Zenoh live tap now uses the NCP sensor-plane ACL and a versioned envelope.
  Producer and consumer component coverage remains non-operational.
  A real multi-process mTLS/ACL campaign MUST verify delivery and heartbeat across the complete producer-router-receiver path.
- Document that per-channel silence requires another channel to advance assessment time and
  all-modal silence requires a separate producer heartbeat.
- Add the producer roadmap: common frozen prior, common frame, explicit miss/rejection
  events, heartbeat, stable session identity, and a versioned schema.
- Align documented supply-chain checks with the two locked fetches and two offline CI checks.
- Correct citation integrity across `docs/`.
  Remove two misattributed verbatim quotations.
  One was a Defense One "visual or inertial position data" line.
  The other was a fabricated survey "defensive toolkit" quotation.
  Correct the SoK author from "Ren et al." to "Xu et al."
  Add its complete title and IEEE EuroS&P 2023 venue.

  Remove an unsupported "below 10% under heavy jamming" statistic.
  Restore the exact Hallyburton frustum-attack quotation.
  Replace a dead EurekAlert URL.
  Remove phantom `[Liu2011]` and `[Mo2010]` reference keys.
  Correct the key-provenance note in `docs/RELATED-WORK.md`.

  Cite `[Gao2018]` and `[WilliamsBeer2010]` in `docs/PAPER.md`.
- Disclose the inert below-target arm at the fusion core's `dof = 3` with default symmetric CUSUM slack.
  At that operating point, the magnitude layer does not flag a moment-shrinking channel.
  Such a channel can show an over-conservative filter, replay, or frozen sensor.
- Clarify the temporal-calibration limitation.
  The Fisher-z significance floor assumes independent and identically distributed bivariate-normal pairs.
  Thus, positive within-window autocorrelation makes one assessment anti-conservative.
  This limitation differs from the separate stream-level repeated-looks limitation.
- Record that the sequential-study detectors run at different realized false-alarm rates.
  Thus, its latency column is not strictly iso-FAR.
  Clarify that `prior_id` non-reuse is a producer attestation.
  The producer enforces it within each aligned frame and context window.
- Reorder the README's opening around the problem, architecture, one source demo command,
  representative output, current evidence boundary, and then the full caveats.
- Distinguish the retained post-audit streaming evidence subset from the complete comparative report.
  The complete report is not yet available.
  That report covers AUC, adaptive, maneuver, collusion, latency, and cost results.
  Clarify that Galadriel reports advisory evidence and does not control downstream weights.

### Research additions

- `UnclassifiedAnomaly` verdicts for positive evidence that cannot support a localized or
  broad attribution.
- Expected-modality registration and freshness reporting.
- Explicit maximum sequence gap and maximum active-track configuration.
- Full JSONL/live-ingest limits and sequence validation.
- Supply-chain policy and comprehensive security/review artifacts.
- A bounded common-projection wire field with physical-frame, projection-context, and
  frozen-prior provenance, plus bounded multi-axis extraction and reporting APIs.
- Add a canonical autocorrelation-null study in `galadriel-justify`.
  Two independent AR(1) channels measure positive within-window autocorrelation.
  They measure its inflation of the naive Fisher-z floor's false-positive rate at the runtime default window.
  A Bartlett (1935) effective-sample-size correction improves moderate-persistence calibration.
  It becomes conservative when `phi = 0.9` leaves a small effective sample.

  Tests assert the `phi = 0` calibration check and naive inflation.
  They also assert moderate correction and the finite-sample limit.
  The runtime floor intentionally remains uncorrected until there is a registered phi-estimation design.
  See `docs/JUSTIFICATION.md` §5 and `docs/PAPER.md` §7.
- Add a regression test for duplicate JSON keys on the live sidecar path.
  The test verifies that the path rejects them as a typed `Data` error.
  A `serde_json::Value` round trip accepted the last value.
  This release closes the parser difference.
- Add a strict machine-readable schema-`1.0` live envelope named `galadriel_pid_observation`.
  It carries NCP version and hash, session, producer, and the frozen Crebain-compatible observation payload.
  It rejects undeclared envelope and nested observation fields.
  `PidObservation` also rejects unknown fields.
  Thus, this restriction applies to every ingest path.
  It applies to bounded JSONL replay.
- A one-command `galadriel-evidence` runner with explicit versioned configuration,
  commit/toolchain manifest, per-trial JSONL, holdout-only summaries, stream metrics,
  provenance-abstention arms, a human report, and checksums.
- Add a clean-source, commit-bound evidence snapshot.
  It retains high repeated-look false-alert rates and missingness abstention as non-production calibration findings.
- Add cargo-fuzz targets for NCP and JSONL decoding and stateful detector and projection boundaries.
  Add a strict pull-request mutation difference and an observational scheduled mutation baseline.
  Add a current-stable CI lane beside the pinned MSRV.
- Add `CITATION.cff` for commit-exact citation of the research prototype.

### Known limitations

- Current detector-performance evidence is synthetic.
  There is no field-validated detection or false-alarm rate.
- The bundled historical Crebain capture does not satisfy the common-frame/common-prior
  estimand required for cross-channel correlation or PID.
  The retained historical producer fixture has no accepted recorded calibration artifact.
  It does not qualify a current reciprocal integration.
- Association and chi-square gating make the observed accepted-update stream selection-biased.
  A strong attack can appear as missingness.
- A consistency-preserving adversary and a colluding majority remain fundamental blind spots.
- PID delete-block confirmation is approximate and conditional on the selected same-window
  clique.
  It is not formal selective inference or fleet-level calibration.
- The optional Zenoh live dependency retains an ignored compression advisory until the project can use an upstream upgrade.
  CI verifies that the checked workspace graph does not enable the affected feature.
  The exception expires on 2026-10-01.
- All-modal silence is invisible without a separate producer heartbeat.
- Keep Galadriel advisory.
  A Galadriel result MUST NOT become an automatic control veto.
