# TODO

Current action items for security-gym development.

## Data Privacy Incident and Cleaned Release v4.2 (2027-01-01, BLOCKS ANY DATA RELEASE)

Every published dataset version contained personal data and was withdrawn from public access on 2027-01-01 (file access restricted on the Zenodo dataset records and the v0.3.3 software record, HuggingFace mirror private, GitHub release carrying the v3 archives and the draft release `v0.2.0-data` deleted). Counts by class are in `data/provenance/PRIVACY_AUDIT_20261229.md`. The v3 stream archives were generated from a superseded source that held server logs from a third-party organization. In v4.0 and v4.1 the benign web logs carry unmasked client IP addresses, and some events carry login names and email addresses; the scrubber replaced server identities only. Narrative in ROADMAP.md "Data Privacy Incident"; working rules in AGENTS.md "Data Privacy Incident". No item below is implemented.

Done on branch `fix/privacy-cleanup` (2027-01-01):

- [x] Remove the legacy scrub script that embedded real hostnames; replace the real hostname in the import-log tests with an example.com name
- [x] Correct the privacy and availability claims in README.md, `data/DATASET_README.md`, `data/HF_DATASET_CARD.md`, and `data/croissant.json`; add dated notes to the two archive-staleness provenance reports
- [x] Make `security-gym download` and `security-gym list` exit non-zero with an unavailability notice (`tests/test_download.py`)
- [x] Restrict the sdist to an explicit allowlist (`[tool.hatch.build.targets.sdist]` in `pyproject.toml`)
- [x] Remove the built-in scrub mapping from `scripts/build_benign.py` (`ScrubConfig.default()`); the mapping lives in a JSON file outside the repository, and the script requires `--scrub-config` or an explicit `--no-scrub` (`tests/test_ebpf_filter.py::TestScrubConfigIsExplicit`)

State of the published copies (verified 2027-01-01):

- [x] Rewrite the repository history and force-push `main` and all tags; every commit hash from before 2027-01-01 is invalid
- [x] Remove the affected PyPI files: PyPI holds the 0.6.3 wheel and sdist and the 0.6.2 wheel, and nothing else: every version from 0.3.1 to 0.6.1 was deleted entirely and the 0.6.2 sdist was deleted, because the earlier source distributions carried material that should not have been published. TestPyPI holds 0.6.3 only. Deleted version numbers and file names cannot be reused, so the next release needs a version above 0.6.3
- [x] Release 0.6.3 so that the PyPI project page shows the corrected README; Zenodo software version 10.5281/zenodo.25867790 created from the GitHub release. A later README change reaches the PyPI page only with another release
- [ ] Follow-up with the hosting providers is tracked privately

Cleaned release v4.2 (not started):

- [ ] **Exclude unsuitable source logs.** Inventory every benign source by server and log file, and decide per source whether it may be published at all. Exclude any source that records the activity of identifiable third parties where pseudonymization is not sufficient or publication is not appropriate. Record the inclusion decision and its reason per source in the build report
- [ ] **Pseudonymize client IP addresses consistently.** One client maps to one pseudonym across every channel, every column, and every stream (`src_ip`, `raw_line`, the parsed JSON, and addresses embedded in eBPF lines), using a keyed deterministic mapping whose key is never committed or published. The pseudonym range must not itself separate the classes (SPEC-CORPUS defect 9, address cue), and the mapping must be applied after the byte-order correction of defect 4 so that one host does not receive two pseudonyms
- [ ] **Scrub login names and email addresses in every column.** Cover `username`, `raw_line`, the parsed JSON, and any session field derived from them, for all sources, not only `auth_log`. Replace with consistent pseudonyms so that session structure survives
- [ ] **Replace the verification step.** `build_benign.py`'s `pii_absence` check tests only the configured `verify_patterns`, so it passed on data that contained personal data. The check must search for classes of personal data (addresses outside an allowlist, email addresses, login names outside an allowlist, hostnames and domains outside an allowlist), not only for configured strings
- [ ] **Recompose the four experiment streams** from the cleaned base databases (sequentially; see the memory constraint in AGENTS.md), and re-run `scripts/validate_labels.py` on each
- [ ] **Pre-release gate, required before any upload to any host.** (a) A PII scan of all columns of every database to be released, with the scan report kept as a provenance artifact. (b) A comparison of each decompressed archive with its source database (hash identity and event count), which is the check whose absence caused both stale-archive incidents. (c) A manifest of SHA-256 hashes, sizes, and event counts for every artifact, generated from the live files and not by hand (CORPUS-R-141). A release that has not passed all three parts does not ship
- [ ] **Gate coverage beyond client IP addresses and login names** (`data/provenance/PRIVACY_AUDIT_20261229.md`, Section 4). The PII scan must detect, and the scrubber must remove or pseudonymize, each of the following before any release: (a) email addresses in request URLs, in referers, and in user agents; (b) person-like query parameters (the audit counted `fname`, `emailto`, `lname`, `invlname`, `to_user`, `username`, `authuser`, and `deptid`), by parameter name and not only by value pattern; (c) phone-like patterns in request URLs, referers, and user agents; (d) email-form strings in `syslog`, internal and external. The classes marked unreviewed in the audit must be reviewed first, so that the gate's patterns are derived from confirmed cases
- [ ] **Scan or exclude the artifacts the audit did not cover** (audit Section 5) before any of them is relied on or released: the 365-day v4 stream, the published v4.0 and v4.1 archives and the HuggingFace archives themselves, `benign_v3.db`, and the earlier deleted Zenodo record that ROADMAP.md Phase 10 mentions
- [ ] Record the privacy defect in the SPEC-CORPUS legacy v4.1 defect table, and add a corpus requirement for the pre-release gate (specification edit; Keith's pass)
- [ ] On release: upload the corrected `data/HF_DATASET_CARD.md` and `data/croissant.json` (the hub card still carries the incorrect "no personal user data" statement), ship the corrected `data/DATASET_README.md` in the deposit, and re-enable `security-gym download` once decision D14 (download channel and manifest; open, Keith's decision) is recorded
- [ ] Assess which reported results depend on v4.1 data and state, wherever they are reported, that the underlying data version is withdrawn

## Specification Review and Re-collection, Split into Two Tracks (planned 2026-11-09)

The next step is to validate the specification set (`specs/`) before new data collection, so that the corrected corpus is not again collected ahead of a settled specification (the failure mode of v2 to v4). Collection is not gated by the author's review time but by engineering: SPEC-CORPUS Sections 4 to 7 and 13 (recorder, registration, capture-time attribution, sessions, separability validation) are all "Conformance: not met", and that architecture was adopted on 2026-11-09 with D1, D3, and D12 decided. The work therefore runs in two parallel tracks.

Gate: no capture counts as a release candidate until D13, D20, and the D3 workload sub-item are decided and the separability check exists. Captures made before then are shakedown data, labeled as such, and are compatible with the recorded freeze (infrastructure and test work).

Engineering track (no further author verdicts required):

- [ ] Collector to CORPUS-R-024 (branch `feat/collector-refactor`): `accept4` peer address via an entry/exit probe pair, `sched_process_fork`, thread ID, process start time, cgroup ID, host identity, `uid` on file events; matching `parsers/ebpf.py` changes
- [ ] Separability check (CORPUS-R-130 item 2), implemented first against the legacy streams (CORPUS-R-132), where it is expected to fail on the known leaks; binary `is_malicious` classes until D20 fixes the class set
- [ ] D20 fact-finding items 1 to 3 (service process models; the process and parent join on `campaigns_v2.db`, audit open item H3.1; `CONFIG_AUDIT` and `task->sessionid` on Isildur's kernel, which also answers OI-CORPUS-3), so the D20 verdict is made against measured class sizes
- [ ] Recorder and harness registration skeleton (CORPUS-R-020 to 023, 030, 031, 040, 041); marks keyed on an opaque registration identifier so the code holds under either D13 option
- [ ] Shakedown captures on Isildur (non-release). Redeploying the collector and bumping the ISILDUR_READY snapshot need the author's go-ahead

Author review track, in order of what gates collection:

- [ ] OI-INDEX-1 and OI-INDEX-2 (purpose statement; principles P1 to P6). P1 and P5 define the separability check's classes
- [ ] D20, D13, and the D3 workload sub-item ((a), (c), or (a) with (c)). D20 must precede the first recording; the workload sub-item blocks the start of benign collection
- [ ] D15, with D13. The register lists it before the campaign plan; it affects how many runs per technique are recorded, not how capture works
- [ ] Remaining SPEC-ENV and SPEC-BENCH decisions (D4 to D10, D14, D16, D17, D11 `report` sub-item). None changes what is captured: recordings are immutable and consumed by digest (CORPUS-R-101, CORPUS-R-110), so these never force a re-recording. D4 is the exception on the capture side: the load series must be recorded from the start whatever D4 decides about the observation channel

## Capture Redesign: Standing Target and Generator Host (direction of 2026-12-29, not a register verdict)

The author's direction: Isildur runs for months on the internal network as a standing server with realistic services, a second machine generates all benign and attack traffic against it, and a collector on Isildur records the real logs, kernel telemetry, and system load. Benign and attack patterns stay modifiable, new attacks are scripted and captured as real-world attacks evolve, and each joins a later release. The capture therefore records as much as possible from the start. No telemetry is synthesized. Rationale in ROADMAP.md Phase 14; the gate in the section above still applies.

Requirements stated by the author (2026-12-29):

- [ ] What the agent receives looks exactly like real server logs and real kernel telemetry. SQLite is only the replay store; the live daemon reads log files and eBPF in real time on its host
- [ ] The target is not tailored to any deployment host. Only the log files and the eBPF data are common to all servers; their contents differ with the services each server runs
- [ ] Benign data is labeled reliably
- [ ] CPU, memory, and disk load are captured during benign and attack traffic alike; no recording to date carries them
- [ ] Isildur runs realistic web services of the kind an internet-facing server runs (for example WordPress)

Capture side (proposed work; code only until the shakedown):

- [ ] Load sampler on the recorder's clock: `/proc/stat` (including steal time), `/proc/meminfo`, `/proc/diskstats`, `/proc/loadavg`, host-wide and per cgroup. Details under "Host Health"
- [ ] Recorder ships data off the VM continuously, at full rate and without downsampling. The collector today writes one local file that is fetched after it stops (`attacks/collection/ebpf_collector.py:263-293`)
- [ ] Keep journald as a side record for attribution and remove it from the `syslog` channel (`envs/log_stream_env.py:123`), since a real `/var/log/syslog` holds no journald JSON. Depends on whether the daemon will read journald (author)
- [ ] Record attribution as facts, not categories: registration identifier, generator class declared at registration, mark lineage (accepted, inherited at fork, none), systemd unit, cgroup. Any class set D20 adopts is then derivable without re-tagging
- [ ] Fidelity test: tail the log files and collector output during a capture, then confirm that replay delivers the same lines in the same order per source

Target and generator:

- [ ] Move port 80 to the realistic web service. `server/nginx.conf:12-13` proxies every request to the Log4Shell Java application, which needs its own hostname or path. Run the vulnerable services continuously, each with a benign driver (CORPUS-R-082), so that their presence is not a label
- [ ] Keep Isildur a VM and resize it before the first recording that counts (4,096 MB and 2 vCPUs today, `server/BUILD.md`; 8 GB and 4 vCPUs proposed as a starting point). Pin vCPUs and reserve memory so that other guests do not distort the load series. Frodo's spare capacity is not yet measured
- [ ] Place the generator on a different physical machine. On the same hypervisor its CPU use coincides with the traffic it sends, so contention in the load series would reveal the label
- [ ] Isolate the target and generator from the `192.168.2.0/24` bridge, and draw benign, hostile-background, and attack client addresses from one address plan
- [ ] Generator drivers, each registering its connections (CORPUS-R-030): benign (web, SSH including failed logins by legitimate accounts), hostile background (scanner probes, credential guessing), and the attack modules. Service sets and load levels change on a recorded schedule
- [ ] New attacks arrive as scenario packages (SPEC-CORPUS 8). First candidate named by the author: a campaign run with ARTEX; its output and how it registers connections are not yet assessed

Decisions for the author:

- [ ] Several target hosts, each built from one definition with a different service set (raised 2026-12-29). Proposed constraints: one host per stream, never merged; every host receives both benign and attack traffic, with some techniques common to all; begin with one host and clone it after the shakedown; hold one host out to test adaptation to an unseen server
- [ ] Native capture as the headline stream form: attacks run inside the continuous capture and a stream is a contiguous, unmodified window of it. Amends CORPUS-R-100 and CORPUS-R-111. Stream length then equals capture length, so a 365-day stream takes a year
- [ ] A hostile-background attribution class in D20, with its scoring rule and its exclusion from per-instance metrics
- [ ] Whether the target runs continuously with attack residue accumulating or is restored between attacks
- [ ] Which machine is the generator, and which stream lengths are required

Points from an external review of this plan (assessed 2026-12-29, added 2027-01-01; proposed work, no verdicts). The first, second, third, sixth, and seventh should be settled before the standing capture starts:

- [ ] Record kernel event loss. `server/ebpf_collector.py:366-378` opens its five perf buffers at the default size with no loss callback, and the wrapper sends the collector's console output to `/dev/null` (`attacks/collection/ebpf_collector.py:262-266`), so loss in past recordings was never recorded. Add a loss callback, per-probe loss counts in each recording's manifest, and larger buffers (or `BPF_RINGBUF`, which kernel 5.10 supports)
- [ ] Ship telemetry off the VM in hourly or daily chunks, each closed with a SHA-256 digest, so that a failure costs at most one chunk. Extends the recorder item above and the sealed recording of SPEC-CORPUS. Estimate for 90 days, extrapolated from two of the 24-hour baselines: 71 to 212 million kernel events, 39 to 117 GB uncompressed (552 bytes per event in `benign_v4.db`)
- [ ] Attribution across shared services. CORPUS-R-041 clears a mark only at process exit, so a pooled worker that serves one marked request stays marked. PHP and the database see nginx as their peer and not the generator, so the mark is lost at each hop. Complete the D20 fact-finding before building a mechanism
- [ ] Cut a 30-day native stream first, then 90 days and longer from the same capture. Depends on the native-capture decision above
- [ ] Trim AGENTS.md (about 47 KB) and this file (about 110 KB); move settled history to provenance notes or the changelog
- [ ] Attack cleanup must not become a label. Clean up without a reboot, and run the same maintenance actions at ordinary times as well
- [ ] Leak test on the shakedown data: train a classifier restricted to features that should carry no signal (time, address, port, pid, load), and treat performance above chance as a leak. On raw text the test could never pass, because attack content is legitimately informative. Complements CORPUS-R-130 item 2, which tests perfect separation by presence alone
- [ ] Run Exp 13 on shakedown data as a pipeline test only; report no result from it
- [ ] Decision for the author: Debian versions of the targets. Suggested: Debian 11 for the first host (Isildur, as in CORPUS-R-010) and a current Debian with containers for the second

## State Space — Defense-State Observability (2026-08-19, BLOCKS PUBLICATION)

Raised at the RLC 2026 Continual RL workshop (Montreal, 2026-08-15). The environment had no state space in the sense the workshop meant: the observation carried the host's telemetry and nothing about the agent's own control state, so an agent had no observable record of what it had already blocked, throttled, or isolated and had to carry that state internally. An operator in the same position runs `fail2ban-client status`, `iptables -L`, or `nft list ruleset`. `blocked_ips`, `throttled_ips`, `is_isolated`, and `events_dropped` existed only in the `info` dict, which also carries the ground-truth labels, so reading them there sits adjacent to the label channel.

Implemented 2026-08-19 as the minimum the workshop asked for: an opt-in `defense_state` observation channel (`defense_state_obs=True`, default-off so the legacy observation space is unchanged byte-for-byte). Text mode renders operator-style status output (blocked and throttled address lists, isolation, suppressed-event count, event-seconds since the state last changed, and whether the source of the current event is already under a control); hybrid mode encodes the same facts as `Box(6)`, on the same principle that governs the eBPF channels. The rendering is a pure function of agent-caused state, so it leaks no ground truth. This resolves the "represent it" option of the 2026-08-15 design question below; the query-based option remains open as a richer alternative.

- [x] Add the `defense_state` channel to both observation modes, with tests covering presence, absence by default, state tracking, reset, and label-blindness
- [x] `defense_state_obs=True` is the default as of 0.6.0 (2026-08-28). `rlc2026-camera-ready` pins the pre-change state and the workshop paper is non-archival, so no published artifact needed protecting; the baselines table was regenerated instead
- [ ] Decide what else belongs in the state. Candidates the current six fields omit: per-IP time remaining under `block_ttl`, a count of controls applied and reverted so far (an agent's own action history), and whether the current source has ever been blocked before (repeat-offender signal). Each addition widens the published observation contract, so settle the set before the benchmark run rather than after
- [ ] The hybrid encoding drops the address list, since it has no fixed-width form. Decide whether that asymmetry is acceptable (the two membership flags carry the decision-relevant part) or whether hybrid needs a hashed blocklist-membership feature over recent addresses
- [ ] Revisit the query-based alternative (introspection actions returning command output on the following step) as future work. It is more faithful to the operator setting but adds a delayed-observation credit-assignment problem and a synthetic command-output surface the replay corpus has no ground truth for
- [ ] State explicitly in the docs whether `info` is intended for agent consumption or evaluation only. With defense state now available in the observation, `info` can be declared evaluation-only, which removes the escape hatch that sat next to the labels
- [ ] `system_stats` remains a hardcoded constant (`envs/log_stream_env.py:363`), so it is the one observation channel carrying no information. Populate it from the replayed host or remove it before the observation space is frozen

## Control Benchmark — Protocol, Metrics, and Learning Baselines (2026-08-19, BLOCKS PUBLICATION)

Raised at the RLC 2026 Continual RL workshop (Montreal, 2026-08-15) together with the state space above. The README baselines table reports precision, recall, and F1 for per-event malicious classification plus mean reward, which measures detection rather than control; the `rlsecd` row reports F1 0.979 with no mean reward at all. No learning agent has yet been scored on the control objective, and no evaluation protocol is pinned anywhere in the repository, so a third party cannot reproduce a comparable number.

- [ ] Define control metrics and implement them in the env or an evaluation wrapper. Candidates: containment (fraction of a campaign's events after the first effective block that are actually suppressed), time to containment (events and stream-seconds from campaign start to effective block), collateral (benign events dropped, already tracked as `events_dropped` but not attributed to benign against malicious), recovery (steps from a false block to the corresponding unblock, meaningful only once unblock is reachable), isolation usage, and drift in each across the 90-day and 365-day streams
- [ ] Pin the evaluation protocol in-repo as a config plus a runner script, not as prose: which streams, step budget per stream, seed count, warm-up handling, and which statistics are reported (mean, standard deviation, and effect size where two conditions are compared). This is what makes "benchmark" an accurate word for the package
- [ ] Add at least one learning control baseline evaluated under that protocol. The current `examples/` set is a random policy, two rule-based heuristics, and a pass-only floor; `rlsecd` supplies prediction heads rather than a control policy. A streaming SARSA or equivalent over the same observation would establish whether the control problem is learnable at all
- [ ] Report the heuristic agents under the control metrics as well, so the comparison is like for like. The existing threshold and keyword numbers were produced under detection metrics and will not transfer
- [ ] Dependency: "Configurable Per-Action Rewards" (below) is now a prerequisite. Without reward-matrix overlays, the sensitivity of any baseline ordering to the reward specification cannot be measured, and a control benchmark whose ordering is an artifact of twelve hardcoded constants will not survive review
- [ ] Dependency: `system_stats` is a hardcoded constant on every step (`envs/log_stream_env.py:363`), so the only non-event channel is uninformative. Populate or remove it before the observation space is frozen
- [ ] State explicitly which observation mode, block-recovery configuration, and reward specification each published number was produced under. Results reported before these decisions settle will need regeneration

### Evaluation Guardrails (Arp et al. 2022; `specs/SPEC-BENCH.md` Section 9, added 2026-12-06)

- [ ] BENCH-R-070: report every result per source (each log and kernel channel) beside the pooled figure
- [ ] BENCH-R-071: add MCC and false positives against the negative base rate to `examples/benchmark.py` and the planned analyzer, and state the stream base rate (and any subset's) with every detection figure
- [ ] BENCH-R-072: implement a same-basis non-learning rule (Tukey boxplot or fixed threshold over per-window event counts) and report it beside every learned result (reviewer item C9)
- [ ] BENCH-R-073 is not met (conformance note, checked 2026-12-06, not fixed): rlsecd's default threshold 0.55 was calibrated in-sample on the 7d and 30d streams it scores; Exp 14 calibrates on a prefix of the scored stream and also reports suffix metrics at the in-sample 0.55; the heuristics' constants have no recorded provenance; `EMANormalizer` includes the current event's features. Decide OI-BENCH-6 (prefix calibration acceptable or separate stream; standing of 0.55 results), then fix in rlsecd
- [ ] BENCH-R-074: add the trace-driven, non-adaptive threat-model statement to README.md and every results report

## Action Space — Control Semantics (2026-08-19, BLOCKS PUBLICATION)

Found during the 2026-08-19 audit of the environment against the workshop feedback, not raised at the workshop itself. The state-space and control-benchmark sections above carry the workshop's own points; this section records what the audit turned up while checking them. It is nonetheless a publication blocker, since it decides what the control metrics can measure.

The core problem is that the discrete action is graded but frequently inert. `_apply_action` (`src/security_gym/envs/log_stream_env.py:433-451`) binds every stateful action to `self._current_row["src_ip"]`, so throttle, block, and unblock are silent no-ops whenever the current event carries no source IP, while `_compute_reward` (`:390-431`) grades the action from ground truth alone and never checks whether the action changed the defense state. Measured on the shipped streams: 93.50% of `exp_30d_heavy_v4` events (20,112,710 of 21,511,208) and 95.40% of `exp_7d_brute_v4` events have NULL `src_ip`. Within the 30-day stream, 11.88% of malicious events (72,409 of 609,520) pay block's +1.0 with no containment whatsoever, and 95.88% of benign events (20,040,301 of 20,901,688) pay block's -1.0 for dropping nothing. On roughly nine steps in ten the environment is therefore a per-event classifier with a reward table attached, not a control problem, which is consistent with the detection-shaped baselines table in README.md.

- [x] Resolved 2026-08-28 by an explicit target field. The action Dict carries `target: Discrete(N+1)`; 0 keeps the current-event binding and 1..N name a slot in an observable slate of addresses seen anywhere in the stream. Default `target_slate_size=64`, sized from the corpus (200 to 400 distinct addresses live per 5,000-addressed-event window; 3,475 and 11,439 distinct addresses across the 7d and 30d streams, so the full address space is not slate-able)
- [x] Reward reflects effect as of 0.6.0: an address-taking action that changed no state scores 0.0. Baselines regenerated. Note the published table had a second, older error: it was produced while `include_risk_reward` defaulted to `True` and was never regenerated after commit 8725f22, so its mean-reward column described a reward the env no longer computed (-0.0733 reproduces the published -0.073 exactly by re-adding the dormant risk term)
- [x] `unblock` is reachable as of 0.6.0 without changing `block_visibility`: controlled addresses are pinned in the target slate, so a blocked host stays nameable even though its events stop arriving. `deny_log` remains available and is now the second, not the only, route to recovery
- [ ] Reward alignment (off-by-one), confirmed 2026-11-08. Suspected in an agent-conducted review (an AI agent prompted in an RL-researcher role, 2026-11-07) and verified by reading and by test. `step()` (`src/security_gym/envs/log_stream_env.py:904-951`, duplicated in `envs/log_stream_env_hybrid.py:339-387`) applies the action to the event the agent was shown (event t), calls `_advance()`, and then passes the ground truth of the next visible event (t+1) to `_compute_reward`, so the action term and the risk term are graded on t+1's label rather than on the label of the event the action was chosen for. Four consequences, each pinned by a strict-xfail test in `tests/test_reward_alignment.py` (10 cases, both envs): (a) at every label boundary the action is graded on the opposite class (alert on the last benign event before an attack earns +0.5, not -0.3); (b) under the default `"drop"` visibility, an effective target-0 block of address X suppresses X's later events, so the block is graded on the next event not from X, which is frequently benign; (c) `_observe_address(t+1)` updates `_addr_label` before grading, so an explicitly targeted action can be graded on a label the agent had not yet been shown, contradicting the causality claim in `_action_reward`'s docstring; (d) the final action before truncation is graded against a synthetic benign label. The `_current_denied` suppression is also evaluated on t+1, so under `"deny_log"` a live action on event t is zeroed whenever t+1 is a denied line. Measured by census over the full streams (exact counts, no sampling). Under an all-pass policy, the shift changes the grading class on 1,458 of 4,891,541 steps in `exp_7d_brute_v4` (729 of 25,980 malicious steps, 2.81%, graded benign) and on 38,195 of 21,511,208 steps in `exp_30d_heavy_v4` (19,097 of 609,520 malicious steps, 3.13%). Effect (b) is the material one: taking the first event of each maximal run of consecutive same-address events as where a first block lands, the block of an attacker is graded benign in 669 of 1,223 attacker runs (54.7%) in the 7-day stream and in 13,643 of 29,583 (46.1%) in the 30-day stream; per addressed malicious event the rates are 47.7% (12,055 of 25,284) and 50.0% (268,415 of 537,111). The expected immediate action term for blocking an attacker on first sight is therefore approximately zero (-0.094 and +0.078 per run, against the nominal +1.0), and the block-attacker incentive survives only through the consequence term. Every reward-based number produced since the 0.6.0 baselines regeneration, and before it, carries this alignment. The adapter (`adapters/scan_stream.py`) pairs each observation with its own row's ground truth and is unaffected, so supervised (prediction-head) results, including the log-only session F1, do not depend on it. Fix (not yet applied, because it changes every reward number and the regenerated baselines): capture the ground truth and `_current_denied` of the event on screen before `_advance()`, grade the action and risk terms against it, keep the consequence term as accrued during the advance, and have `_observe_address` record labels only after grading; then remove the xfail markers. Sequence with the reward-matrix decision (spec D9) and regenerate baselines once
- [ ] Repeated controls are paid in full, confirmed 2026-11-08 (found by verifying the draft specification against the code; `specs/SPEC-ENV.md` ENV-R-130). `_apply_action` (`envs/log_stream_env.py:682-696`) sets `_target_effective = True` for throttle and block whether or not the address was already controlled; only `unblock` is genuinely gated. Because a controlled address is pinned in the slate and an explicit target is graded on the address's last observed label (which freezes at malicious once drop visibility hides the host), a policy that names a blocked attacker's slot on every step collects +1.0 per step indefinitely, including on benign steps and after truncation (reproduced on the `tmp_db` fixture). This contradicts the 0.6.0 rule that an action which changed no state scores 0.0. Pinned by `test_repeat_block_of_controlled_address_is_not_paid` (strict xfail). Fix with the alignment fix above: effective only on an actual state change (a block restamp under `block_ttl` needs its own decision, since it extends the ban)
- [ ] The default observation renders a per-event label proxy, confirmed 2026-11-08 (spec verification). `target_slate` and `defense_state` are on by default since 0.6.0 (`DEFAULT_TARGET_SLATE_SIZE = 64`, `DEFAULT_DEFENSE_STATE_OBS = True`, `envs/log_stream_env.py:74-75`), and both text renderings print the current event's `src_ip` on every step (`current_src`, `:602-603` and `:760-769`). On kernel events an address exists only where the composer stamped the attacker IP (Phase 14 defect 6: 100% of addressed `ebpf_file` and `ebpf_process` events in `exp_30d_heavy_v4` are malicious), so in text mode "current_src is not none on a kernel event" is a perfect label. Defect 6's note that the address is "not rendered in those channels directly" is therefore false for the default configuration. The hybrid `Box` encodings carry membership flags but not the address and are not affected by this route. Resolved structurally by the symmetric session fix (spec D1); until then, kernel-channel results in text mode with the default observation are not clean. Also correct AGENTS.md (then CLAUDE.md), which still describes `defense_state_obs` as default-off, and the stale docstrings at `envs/log_stream_env.py:144` and `envs/log_stream_env_hybrid.py:78`
- [ ] `isolate` is absorbing. It sets `_is_isolated = True` (`:451`) and nothing clears it except `reset()`; `unblock` only discards from the IP sets. On a continuing stream with no episode boundary, a single isolate permanently ends network observability. Either add a de-isolation path (a dedicated action, a TTL analogous to `block_ttl`, or `unblock` clearing isolation when the event has no IP) or document isolation as terminal and justify it
- [ ] Resolve the dormant continuous component. `include_risk_reward` defaults to `False` (`:168`), so the `Box(1)` risk score half of the Dict action carries no reward signal at all. Either restore it in the published configuration, remove it from the action space, or document it as an opt-in auxiliary task. Cross-referenced under "Open Questions" below
- [ ] Non-IP defense primitives (kill process, quarantine file, disable account): wanted as actions; to be specified before any implementation. See "Entity-Level Actions" below
- [ ] Slate saturation is unbounded by design: controlled addresses are never evicted, so an agent that blocks `target_slate_size` distinct hosts fills the slate and new addresses become reachable only through target 0. A cap was considered and rejected, since evicting a pinned address would make it unreleasable and reintroduce the defect this fixes. Revisit if a policy is observed to saturate
- [ ] Sequence Phase 11 (`report` / SOC escalation, ROADMAP.md) against this work. It expands `Discrete(6)` to `Discrete(7)`, so it should land before the action space is frozen for publication or be explicitly deferred to future work
- [ ] The defense-state observability decision (see the 2026-08-15 section below) is now a blocker rather than an open question: it determines what a control agent can condition on, and the choice between representing state and querying it changes either the observation space or the action space

## Entity-Level Actions: Kill Process, Quarantine File, Disable Account (2026-12-13, FOR THE SPECIFICATION)

The author wants these three actions in the environment. They are specified first; the environment is then refactored to conform to the completed specification. No implementation precedes the specification. Kill process and disable account are already in scope under D11 (`specs/decisions/D11-process-level-actions.md`; ENV-R-090 to ENV-R-092, not implemented). Quarantine file is new: no decision record or requirement covers it. Counts below are from `campaigns_v2.db` (queried 2026-12-13) and inherit its labeling defects (Phase 14, defect 7).

Per action:

- [ ] Kill process. Define the target (pid alone is reused over a long stream; pid plus start time, or the D1 process-subtree session) and the suppressed events (the process only, or its subtree). Data constraint: only `execve` events carry `ppid`; `exit`, `open`, `accept`, and `connect` carry `pid` only, so subtree membership must be reconstructed from observed `execve` events. Specify the result of killing a service process such as `sshd` or `java`
- [ ] Quarantine file. Add to D11 or open a new decision record, then add a requirement. Define the target (a path) and the suppressed events (later opens of the path, later `execve` of it, and whether descendants of a process that executed it are included). Data constraints: malicious events that open a file with `O_CREAT` are mostly `sshd` and `systemd-logind` activity, and the one evident dropped payload, `/tmp/payload`, accounts for 3 of them, so the corpus may offer few meaningful targets; 248 of the 2,402 distinct paths in malicious events also occur in benign events, so quarantining a shared library or `/etc/passwd` needs a defined cost; some `open` events carry no path (576 of 26,947 malicious). Decide whether the re-collection (D3) must add campaigns that drop and execute files
- [ ] Disable account. Define the target (a username) and the suppressed events (later authentication and session events; whether already open sessions and their processes end). Data constraints: no kernel event carries a username, `uid` appears only on `execve` and network events, and the only uid-to-username evidence found is the `name(uid=N)` form in some `auth_log` session lines, so linking an account to kernel activity needs a specified source. Attacker and benign activity share the account `researcher`, so disabling it has real collateral. The parser also stores `researcher(uid=1001)` as a separate username, which splits one account into two targets. Decide the effect of disabling an account that does not exist on the host, since many brute-force attempts name invalid users (115 `auth_invalid_user` events)

Common to all three:

- [ ] Typed target (ENV-R-092): one slate with a type column, or one slate per entity type; slot counts, eviction, and pinning of controlled entities; text and hybrid encodings
- [ ] Reversal: whether quarantine and account disablement can be undone (restore, re-enable), whether `unblock` generalizes to them, and whether a TTL applies. Kill is not reversible, but the service may restart. Avoid repeating the absorbing `isolate` defect (D5)
- [ ] Counterfactual limit: the corpus is recorded, so a control can only suppress recorded events. State which downstream events are treated as prevented, and on what causal evidence
- [ ] Reward rows (D9) and effectiveness (ENV-R-130), including how a target shared by benign and malicious activity is graded. Do not inherit the known alignment and repeated-control defects
- [ ] Label-blindness (ENV-R-060): slate admission and rendering must not reveal labels through enriched or missing fields
- [ ] Defense-state reporting of killed processes, quarantined files, and disabled accounts (D7)
- [ ] Availability by configuration. ENV-R-091 withholds these actions when kernel channels are absent, yet account names are visible in `auth_log` alone; decide whether disable account is an exception
- [ ] Close port stays in scope alongside these three (D11; confirmed by the author 2026-12-13). Specify it under the same common items: target (a port), suppressed events (connections on the port), reversal, and reward row

Preventing drift from the author's intent:

- [ ] Before the refactor, the author approves the specification text. Each normative requirement then maps to a conformance test, CI fails on a requirement without one, and a behavior change requires a specification change first

## Structural Refactor (2026-11-07 review; specs/SPEC-ENV.md Section 3)

Found by an agent-conducted review (an AI agent prompted in a staff-engineer role, 2026-11-07). Drift is concentrated in about 1,700 lines of environment plus adapter. Each item is a requirement in `specs/SPEC-ENV.md`; the review's recommended order is the first item first, since the conformance suite freezes the contract the later items must preserve. Compatible with the recorded freeze (`specs/decisions/README.md`): no item adds a feature.

- [ ] ENV-R-004: one parametrized conformance suite over both environments and the adapter (observation and action contract, defense state, reward, step semantics). `tests/test_reward_alignment.py` is the first parametrized instance
- [ ] ENV-R-005: collapse Text and Hybrid into one environment with a per-channel encoder strategy, replacing the duplicated `reset`/`step` in `envs/log_stream_env_hybrid.py:276-387`
- [ ] ENV-R-006: one ring-buffer and observation implementation shared by both environments and `adapters/scan_stream.py` (currently three copies)
- [ ] ENV-R-007: the adapter imports only public names (`adapters/scan_stream.py:28-40` imports six private names)
- [ ] ENV-R-008: remove `attacks/config.py:14`'s dependency on the deprecated `security_gym.targets.builder`, then prune `features/`, `envs/wrappers.py`, and `targets/builder.py` in a deliberate 1.0
- [ ] ENV-R-003: register the environments through one mechanism (today both the import-time call and the entry point fire)
- [ ] ENV-R-132: split `events_dropped` into suppressed-benign and suppressed-malicious counters in `info`
- [ ] CORPUS-R-110 and CORPUS-R-141: the composer records input digests, version, and commit in `composition_meta` (today it records paths only, `data/composer.py:708-716`), and one compose-hash-manifest-verify script produces releases
- [ ] Line citations in AGENTS.md and TODO.md drift; prefer citing requirement IDs from `specs/` in new entries

## Host Health — Utilization Channel, Service-Health Signal, Fault Scenarios (2026-12-13, CANDIDATE)

Direction raised by the author on 2026-12-13: the agent sees a host's telemetry and nothing about the condition of the host or the service impact of its own actions, so a false-positive block costs it only a label-indexed penalty (ENV-R-160, ENV-R-170). Three additions are under consideration: a real host-utilization series in `system_stats`, an observable service-health signal that carries the availability cost of an action, and injected fault scenarios. **None is decided.** Every item below waits on a register verdict, which is the author's, and the recorded freeze (`specs/decisions/README.md`) stands: nothing here is built before the verdicts it names. The items are listed now because the Isildur re-collection (D3) happens once, and a capture made without them forecloses all three until another re-collection.

Register verdicts this direction needs:

- [ ] **D4** (`system_stats`): the direction requires option (a), populate from the recorder, against the recorded recommendation to remove. Rule before the observation space is frozen (SPEC-ENV 5). Resolves the `system_stats` dependency in "Control Benchmark" above
- [ ] **D3 workload sub-item**: the generated workload must drive real services whose health is measurable (requests served, errors, restarts), which bears on the choice between (a), (c), or both; a load generator with no service behind it does not support a service-health signal
- [ ] **D9** (reward matrix): a service-health term is a change to reward composition (ENV-R-140), either a fourth term or a delayed, aggregated form of the consequence term (ENV-R-170). The overlay must be able to select between it and the present label-indexed benign column, so both can be reported
- [ ] **D15** (composition): a host-wide series cannot be transplanted with an attack instance as per-event telemetry can. See the composition item below; decide with D15, before D10
- [ ] **D20** (attribution policy): an injected fault is neither benign nor malicious. It is a third class under "scoring of non-binary classes", and D13 instance identifiers must cover fault instances
- [ ] **D7** and **D8**: service health is agent-usable, so it is mirrored into an observation channel (D8) and its fields are frozen with the defense-state fields (D7)
- [ ] **OI-INDEX-1** (purpose statement): the purpose reads "a real server ... while under attack". Host health widens it. Confirm or decline the wider statement before any of this is specified

Capture (SPEC-CORPUS 5, 8, 9), needed before the re-collection campaign plan is written:

- [ ] Host-metrics source for the recorder (new requirement beside CORPUS-R-021): CPU, memory, and disk utilization on the reference target, sampled on the recorder's clock (CORPUS-R-020) for the whole capture session, benign and attack periods alike. Decide the sampling cadence and whether pressure-stall and per-cgroup figures are included
- [ ] Record utilization **per process or per cgroup** as well as host-wide (cgroup ID is already required on kernel events, CORPUS-R-024). Per-process figures are attributable at capture time and compose as events do; a host-wide total does not
- [ ] Fault scenario packages (SPEC-CORPUS 8): disk fill, memory exhaustion, service stop, each registered with stage start and end as attack and benign drivers are (CORPUS-R-090), run while the benign workload runs, and scheduled in the campaign plan
- [ ] Service identity on every record: `_SYSTEMD_UNIT` (CORPUS-R-021) and cgroup ID (CORPUS-R-024) are already required; confirm they are sufficient to charge a suppressed event to a service

Open design items (no requirement text exists for these):

- [ ] **Composition of utilization.** When a recorded attack instance is scheduled into a recorded background, the utilization shown during the instance comes from one recording or the other, and a discontinuity at the splice is a label. Candidates: aggregate per-process figures from both recordings at composition; or show the background's host-wide series plus the instance's per-process contribution. Whatever is chosen passes the separability check (CORPUS-R-131)
- [ ] **Separability on a quiet host.** A CPU rise during a campaign on a near-idle host is a perfect label, the same class of shortcut as defects 1, 6, and 9. `system_stats` is admitted to the default observation only after the separability check (CORPUS-R-130 to CORPUS-R-132) passes on it; add the channel to the per-source reporting of BENCH-R-070
- [ ] **Service-health consequence model.** For each control, which services' benign activity it suppresses: address controls by the service the suppressed events belong to; D11 process, port, and account controls by the unit that owns the target. Build with the D11 consequence models, not after them
- [ ] **Label-blindness of the health signal (SPEC-ENV 5.7).** The signal is a function of which suppressed events were benign, so it is a delayed, aggregated view of ground truth for sources the agent acted on. State the bound (aggregation window, delay, no per-source breakdown) under which it is the information an operator gets from an outage and not a label channel, and add a test in the manner of the deny-log line (ENV-R-110)
- [ ] **Non-counterfactual utilization.** Recorded utilization does not respond to actions: killing a process does not lower the replayed CPU figure. State in SPEC-ENV that `system_stats` is evidence for prediction and is not changed by the defense layer, or specify a consequence model for it; the first is the cheaper and the honest default
- [ ] **Control metrics (SPEC-BENCH 5).** Add per-service health over the stream to the candidate metric set beside Collateral, computed from the run record (BENCH-R-022)

Out of scope for this direction, recorded so it is not reopened by default: memory snapshots as an observation (size, and credentials and user data cannot be in a released corpus; SPEC-CORPUS 16); control of host health on replayed streams (needs a live target); a second learning agent (not a benchmark feature; the environment stays single-agent).

## CI Lint Failure — Ruff Rule-Set Drift ✅ (2026-08-08)

The `lint` job failed on all seven pushes from 2026-07-26 onward (188 errors) while `test` and `security` passed. Cause: no rule selection declared in `pyproject.toml` plus an unbounded `ruff>=0.4.0` dev pin, so CI picked up ruff 0.16.1, which widened the implicit default rule set. Fix is configuration-only; no source changed. Detail in ROADMAP.md "CI Correction — Ruff Default Rule-Set Drift".

- [x] Reproduce under the CI ruff version (0.16.1) and confirm `--select E4,E7,E9,F` is clean, isolating drift from regression
- [x] Declare `[tool.ruff.lint] select = ["E4", "E7", "E9", "F"]` explicitly in `pyproject.toml`
- [x] Bound the dev pin to `ruff>=0.16.1,<0.17`; upgrade the local venv (0.15.4 → 0.16.2) so local matches CI
- [x] Verify clean under both 0.16.1 and 0.16.2
- [ ] Decide whether to adopt the `I` and `UP` rule families (94 findings, all safe-autofixable; `UP017` `timezone.utc` → `datetime.UTC` accounts for 67). `BLE001` and `RUF059` are not recommended: they flag the intentional broad excepts in the attack modules and unused tuple unpacking in tests
- [x] Housekeeping unrelated to this fix: the working tree carried deletions of `data/build_benign_report.json` and the two `data/provenance/` C11 artifacts, plus an untracked `data.old/`. Resolved: the deletions were unintended artifacts of the `data/` → `data.old/` move. C11 provenance restored in commit 8442e65; `build_benign_report.json` restored 2026-08-31; `data.old/` audited and deleted (see "V3 Deposit Stream-Archive Staleness" above)

## V3 Deposit Stream-Archive Staleness (2026-08-31)

Found during the pre-deletion audit of `data.old/`: the v3 dataset deposit has the same defect class as the remediated v4 deposit, predating it and undocumented until now. Diagnosis sharpened 2026-09-01 by decompress-and-count of the published archives: the four stream archives are not truncated v3 streams but wholesale the **v2-era streams** (26,178 / 509,542 / 475,125 / 1,644,222 events, benign_v2 epoch 2023-07-24), compressed from the morning-of-2026-03-04 recompose before the afternoon v3 recomposition produced the final streams (140,315 / 1,003,075 / 1,921,159 / 9,410,946 events, epoch 2012-12-30). The two base archives are genuine (`benign_v3.db.zst` decompresses byte-identical to the local DB; `campaigns_v2.db.zst` is byte-identical to the verified copy in `data/`). Full evidence: `data/provenance/V3_ARCHIVE_STALENESS_20260831.md`; narrative in ROADMAP.md "Dataset Publication Defect — Stale v3 Stream Archives".

- [x] Audit every file in `data.old/` against `data/`, git, and the Zenodo deposits before deletion (2026-08-31; all replicated items verified by hash, not by name or size)
- [x] Move the sole surviving copies into `data/`: the four final v3 stream DBs (`exp_7d_brute.db`, `exp_30d_heavy.db`, `exp01_90d.db`, `exp_365d_realistic.db`), the never-published v1 `campaigns.db`, and the deprecated `exp01_90d.cache_h256.npz` feature cache; `data.old/` deleted afterwards
- [x] Restore `data/build_benign_report.json` from git (deleted from the working tree by the directory move; byte-identical to the `data.old/` copy). This also closes the working-tree housekeeping item under "CI Lint Failure" below
- [x] Confirm the local `exp_7d_brute.db` matches the MD5 recorded in `V4_ARCHIVE_STALENESS_20260726.md` (`3743327301d64f04bbbbe8fd96e392a8`), so the v3 streams are unchanged since the 2026-07-26 measurements
- [x] Write `data/provenance/V3_ARCHIVE_STALENESS_20260831.md` in the style of the v4 report (2026-09-01). Includes the sharpened diagnosis (published archives MD5-verified against the record, decompressed, counted, and matched to the documented v2 stream sizes), the first recorded 365d final-v3 count (9,410,946), payload MD5s for the v2-era streams (whose only surviving copies are the published archives themselves), and closure of the v4 report's open byte-level comparison: the stale v4 7d payload (MD5 `6d070139ca9ee8adc8906cbe18464c77`) is NOT byte-identical to `exp_7d_brute.db` (`3743327301d64f04bbbbe8fd96e392a8`) despite identical count, boundaries, and size; summary-level indistinguishability confirmed, byte identity refuted
- [x] **Assess the published v2-era streams for content the v3 rebuild was intended to exclude.** (Resolved 2027-01-01: the archives derive from a superseded source that held a third-party organization's server logs; file access on the record is restricted. See "Data Privacy Incident and Cleaned Release v4.2".) benign_v3 is documented as a rebuild that excludes a third-party organization's personal data, replacing the v2 benign base; the published stream archives are composed from benign_v2. The v1-era import was scrubbed of hostnames/domains/emails (Phase 5b), but this needs verification against the deposit contents. Priority item: its outcome decides whether the record disposition is documentation or takedown-and-replace
- [ ] Recompress the four final v3 streams to fresh `.zst` (roughly 500 MB total) with round-trip decompress-and-count so the final v3 corpus has a durable compressed form; the deposit cannot currently reproduce it
- [x] Decide the disposition of the v3 record (resolved 2027-01-01: Keith restricted public access to the record). Options considered: erratum note on the record, a corrected v3.1 version under the concept DOI, or documentation-only given supersession by v4.1. Informed by the content assessment above; fold into the downstream-consumer audit under "V4 Published-Archive Remediation", since any v3 downloader received v2-generation streams labeled as v3
- [ ] Check whether any published surface (README, dataset card, papers) cites the v3 stream archives specifically, as opposed to the v3 base databases, and correct if so; the base archives are genuine, so `benign_v3` citations need no correction

## V4 Published-Archive Remediation (2026-07-26)

Read-only validation on hopper (report: `data/provenance/V4_ARCHIVE_STALENESS_20260726.md`, commit 7cdab75) proved the 7d/30d/90d stream archives published to Zenodo 10.5281/zenodo.19482383 and HuggingFace `j-klawson/security-gym-v4` are stale morning-of-2026-03-22 compositions (140,315 / 1,103,255 / 1,996,031 events versus the live 4,891,541 / 21,511,208 / 63,212,997). The 365d archive is very likely genuine. Live DBs are correct. Remediation executed 2026-07-26 (report Section 9): all three archives regenerated from the live DBs with `zstd -T0 -19 --long=27` and round-trip verified (decompress-and-count, exact match); published `benign_v4.db.zst`/`campaigns_v2.db.zst` downloaded from Zenodo, MD5-matched, content-verified, and retained in `data/`; `croissant.json` now carries real checksums for all six entries.

- [x] Validate the staleness claim end-to-end on local disk (hashes vs Zenodo MD5 + HF LFS SHA-256; decompress-and-count vs live DBs; filesystem timeline)
- [x] Recompress 7d/30d/90d archives from the live v4 DBs; verify each by decompress-and-count (expect 4,891,541 / 21,511,208 / 63,212,997 events) before upload (2026-07-26; fresh sizes 163,895,433 / 719,156,975 / 2,122,545,681 bytes; hashes in provenance report Section 9.1)
- [x] Publish corrected dataset version under concept DOI 10.5281/zenodo.18901541. Published 2026-08-03 as version 4.1, DOI 10.5281/zenodo.21763493, superseding 19482383. Draft assembled 2026-08-02: five archives + DATASET_README uploaded and MD5-verified against the manifest, description with version note, keywords (with `cybersecurity` typo fixed from the 4.0 record), related works incl. `Obsoletes -> 19482383`. Steps (web UI):
  - [x] Open record 19482383 → "New version" (draft created 2026-08-02)
  - [x] Remove all files carried over from 19482383 (decision 2026-08-02: re-upload all six archives fresh from `data/` on hopper rather than carry any over, as an end-to-end identity check; draft file list confirmed to contain fresh uploads only)
  - [x] Fresh 365d recompress complete and verified (2026-08-02): `zstd -T0 -19 --long=27` from the live DB, then streaming byte-identity (`zstd -d -c | cmp`) against the live DB — BYTE-IDENTICAL (live DB count-verified at 257,654,256 events, so the archive is verified by construction). Fresh archive: 8,667,436,107 B, MD5 `493fb4d1254b4aedf39450205a09631e`, SHA-256 `6cbc777304c5c79a78dd4959228a7d46a258a966d820b73dccf8af9f3f47fd42`. The MD5 does not match the published `1392292d...` (13.68 GB vs 8.67 GB — the original was compressed with different settings), so the determinism check is inconclusive and the superseded 19482383 copy keeps its "very likely genuine" status. croissant.json and DATASET_README.md updated to the fresh size/hashes
  - [ ] Upload all six archives plus the updated `DATASET_README.md` (corrected sizes and `exp_90d` name). Zenodo must display exactly (local MD5s re-confirmed 2026-08-02; any mismatch → do not publish): `exp_7d_brute_v4.db.zst` `338a73eced346420ceea1eab9b3cce94` (163,895,433 B); `exp_30d_heavy_v4.db.zst` `0494284aec6f3f7b3440e3a39ae13b1d` (719,156,975 B); `exp_90d_v4.db.zst` `61c9df3a3ea29f3c96a30e805f063e16` (2,122,545,681 B); `exp_365d_realistic_v4.db.zst` `493fb4d1254b4aedf39450205a09631e` (8,667,436,107 B); `benign_v4.db.zst` `97d9078a84850b1f7dcd86311c21fd43` (454,519,591 B, must equal the 19482383 deposit MD5); `campaigns_v2.db.zst` `cf5cda14876b2c8a16258a1afd62c2c6` (4,392,329 B, must equal the 19482383 deposit MD5). Status 2026-08-02: five of six archives plus `DATASET_README.md` (md5 `06217626bd9442d8ed39b83c2012dc37`, matches commit 592e373 copy) uploaded; all displayed MD5s verified against this manifest; 365d verified and ready to upload. NOTE: the uploaded `DATASET_README.md` predates the fresh 365d size fix (12.7 GB → 8.1 GB) — replace it in the draft with the updated copy (md5 `7c75092f847c06e7ddef1f73f4c36252`) before publishing
  - [x] Naming decision resolved 2026-08-02: publish under `exp_90d_v4.db.zst`. Local files renamed `exp01_` → `exp_` (bytes/MD5 unchanged); HF mirror file renamed via server-side LFS copy (commit c301d90b, API-verified sha256 `0749e549...` and size match); `data/croissant.json` (`@id`, `name`, `contentUrl`) and `data/DATASET_README.md` updated and uploaded to HF in the same commit. The old `exp01_90d_v4.db.zst` name survives only in the superseded Zenodo record 19482383 and historical records (provenance report, run logs)
  - [x] In the version description, note that this version corrects the stale 7d/30d/90d archives of 19482383 (2026-08-02: corrected description with version note, event counts, `exp_90d_v4.db.zst` filename, and provenance-report pointer added to the draft)
  - [x] Publish; record the new version DOI in TODO.md, CLAUDE.md, and ROADMAP.md (2026-08-03: live at https://zenodo.org/records/21763493; all seven server-side MD5s verified against the manifest; concept-DOI redirect to the new record verified)
- [x] Update version-DOI references to 21763493 (2026-08-03): `data/croissant.json` (citeAs incl. version 4.1, sameAs, three contentUrls, maintenance plan, both `version` fields), `data/DATASET_README.md` (citation block and concept-DOI line), README.md (stale concept DOI corrected to 18901541; mirror/deposit sizes corrected to 2.8 GB / 11.3 GB); revised `croissant.json` and dataset card re-uploaded to HuggingFace (commit ed46e035). Verified no-ops: CITATION.cff cites only the software DOI; neither paper draft references a Zenodo DOI. Deposit-internal caveat: the published DATASET_README.md BibTeX still cites 19482383/version 4.0 (uploaded before the DOI update); correct it in the next version's file set
- [x] Replace the three stale LFS objects in HuggingFace `j-klawson/security-gym-v4`; upload corrected `croissant.json` and dataset card README (2026-07-26, HF commit fd4bcfb6; API-verified LFS sha256 match for all three archives)
- [x] Verify the corrected release's 365d stream at content level (2026-08-02: fresh recompress is byte-identical to the count-verified live DB — see the sub-item above). The superseded 19482383 copy itself remains "very likely genuine" but content-unverified; confirming it would require downloading its 13.68 GB archive from Zenodo for a decompress-and-count, relevant only to the downstream-consumer audit
- [x] Hash-verify `benign_v4.db.zst` and `campaigns_v2.db.zst` against the published deposit when assembling the corrected release (2026-07-26: downloaded from Zenodo, MD5 match, decompress-and-count match — 11,159,241 / 60,468 events; verified copies kept in `data/`)
- [x] Fill the six `"sha256": "TBD"` placeholders in `data/croissant.json` from the regenerated archives (2026-07-26; also corrected `contentSize` for the three regenerated entries)
- [ ] Audit downstream consumers of the published 7d/30d/90d archives (they received 3–5% of the intended streams)

## Companion-Paper Citation Correction ✅ (2026-08-08)

The HuggingFace card cited the companion paper as "NeurIPS 2026 Evaluations & Datasets Track"; that submission was withdrawn. The paper was accepted at the Continual Reinforcement Learning Workshop at RLC 2026 (Montreal, 2026-08-15), which is non-archival — no proceedings, no DOI, and therefore not citable as a conference publication.

- [x] Audit every published surface for the withdrawn attribution. Found only in the hub card; the Zenodo 4.1 record description and related identifiers, `croissant.json` (hub and local), `data/DATASET_README.md`, `README.md`, and `CITATION.cff` were all checked and clean
- [x] Correct the card: Lawson and Malik byline, workshop venue and date, OpenReview PDF link, explicit non-archival statement, dataset citations redirected to the v4.1 DOI (HF commit c0b9543b). Dropped the "Section 6.1 of the companion paper" pointer, unverifiable against the camera-ready
- [x] Remove the `paperswithcode_id: security-gym` frontmatter field (HF commit c8916bad); Papers With Code is retired and the slug resolves to nothing. Absence verified in both the raw card and the hub API `cardData`
- [x] Track the card in-repo at `data/HF_DATASET_CARD.md` (commit bea63f5) so the hub copy stops being the only copy. Workflow: edit that file, upload as `README.md` via `huggingface_hub`
- [ ] Deposit the camera-ready PDF somewhere under project control (GitHub repo or the Zenodo software record) and link it from the card as a fallback. OpenReview note IDs are stable, but post-event reader visibility is a venue setting; the non-archival status preserves the right to self-host. Blocked locally: OpenReview serves a bot challenge to non-browser clients (API and direct PDF both 403), so the file must be downloaded manually
- [ ] Decide whether the workshop paper warrants an arXiv preprint for a durable, indexable copy

## Log-Channel Text Leakage — SPEC-CORPUS Defect 9 (2026-11-19)

Reported by a course project trained on `exp_30d_heavy_v4` and reproduced exactly; full counts in `data/provenance/TEXT_CUE_AUDIT_20261119.md`. The composer re-times the `timestamp` column but never the time inside `raw_line` (`data/composer.py:284-294`, `:528-548`), so in-line date tokens carry each class's capture time: BSD month in `auth_log` (`Dec` benign, `Mar` malicious) and `syslog` (`May`, `Mar`), and year and timezone in `web_access` (2012-13 `-0500`, 2026 `+0000`), each a perfect label within its source. Attackers ran from `192.168.2.0/24`, a prefix present in 0 of 497,808 benign log lines and 22,615 of 37,640 malicious ones. The benign `auth_log` holds no failed login (0 of 3,614, against 6,060 of 6,424 malicious) because `MaliciousFilter` removed them at build time. This contradicts the standing claim that log-only results are unaffected by the corpus defects.

- [x] Reproduce the external figures and extend the scan (month and timezone cues, `journal`, 7-day stream); provenance note written; defect 9 added to `specs/SPEC-CORPUS.md` Section 15
- [ ] Extend the separability gate (CORPUS-R-130) from presence to token content: per source and class, tabulate in-line year, month, and timezone offset and address prefixes, and fail on any value present in one class only. Requires a spec edit to R-130; implement against the legacy streams first, where it must fail on these cues (R-132)
- [ ] Test whether recorded log-only results depend on these cues: rerun the keyword baseline and rlsecd (session F1 0.979) on text with in-line timestamps removed and addresses and numbers replaced by placeholders, and report the difference. The failed-login cue survives normalization, so a null difference does not clear the result
- [ ] Qualify the "log-only results are unaffected" statements (AGENTS.md Known eBPF Data Validity Issues, TODO Phase 14 preamble, `data/DATASET_README.md`, `data/HF_DATASET_CARD.md`) once the rerun above settles what defect 9 changes
- [ ] Add defect 9 to the v4.1 erratum list in CORPUS-R-142 (currently defects 4, 5, 7 and the address and journal asymmetries) and to the known-limitations sections of `data/DATASET_README.md` and the HF card
- [ ] Composer: rewrite the in-line time of every log line from the re-timed `timestamp` column, so that each composed stream reads in chronological order as the logs of one real server would (independently reported by the ECE 5831 term project leakage audit, 2026-12). Cover the BSD syslog header (`auth_log`, `syslog`), Common Log Format (`web_access`), Apache/nginx error (`web_error`), and RFC 3339 (`journal`, RFC 3339 syslog) formats; render all of them in one host timezone, so the `-0500`/`+0000` offset split disappears, and emit a year only where the source format carries one. Acceptance: for every log line in a recomposed stream the parsed in-line time equals the column time to the format's resolution, in-line times are non-decreasing within each source, and no in-line month, year, or offset value occurs in one class only (the CORPUS-R-130 token-content gate above). Add the equality check to `scripts/validate_labels.py`. Applies to any recomposition (D12 sub-item); until one ships, correct `specs/SPEC-ENV.md` Section 4, whose column table says `timestamp` reaches the agent through line text, which is false as built
- [ ] Corrected capture (D3): the benign workload must produce ordinary failed logins and attacker and benign clients must not be separable by address prefix. Note the tension with CORPUS-R-002 (target never exposed to the internet): benign failed logins must come from workload drivers, not real scanner background
- [ ] Residual cues after masking (ECE 5831 term project, reproduced 2026-12-08 on all four streams; audit note Section 9). (a) Benign `syslog` in the 30d and 90d streams is 325 lines of a Debian installer log (`debootstrap`, `in-target`, `grub-installer`), whose format has no hostname field, so `isildur` appears in 256/256 attack lines and 0/325 benign ones; the benign syslog channel holds no running-server activity. Fix in the benign build (D3/D12): draw benign `syslog` from a running server's `/var/log/syslog`, exclude `/var/log/installer/`, and confirm the hostname-field rate matches between classes. (b) The `python-requests` user agent appears in 3,645/4,501 attack `web_access` lines and 0/493,735 benign ones (30d). Fix at capture: give `attacks/modules/log4shell.py` a configurable, realistic user-agent pool, and require the corrected capture's benign web workload to include scripted clients. (c) Add both tokens, the hostname field and the user-agent string, to the CORPUS-R-130 token-content gate
- [ ] Two further cues found 2026-12-29, not yet in the audit note. (a) A benign-only token: `Connection from` occurs in 2,932 of 3,614 benign and 0 of 6,424 malicious `auth_log` lines (30d), 254 of 403 and 0 of 401 (7d), 3,017 of 3,858 and 0 of 6,718 (90d), and 12,455 of 16,025 and 0 of 23,397 (365d). The gate must therefore test tokens exclusive to either class. (b) Process ids follow boot order: in `campaigns_v2.db` the `execve` pid ranges of the ten campaigns are disjoint and increase with capture time (1176 to 1934 on 2026-03-01, 3170 to 3280 on 2026-03-06), so a short attack recording injected into a long background is separable by pid range. Add pid continuity across attack boundaries to the gate
- [ ] The benign web data still contains probe traffic. Of the 110,182 `web_access` events from 2026 in `benign_v4.db`, 58,037 (52.7%) are 404 responses, and 46,286 of those (42.0% of the 2026 events) match a heuristic list of probe paths (`/admin`, `/config`, `.php`, `.env`, and similar). No composed v4 stream uses the 2026 data, so existing results are unaffected; any reuse of it as benign reference must account for this
- [ ] Scan `exp_90d_v4.db` and `exp_365d_realistic_v4.db` with the audit's method to confirm the date and address counts (the three residual cues above are already measured on both); the mechanism is composer-wide, but the figures are measured only on the 7-day and 30-day streams

## Phase 14 — eBPF Benign-Data Validity (BLOCKED, 2026-06-05)

**STATUS: BLOCKED.** A separate bug (found 2026-06-05) must be fixed before this work resumes. The bug was not yet described in session; record its specifics here once provided. [TODO: detail the gating bug.]

Investigation prompted by the question of whether an RL agent can learn from eBPF events. The current benign-eBPF pipeline does not support this as intended. Three distinct defects were identified with code evidence. Log-only results (session F1 0.979) are not implicated; the exposure is specific to the eBPF ablation that anchors the kernel-telemetry contribution (Exp 13: 60% MAE reduction, Cohen's d=2.577 (figure under review; see `specs/README.md` OI-INDEX-4)).

Defects:

1. Sessionization asymmetry (label leakage). The eBPF parser emits no `session_id` (`src/security_gym/parsers/ebpf.py:91`; defaults to `None` via `parsers/base.py:24`). The composer fabricates a session only for attack events: `_enrich_ebpf_fields` assigns `f"{dominant_ip}:ebpf_{cid}"` to eBPF events that share a campaign with log events (`src/security_gym/data/composer.py:226-237`). Benign eBPF stays NULL. Process and file events carry no `src_ip` (only network events derive one, `parsers/ebpf.py:82-89`), so under the documented fallback NULL to src_ip to "unknown" (`features/session.py:118-123`) the entire benign process/file stream collapses into one pseudo-session, while each attack burst gets a per-campaign session tagged with the attacker IP. Session-level scorers (rlsecd session EMA) can separate the two on key structure alone.

   Measured 2026-08-07 (full-table scans of the live v4 DBs on hopper), the consequence is broader than session-level scoring: the fabricated `session_id` decides which events reach the learner at all. rlsecd steps `predict`/`update` only on session-mapped events (`tracking/session_tracker.py:60-62`, `daemon.py:234-236`, `experiments/experiment15.py:181-187`), so this column is the learning schedule. Every `ebpf_file` and `ebpf_process` event that passes that gate is malicious, in both streams without exception: 7d 23,976 file + 613 process, 30d 499,084 file + 16,841 process, all `is_malicious=1`. Benign file and process events never pass, having neither `session_id` nor `src_ip`. `ebpf_network` is the control case: it derives a real `src_ip`, so its benign events do pass (364,000 of 374,261 in the 30d). In `exp_30d_heavy_v4.db`, 9 synthetic `{ip}:ebpf_{cid}` sessions, out of 14,248 distinct session IDs, carry 526,186 events, 37.6% of the 1,398,498 events that reach the learner, and the malicious share of learner steps is 38.4% against a 2.83% (609,520 / 21,511,208) stream base rate. Gate-passing totals: 1,398,498 of 21,511,208 (6.50%) for the 30d, 225,114 of 4,891,541 (4.60%) for the 7d. Cross-referenced in rlsecd `TODO.md`, "Learner Cadence vs eBPF Resolution".

2. Cross-server ancestry breakage. `scripts/build_benign.py` carries `pid`/`ppid` verbatim from frodo, hopper, and 9600baud into one table without namespacing. Raw `pid`/`ppid` feed the observation (`envs/ebpf_encoding.py:120-121`); `tree_depth` is computed from a single `_pid_depth` dict keyed on raw pid (`envs/log_stream_env_hybrid.py:167-170`), so cross-server PID collisions corrupt the one ancestry feature for benign events while attack campaigns (single-host Isildur) retain valid chains. Any "ancestry helps" effect is confounded with host-of-origin.

3. Distributional realism. Three heterogeneous hosts stacked and timestamp-cycled (`composer._cycle_source`) do not reproduce any single host's kernel-event distribution; the benign baseline is a statistical chimera.

Two further defects were found 2026-08-09 while auditing the `campaigns_v2.db` label split. Both are in the collector, not the composer, so they are present in every eBPF collection to date (Isildur campaigns and the frodo/9600baud/hopper baselines alike) and would be reproduced by a re-collection running the current daemon.

4. Byte-reversed IPv4 addresses on `connect` events. **Collector fixed 2026-08-28; every shipped artifact still carries the defect** (per-artifact counts in `data/provenance/EBPF_IP_BYTE_ORDER_20260828.md`). `_ip_str` did `struct.pack("!I", addr)`, but BCC decodes the `u32 daddr` in host byte order, so the network-byte-order address read from `sin->sin_addr` (`:148`) comes out reversed. The port on the same line is correct because it uses the compensating idiom (`struct.unpack("!H", struct.pack("H", event.dport))`, `:300`). Evidence in `campaigns_v2.db`: `connect ... comm=nginx dst=3.0.18.172:8080` is the Log4Shell container at `172.18.0.3` (port correct, address reversed); `113.2.168.192` is `192.168.2.113`. Six of eight distinct connect addresses are reversed; `0.0.0.0` and `8.8.8.8` are invariant under reversal and mask the defect. `parsers/ebpf.py:87-89` derives `src_ip` from this field, so the corruption reaches the column used by time-plus-IP labeling and by the environment's IP-keyed blocklist (`envs/log_stream_env.py:437-449`), meaning a block issued against an IP seen in auth.log cannot match that host's network eBPF events.

5. `accept` events carry no peer address. `sys_enter_accept4` submits `pid`/`uid`/`comm` only and never reads `upeer_sockaddr` (`server/ebpf_collector.py:156-166`); `_on_accept` emits no `dst=` (`:306-312`). At syscall entry the kernel has not yet populated the peer address, so the fix needs an entry/exit probe pair with the pointer stashed in a `BPF_HASH` keyed on `pid_tgid`. Measured in `campaigns_v2.db`: all 619 malicious `ebpf_network` events are `accept` with NULL `src_ip`; all 603 addressed events are `connect` and benign. Inbound connections, the direction carrying attacker identity, are the direction with no address, so every malicious network label rests on time-window matching alone and no IP-keyed block can suppress one. This qualifies the "`ebpf_network` is the control case" statement under defect 1: benign network events do pass the learner gate, but on a byte-reversed address.

6. Address presence on kernel events is a perfect label (found 2026-08-28, a fourth manifestation of defect 1). Measured on `exp_30d_heavy_v4`: of the `ebpf_file` events carrying a `src_ip`, 499,084 of 499,084 are malicious, and of the `ebpf_process` events carrying one, 16,841 of 16,841 are malicious. `ebpf_network` is the control case at 2.74%, near the 2.83% stream base rate. The cause is the composer's synthetic enrichment (defect 1): it stamps the attacker IP onto attack eBPF only, and file and process events have no native address, so "has an address" means "was enriched" means "is an attack". Reachability into the observation is indirect but real: the `src_ip` column is not rendered in the file or process channels (neither the raw line nor the structured columns carry it), but it feeds the 0.6.0 target slate, so slate recency and eviction correlate with attack activity. The symmetric process-tree-rooted session fix under the sequencing items below removes the cause; until then, kernel-channel targeting results cannot be treated as clean.

7. Window-based labeling misattributes kernel events in both directions (audit 2026-11-07; evidence and reproduction in `data/provenance/KERNEL_LABEL_AUDIT_20261107.md`). `CampaignLabeler._event_matches_window` (`attacks/collection/labeler.py:120-127`) labels an event malicious if it falls in a phase window and, when it carries a `src_ip`, that address is in the attacker set; addressless events are labeled on the window alone, justified by an isolation premise (`:40`) that is false for `cron`, `tmux`, `systemd-udevd`, and the collector itself. Direction 1 (attack-caused, labeled benign) in `campaigns_v2.db`: 86 of 602 addressed `ebpf_network` events are unambiguously attack-caused and labeled benign (80 `java` JNDI callbacks to port 1389, failing the address test because of defect 4, and 6 `wget` lookups to `8.8.8.8:53`, failing it because the rule cannot label any third-party connection); 436 of 602 (72.43%) including the 350 nginx proxy hops into the Log4Shell container. None of the 602 is labeled malicious. Because the composer loads only `is_malicious = 1` rows (`src/security_gym/data/composer.py:142`), these events never reach a composed stream; `exp_30d_heavy.db` (v3) holds 0 `comm=java` events. Direction 2 (labeled malicious by window membership): unrelated background (`cron`, `tmux:`, `systemd-udevd`) is at most 0.51% of any malicious kernel channel, but system-service reactions (`systemd*`, `dbus-daemon`) are 22.70% to 47.56% and cannot be attributed by process name alone. Log channels are not wholly clean either: 5 of 350 Log4Shell `web_access` requests (ids 29535 to 29539, `campaign_220423a6360f`, two carrying `${jndi:...}`) are labeled benign, a 1.43% mislabel rate, probably from falling just past the phase `end_time` (not yet inspected). `scripts/validate_labels.py` passes both databases because no check is semantic.

Proposed fix and its limits: a single-host collect-with-attacks (e.g., 30 days on Isildur) directly fixes (2) and removes the eBPF-transplant path that manufactures (1)'s artifact. It is a precondition but not sufficient for (1): kernel events still require a defined session (process-tree rooted at the session leader, sshd, or login). It does not address (3) unless the host carries realistic workload; Isildur is a frozen, near-idle Debian 11 VM, so a long idle collection trades the chimera problem for a workload-poverty problem (attacks trivially separable from a near-silent background). Coherence versus workload-realism is the central tension.

Recommended sequencing (diagnose before re-collecting):

- [ ] Namespace eBPF `pid`/`ppid` per source (collection host) so ancestry does not collide across the merge.
- [ ] Replace the synthetic per-campaign eBPF session with a process-tree-rooted session applied symmetrically to benign and attack eBPF. This also removes the label correlation from rlsecd's learner-step schedule, which keys on the same `session_id` (see the measured evidence under defect 1); pairs with the rlsecd-side cadence fix, either alone leaves a defect.
- [ ] Re-run Exp 13 on the corrected corpus and measure how much of the 60% MAE reduction survives (figure under review; see `specs/README.md` OI-INDEX-4). Survival implies the current data is salvageable and re-collection is a realism upgrade; collapse mandates re-collection, and the collapse is itself a finding.

Collector fixes (defects 4 and 5; independent of the re-collection decision, and prerequisites for it):

- [x] Fixed 2026-08-28: `_ip_str` now packs `"=I"` (native), which reproduces the original byte sequence and is correct on either host endianness, rather than `"!I"`, which swapped a second time. Unit tests in `tests/test_ebpf_collector.py` cover five non-palindromic addresses including the `172.18.0.3` Log4Shell container, plus the palindromic cases that masked the defect in spot checks. To make the helper importable off a collection host, the BCC `ImportError` now sets `BPF = None` and is reported by `main()` instead of calling `sys.exit(1)` at import time; the daemon's behaviour and exit status are unchanged.
- [ ] Decide the disposition of the shipped data. The fix applies only to future collections: all six published artifacts carry reversed `connect` addresses, and the discrepancy is now documented in `data/provenance/EBPF_IP_BYTE_ORDER_20260828.md`, `AGENTS.md`, `data/DATASET_README.md`, and the HuggingFace card. The three options remain a reversal pass over the existing DBs, a re-collection, or documentation alone; a reversal pass is mechanical and lossless for `connect` events but cannot recover the missing `accept` addresses (defect 5), so it leaves the corpus partially corrected either way.
- [ ] Consumers of the published data have no in-band signal. Decide whether this warrants a Zenodo erratum on the 4.1 record (DOI 10.5281/zenodo.21763493) rather than repo-side documentation only, and coordinate with the downstream-consumer audit under "V4 Published-Archive Remediation".
- [ ] Capture the `accept4` peer address: stash `upeer_sockaddr` at `sys_enter_accept4` in a `BPF_HASH` keyed on `pid_tgid`, read it at `sys_exit_accept4`, emit `src=` on the accept line. Extend `parsers/ebpf.py` to populate `src_ip` from it.
- [ ] Redeploy the corrected collector to Isildur; bump the ISILDUR_READY snapshot. (The three baseline hosts are no longer collected from: D3 retired the three-host merge.)
- [ ] Decide the remediation path for existing collections: re-collect, or apply a documented byte-reversal pass to `ebpf_network` `connect` addresses in `campaigns_v2.db` and `benign_v4.db`. A reversal pass cannot recover the missing `accept` addresses, so it is a partial fix and must be disclosed as such if the v4 corpus is retained.
- [ ] Re-check whether any published result or claim depends on `ebpf_network` addresses. The 619 malicious network events are labeled by time window alone, so the labeling is not wrong, but claims about IP-level attribution or blocking efficacy on the network channel are not supported by this data.
- [ ] Assess dataset blast radius: the v4.1 deposit (DOI 10.5281/zenodo.21763493) ships both defects inside the eBPF events. Decide whether this warrants a dataset erratum or a corrected version, and coordinate with the downstream-consumer audit already open under "V4 Published-Archive Remediation".

Kernel-label attribution (defect 7; order and acceptance checks in the audit note's Handoff Brief, H4 and H5):

- [ ] Decide the corpus policy for misattributed kernel events: relabel in place, drop with documentation, or document as a known limitation. This fixes what the remaining items must produce.
- [ ] If relabeling or dropping, replace the address test for kernel events with a process-ancestry test (pid descends from a process the campaign started), plus attacker-set destinations under either octet order for pre-2026-08-28 data. Covers the `java` callbacks, the `wget` third-party lookups, and the window inheritance of background activity.
- [ ] Inspect the phase windows for `campaign_220423a6360f` and decide whether to pad window ends (resolves the 5 benign-labeled Log4Shell requests).
- [ ] Make `StreamComposer` carry attack-caused events regardless of label once the labeler is correct (`composer.py:142` filters on the label).
- [ ] Add a semantic kernel-label check to `scripts/validate_labels.py` built from the audit's H5 acceptance checks.
- [ ] Resolve the unattributed cases: pid/ppid join for the system-service tier, the 166 `sshd` `connect` events to `0.0.0.0:22`, whether `tmux:` events are the experimenter's terminal, and whether the 80 callbacks also satisfy the time test.
- [ ] Repeat the Direction 2 tier scan on the v4 streams on hopper (only v3 `exp_30d_heavy.db` was scanned).
- [ ] Recompose and rerun the Exp 13 diagnostic only after the labeler and composer changes land; label noise compounds defects 1 and 6.

Open decisions (deferred until the blocker is cleared):

- [x] Sequencing: settled by D3 (2026-11-08), re-collect.
- [x] Target host: Isildur with lab-generated traffic, settled by D3 (2026-11-08, 2026-11-09); the workload composition sub-item remains open, see "Capture Redesign". Options as considered: Isildur plus synthetic realistic workload (preserves auditd ground truth, vuln services, ISILDUR_READY snapshots), a new dedicated realistic target VM, or (rejected) a real production server (PII plus attacking production).
- [ ] Collection duration (the direction of 2026-12-29 is a run of months) and the specific non-stationarity required (diurnal/weekly cycles, Poisson campaign base rate); whether a shorter genuinely-continuous collection plus disclosure suffices.
- [ ] Paper/dataset blast radius: whether this supersedes the v4 streams and Zenodo version (now v4.1, DOI 10.5281/zenodo.21763493). The NeurIPS submission that previously set this deadline was withdrawn; the companion paper is now the non-archival RLC 2026 workshop paper, so no proceedings deadline gates this work. Any future archival submission would re-impose one.

## Block recovery — `block_visibility` + `block_ttl` ✅ (v0.5.0, 2026-06-06)

Fixed the block→unblock catch-22 in `SecurityLogStreamEnv`: a blocked IP's events were dropped 100% and never re-surfaced, while `unblock` only targets the current event's `src_ip`, so an `unblock` on a blocked IP was unreachable.

- [x] `block_visibility="deny_log"` (opt-in; default `"drop"`): surface blocked events as ground-truth-blind `"[FIREWALL DENY] "` lines so `unblock` becomes reachable; no `is_malicious` leak into the observation.
- [x] `block_ttl` (opt-in; default `None`): fail2ban-style auto-expiry; composes with `deny_log`.
- [x] Reward double-count avoidance (denied steps contribute consequence only; action/risk zeroed); byte-for-byte backward compatibility under defaults.
- [x] 11 new tests (deny_log loop, unblock-during-attack, GT-blind render, TTL resurface/reblock/compose, drop-mode byte-identical + permanent-block, hybrid mirrors); ruff/mypy/bandit clean.
- Note: this resolves a block-behaviour observability defect. If it is the bug referenced as gating Phase 14 (2026-06-05), confirm before treating Phase 14 as unblocked — the Phase 14 work is eBPF-data-validity, logically independent of the block dynamics.

## Phase 5 — Data Collection ✅

- [x] Run SSH brute force campaign against Isildur (`campaigns/ssh_brute_only.yaml`)
- [x] Run Log4Shell campaign against Isildur (`campaigns/log4shell_only.yaml`)
- [x] Run recon (SYN scan) campaign against Isildur (`campaigns/recon_only.yaml`)
- [x] Run combined multi-phase campaign (`campaigns/recon_ssh_log4shell.yaml`)
- [x] Collect logs from Isildur via SSH/SFTP (LogCollector)
- [x] Label collected logs with CampaignLabeler (time+IP matching)
- [x] Publish dataset to GitHub Releases and Zenodo (software DOI: 10.5281/zenodo.18810298)

## Bugs Fixed (2026-02-27)

- [x] Move pyyaml from attacks extra to core dependencies (StreamComposer import)
- [x] Fix BSD syslog timestamp year inference in log collector
- [x] Fix timezone mismatch — collector now auto-detects target UTC offset via `date +%z`
- [x] Fix timezone over-correction for web_access/web_error parsers (only adjust BSD syslog parsers)
- [x] Route Log4Shell campaigns through nginx (:80) instead of direct (:8080)
- [x] Use `sudo -n` for ausearch in campaign configs (prevent paramiko TTY hang)
- [x] Set channel timeout on paramiko stdout/stderr reads

## Phase 5b — New Attack Campaigns ✅

- [x] Set password for researcher account on Isildur for post-auth module
- [x] Run credential stuffing campaign: 361 events (197 malicious)
- [x] Run post-auth execution campaign: 591 events (237 malicious)
- [x] Run full kill chain campaign: 1,156 events (562 malicious)
- [x] Import benign logs from 3 servers into `data/benign.db` (1.45M events)
- [x] Scrub identifying hostnames/domains/emails from benign.db and campaigns.db
- [x] Fix composition config DB paths (relative to config parent dir: `../data/`)
- [x] Add 365-day realistic internet-facing server composition config
- [x] Re-compose all experiment streams with new attack types and scrubbed data

## Phase 9 — eBPF / v2 Data Collection ✅

- [x] Fix eBPF labeling bug — route kernel events through CampaignLabeler instead of hardcoded benign
- [x] Add `ebpf: {enabled: true, baseline_seconds: 30}` to all 7 campaign YAMLs
- [x] Update campaign YAMLs to write to `data/campaigns_v2.db`
- [x] Update all 4 composition configs to read from `benign_v2.db` and `campaigns_v2.db`
- [x] Document BCC install, sudoers, and V2 snapshot in `server/BUILD.md`
- [x] Create `scripts/collect_ebpf_baseline.py` for benign eBPF baseline collection
- [x] Install BCC on Isildur (manual .deb install — `bpfcc-tools`, `python3-bpfcc`, `linux-headers-5.10.0-38-amd64`)
- [x] Add sudoers rules for researcher (eBPF collector + pkill)
- [x] Fix eBPF collector BPF compilation for Debian 11 / kernel 5.10 (added kernel includes, `bpf_probe_read_kernel`)
- [x] Enrich eBPF events: PPID + parent_comm on process events, UID on network events
- [x] Fix orchestrator: Ed25519 key, sudo/nohup ordering, pkill path, SSH transport keepalive
- [x] Collect benign eBPF baseline (997 events → benign_v2.db, now 1,446,555 total events)
- [x] Add `scripts/insert_ebpf_baseline.py` for manual eBPF baseline insertion
- [x] Add `scripts/run_all_campaigns.sh` for running all 7 campaigns sequentially
- [x] Re-run all 7 campaigns with eBPF — 48,520 events (24,774 malicious, 23,746 benign) across 8 campaign IDs
  - ebpf_file: 35,722 | journal: 9,689 | ebpf_network: 1,292 | ebpf_process: 1,014 | auth_log: 357 | web_access: 350 | syslog: 96
  - Attack types: brute_force (12,992), credential_stuffing (5,722), execution (5,276), web_exploit (694), discovery (90)
- [x] Validate v2 labels — 5 PASS, 1 SKIP, 3 FAIL (all known/expected)
- [x] Fix label validator check 5 crash — `collect_numpy` returns list of dicts, not numpy array; rewrote to use ground truth dict fields
- [x] Re-compose experiment streams from v2 databases (7d: 26k, 30d: 510k, 90d: 475k, 365d: 1.64M events)

## Examples & Baselines ✅

- [x] Create `examples/random_agent.py` — random policy baseline (performance floor)
- [x] Create `examples/threshold_agent.py` — rule-based fail2ban-style heuristic agent
- [x] Create `examples/streaming_demo.py` — SecurityGymStream usage (batch, iter, gym modes)
- [x] Create `examples/benchmark.py` — runs all baselines and prints comparison table
- [x] Add baselines section to README with metrics table
- [x] Run benchmarks on v4 streams and fill in exact numbers in README (7d full + 30d 1M steps)
- [x] Add `scripts/gym_usage_demo.py` (2026-11-08): runnable walkthrough printing spaces, channels, per-step ground truth and reward; `--show-obs`, `--start-at`, `--policy heuristic`, `--synthetic`. README "Example Session Script" section.

## Phase 6 — Experiments (Ready)

v4 experiment streams validated with rlsecd. eBPF features cut is_malicious MAE by 60% (Exp 13: 30 seeds, 90d v4, Cohen's d=2.577 (figure under review; see `specs/README.md` OI-INDEX-4)).

- [x] Run rlsecd on v4 streams — Exp 8 (7d), Exp 12 (365d stability), Exp 13 (90d eBPF ablation, 63.2M events)
- [ ] Benchmark v1 (text) vs v2 (hybrid) env on exp_7d_brute_v4.db with rlsecd
- [ ] Wire SecurityGymStream into alberta-framework's `run_multi_head_learning_loop()`
- [ ] Run baseline experiment: LMS on event features (24-dim)
- [ ] Run IDBD and Autostep comparisons
- [ ] Compare feature representations (event vs. hashed vs. session)
- [ ] Evaluate wrapper combinations (Windowed, DecayingTrace)
- [ ] Kill chain experiment: measure cross-phase predictive relationships

## Phase 7 — Streaming Server (Future)

- [ ] Design network protocol for stream serving (gRPC vs WebSocket)
- [ ] Add authentication and rate limiting
- [ ] Support multiple concurrent consumers on a single composed stream

## PyPI Publication ✅

- [x] Add `src/security_gym/py.typed` marker (PEP 561)
- [x] Delete stale `dist/` (v0.1.0 artifacts)
- [x] Create `.github/workflows/publish.yml` (OIDC trusted publishing: build → TestPyPI → PyPI on `v*` tags)
- [x] Configure GitHub environments (`testpypi`, `pypi`) with trusted publishers
- [x] Test publish to TestPyPI (v0.3.0)
- [x] Publish v0.3.1 to PyPI — https://pypi.org/project/security-gym/
- [x] Add PyPI badge to README

## Bugs Fixed (2026-03-04)

- [x] Fix event_type lost during EventStore serialization — auth_log parser now stores `event_type` in `fields` dict (was the only parser missing it)
- [x] EventStore safety net — `insert_event()` and `bulk_insert()` inject `event_type` into parsed JSON if parser omitted it
- [x] Enrich PAM session open/close events — auth_log parser now caches PID→(src_ip, session_id) from auth events to fill in missing IP/session_id on session events (185 events in exp_365d_realistic.db affected)
- [x] Re-compose experiment streams to pick up event_type and session enrichment fixes (existing v2 DBs retain old parsed JSON)

## Phase 10 — Benign Data Rebuild (v3)

- [x] Create `scripts/build_benign.py` (renamed from `build_benign.py`) — generic build tool for any server log tarballs
- [x] Malicious traffic filtering (SSH brute force, scanner probes, SQLi/XSS/JNDI, exploit paths)
- [x] PII scrubbing — case-insensitive replacements, all sources mapped to campaign target (`isildur` / `192.168.2.201`), domains → `.internal` TLD
- [x] Update composition configs (`benign_v2.db` → `benign_v3.db`)
- [x] RFI attack filter (`auto_prepend_file`, `auto_append_file`, `allow_url_include`)
- [x] Temporal sort stage — re-orders events by timestamp after multi-server merge (eliminates temporal order violations)
- [x] Run build from 4 servers (can, dallas, isildur, sak): 7,915,858 events (4.96 GB), all checks PASS
- [x] Re-compose experiment streams from benign_v3.db + campaigns_v2.db (4 streams, all validated PASS)
- [x] Publish v3 dataset to Zenodo
- [x] Update README / CITATION.cff with new DOI

## Phase 9b — Redis CVE-2022-0543

- [x] Create `redis_lua_escape` attack module (3-stage: enum, exploit, post-exploit)
- [x] Implement RESP protocol helpers (raw TCP, no new deps)
- [x] Add 6 command profiles (system_info, user_enum, network_enum, redis_enum, persistence, full_recon)
- [x] Create `campaigns/redis_exploit_only.yaml` (standalone campaign)
- [x] Create `campaigns/redis_killchain.yaml` (recon → Redis → SSH pivot)
- [x] Add tests (registration, RESP encoding, profiles, dry-run, mocked execute, YAML loading)
- [x] Update `scripts/run_all_campaigns.sh` (7 → 9 campaigns)
- [x] Document Redis setup in `server/BUILD.md`
- [x] Install Redis on Isildur (apt install, bind 0.0.0.0, protected-mode no)
- [x] Create ISILDUR_READY_V3 snapshot on Frodo
- [x] Run `redis_exploit_only` and `redis_killchain` campaigns — campaigns_v2.db now 60,468 events (30,436 malicious)
- [x] Labels validated: 5 PASS, 1 SKIP, 3 FAIL (all pre-existing/expected)
- [x] Update campaign YAML interfaces from `en0` (macOS) to `enp3s0` (Hopper/Linux)
- [x] Re-compose experiment streams with Redis attack data — done in Phase 10 (Redis campaigns in campaigns_v2.db labeled as web_exploit/execution/discovery)

## Phase 9c — Multi-Server Benign eBPF Collection

24-hour collection complete on all 3 servers (2026-03-22). benign_v4.db built, experiment streams composed and validated.

- [x] `collect_ebpf_baseline.py` — standalone DB support (no `--source` required), `--ssh-port` param
- [x] `build_benign.py` — `MaliciousFilter` IP accumulation from filtered auth/web events
- [x] `build_benign.py` — eBPF network event filtering by malicious IP during carryover
- [x] `build_benign.py` — multiple `--ebpf-source` support (`action="append"`)
- [x] `build_benign.py` — `ebpf_events_filtered` in build report
- [x] Tests: 13 new (IP tracking, carryover filtering, multiple sources, fresh DB)
- [x] `server/BUILD.md` — Debian 13 eBPF setup documentation
- [x] Install BCC on 9600baud, hopper, frodo (Debian 13.4, `apt install bpfcc-tools python3-bpfcc linux-headers-$(uname -r)`)
- [x] Configure sudoers on each server (`/etc/sudoers.d/ebpf_collector`)
- [x] Smoke test collector on each server (deploy via scp, 10s run)
- [x] Run 24-hour collection on all 3 servers — 3,243,383 total eBPF events
  - frodo: 2,355,832 events (`data/ebpf_frodo.db`)
  - 9600baud: 785,473 events (`data/ebpf_9600baud.db`)
  - hopper: 102,078 events (`data/ebpf_hopper.db`)
- [x] Rename `build_benign_v3.py` → `build_benign.py` (version-agnostic), add `--base-db` mode
- [x] Build benign_v4.db: 11,159,241 events (7.9M logs + 3.24M eBPF), all checks PASS
- [x] Compose and validate all 4 v4 experiment streams (4.9M / 21.5M / 63.2M / 257.7M events)
- [x] Update CLAUDE.md data versions with new eBPF event counts
- [x] Publish v4 dataset to Zenodo (DOI: 10.5281/zenodo.19482383): benign_v4.db.zst, campaigns_v2.db.zst, 4 v4 experiment streams, DATASET_README.md

## Phase 13a — Structured eBPF Observation Channels

Convert eBPF text channels to fixed-width numeric arrays. See ROADMAP.md Phase 13 for full design.

Phase 13a implementation complete (see ROADMAP.md).

## Phase 13b — eBPF LSM Hooks

Add BPF LSM security decision signals. Requires kernel config on Isildur.

- [ ] SSH to Isildur: `cat /boot/config-$(uname -r) | grep BPF_LSM` — check if BPF LSM is compiled in
- [ ] If disabled: add `lsm=lockdown,yama,bpf` to GRUB cmdline, reboot, verify with `cat /sys/kernel/security/lsm`
- [ ] Create ISILDUR_READY_V4 snapshot on Frodo
- [ ] Add P0 LSM hooks to `server/ebpf_collector.py`: `bprm_check_security`, `file_open`, `socket_connect`
- [ ] Add `lsm_event_t` C struct and `BPF_LSM` program string
- [ ] Add `_on_lsm` callback and LSM event formatter (structured output, not text)
- [ ] Create `src/security_gym/parsers/ebpf_lsm.py` parser
- [ ] Add `ebpf_lsm` source type to EventStore
- [ ] Add `lsm_events` structured channel to v2 env
- [ ] Re-run campaigns with LSM collection → campaigns_v3.db
- [ ] Collect 24h benign LSM baseline
- [ ] Add P1 hooks: `ptrace_access_check`, `capable`
- [ ] Enforcement map prototype: `BPF_HASH(blocked_pids)` readable by LSM hooks, writable from userspace
- [ ] Tests: LSM obs space, hook enum, enforcement map

## Phase 13c — Agent-side string encoding (representation neutrality)

Hybrid mode currently pre-hashes string fields (command, IP, path) into the observation via MurmurHash3 in `src/security_gym/envs/ebpf_encoding.py` (`hash_string`, type-keyed seeds). On a real server, string→number encoding is an agent-side perception choice, not something the host does; pre-hashing is lossy and irreversible, so a Hybrid-mode agent cannot try alternative encodings (learned embeddings, char-level, n-grams). Flagged by self-review during the RLC submission (2026-05-29) and noted as a limitation in the RLC paper (§3.1, §7.3 "Text vs. Hybrid encoding").

- [ ] Add a raw-structured observation mode that emits string fields as raw tokens/IDs (or short byte sequences) instead of hashes, leaving encoding to the agent
- [ ] Keep the current Hybrid (pre-hashed) mode as a clearly-documented convenience option
- [ ] Offer the MurmurHash3 hashing as an optional agent-side wrapper (the `features/hasher.py` utility already exists); env emits raw, agent opts in
- [ ] Re-run baselines under raw-structured mode to confirm parity with the pre-hashed convenience path

## Configurable Per-Action Rewards

The 12-cell action reward matrix is hardcoded as two module-level dicts, `_ATTACK_REWARDS` and `_BENIGN_REWARDS` (`src/security_gym/envs/log_stream_env.py:56-72`), read directly by `_compute_reward` (`:416-418`) with no config indirection. The `reward_config` constructor dict (`:167-171`, threaded through the hybrid env at `envs/log_stream_env_hybrid.py:82,94`) exposes only four keys: `include_risk_reward`, `risk_weight`, `benign_drop_penalty`, `malicious_drop_reward`. Consequently the cost asymmetry that drives every policy result (block-benign -1.0 against block-attacker +1.0, isolate-benign -2.0) cannot be varied without editing the package, so sensitivity of the baseline ordering to the reward specification cannot be measured. The two workarounds are both unsatisfactory: mutating the module dicts is process-global and leaves no record in any per-run config, and a `RewardWrapper` can only reconstruct the action term exactly under the default `block_visibility="drop"`, since `_build_info` (`:453-472`) does not expose `_current_denied`.

- [ ] Accept `attack_rewards` and `benign_rewards` overlays in `reward_config`; merge over the module dicts in `__init__` (`{**_ATTACK_REWARDS, **cfg.get("attack_rewards", {})}`) and read from instance attributes in `_compute_reward`. Module dicts remain the defaults, so unconfigured behaviour stays byte-for-byte identical
- [ ] Validate overlay keys against the six action constants; reject unknown keys rather than silently ignoring them (the current `.get(action, 0.0)` fallback would mask a typo as a zero reward)
- [ ] Tests: default parity (unconfigured env matches current rewards exactly), partial overlay (one cell changed, others inherited), rejection of unknown keys, hybrid env inheritance
- [ ] Decide whether `_RISK_MAP` (`:45-52`, the attack_stage → `true_risk` mapping) is included in the same mechanism; it is also hardcoded, but is entangled with the dormant risk-reward term below
- [ ] Record the resolved reward matrix in run metadata so published results state their reward specification rather than implying the package default

## Defense-State Observability — In-Env Representation vs. Agent-Side Query (2026-08-15, RESOLVED IN PART 2026-08-19)

Open design decision: should the effects of the agent's own actions be represented in the observation, or should the agent be required to obtain them itself the way an operator would, for example by issuing command-line queries (`iptables -L`, `fail2ban-client status`, `nft list ruleset`)?

**Resolution (2026-08-19):** the first option was taken as the minimum, via the opt-in `defense_state` channel described under "State Space — Defense-State Observability" above. The query-based option is not foreclosed and remains the richer alternative; the open items now live in that section. The analysis below is retained because it is the reasoning the decision rests on.

Behaviour before that change: the defense state was entirely outside the observation. `blocked_ips`, `throttled_ips`, `is_isolated`, and `events_dropped` are returned only in the `info` dict (`src/security_gym/envs/log_stream_env.py:453-471`); the observation space is six event channels plus `system_stats` in text mode (`:177-188`) and three text plus three structured eBPF channels plus `system_stats` in hybrid mode (`envs/log_stream_env_hybrid.py:105-122`). An agent therefore has no observable record of what it has already blocked or throttled and must maintain that state internally. Reading it from `info` is available but questionable under temporal uniformity, since the same dict also carries `ground_truth` (`is_malicious`, `attack_type`, `attack_stage`, `campaign_id`, `true_risk`), so an `info`-reading policy sits adjacent to the label channel.

The only existing partial answer is `block_visibility="deny_log"` (v0.5.0), which surfaces a blocked IP's events as ground-truth-blind `"[FIREWALL DENY] "` lines. That is indirect and incomplete: it reveals a block only when the blocked IP happens to emit another event, covers neither throttle nor isolation, and appears only in the text channels (the structured eBPF channels carry no deny marker).

Options:

- Represent it. Add a defense-state component to the observation (a text channel resembling firewall/fail2ban status output, or a fixed-width numeric encoding such as blocklist size, throttle-list size, isolation flag, and time since last state change). Cheap, differentiable, and makes the block/unblock loop directly learnable, but it hands the agent a curated summary no real host offers for free.
- Make the agent query it. Extend the action space with introspection actions whose results appear in a command-output channel on the following step. Faithful to the operator setting and consistent with the "ordinary experience" principle, at the cost of a larger action space, a delayed-observation credit-assignment problem, and a synthetic command-output surface that the replay corpus contains no ground truth for.
- Neither. Keep the state hidden and treat internal tracking of one's own actions as part of the problem. Defensible under partial observability, but it makes `unblock` and de-escalation hard to learn and leaves `info` as the only escape hatch.

- [ ] Decide among the three options; record the rationale in ROADMAP.md, since it changes either the observation space or the action space and therefore the published env contract
- [ ] If querying is chosen, decide whether the query is a distinct action index or a modifier on the existing `Discrete(6)`, and whether responses are synthesized by the env or replayed from collected host state
- [ ] If representation is chosen, decide text against numeric encoding, and whether hybrid mode mirrors the text form or receives a structured equivalent (the `deny_log` asymmetry above is the precedent to avoid repeating)
- [ ] Either way, state explicitly in the docs whether `info` is intended for agent consumption or for evaluation only; it currently mixes defense state with ground-truth labels
- [ ] Related: `system_stats` is documented as `[load_avg, mem_used_frac, disk_used_frac]` but is the hardcoded constant `[0.5, 0.3, 0.2]` on every non-terminal step (`envs/log_stream_env.py:363`, `envs/log_stream_env_hybrid.py:219`, `adapters/scan_stream.py:219`), so it carries no information. A query-based design would give it a real source; a representation-based design should either populate or remove it

## Open Questions

- [ ] Revisit the `true_risk` score (the GVF-like auxiliary risk target, `_RISK_MAP`/`_ground_truth_risk` → risk-score MSE reward term). `include_risk_reward` now defaults to `False` (commit 8725f22), so the risk-prediction head is effectively dormant. Decide whether `true_risk` should be removed entirely (ground-truth field, `Box(1)` risk_score action component, `risk_reward` term, and the label-validator range check) or retained as an opt-in auxiliary task. Touch points: `envs/log_stream_env.py`, `envs/log_stream_env_hybrid.py`, `adapters/scan_stream.py`, `scripts/validate_labels.py`, and tests in `tests/test_env.py` / `tests/test_scan_stream.py`.

## Campaign Corpus Documentation (2026-08-09)

Audit of `campaigns_v2.db` prompted by the question of why only half its events are labeled malicious. The answer (campaign collection captures the whole host inside the window; the labeler marks only time-plus-IP matches) was undocumented, as were several corpus properties a reader would reasonably assume otherwise.

- [x] README: added "Campaign Configurations" section enumerating all 9 configs with phase sequences; corrected "Two kill chain campaigns" to three (`recon_ssh_log4shell` was omitted); stated the 60,468 / 30,436 split and that the remainder is host background, not a benign baseline.
- [x] DATASET_README: added a "Campaigns" section with the per-campaign table (10 runs, 9 configs, aborted `recon_only` run flagged), a "Label composition" subsection explaining the benign half, and a "Known limitations" list (75-minute total capture, deterministic exploit outcomes, timer-driven phase progression, the TA0043 mislabel, the two eBPF network collector defects).
- [x] CLAUDE.md: added a "Campaign Corpus Characteristics" entry with the same facts.
- [ ] Decide the ATT&CK tactic correction. `full_killchain.yaml` and `redis_killchain.yaml` tag the recon phase `TA0043` (Reconnaissance); `recon_only` and `recon_ssh_log4shell` tag the identical T1046 SYN scan `TA0007` (Discovery). T1046 (Network Service Discovery) is a Discovery technique, so the two kill-chain configs are wrong and the README table is right. Fixing the YAML is one line each, but it desynchronizes the configs from the `mitre_tactics` values already written into `campaigns_v2.db` and shipped in the v4.1 deposit, so it carries the same re-collect-or-document choice as the collector defects (Phase 14 items 4 and 5). Options: fix YAML and document the DB discrepancy, fix both via a migration on the DB, or defer until a re-collection.
- [ ] Fold the new DATASET_README limitations into the next dataset version. The file ships inside the Zenodo deposit, so the current 4.1 record (DOI 10.5281/zenodo.21763493) still lacks them; pair this with the known BibTeX self-citation flaw already logged under "V4 Published-Archive Remediation".
- [ ] Mirror the campaign documentation into `data/HF_DATASET_CARD.md` and upload, so the hub card does not drift from the repo again.

## Housekeeping

- [x] Add campaign YAML files for Log4Shell and recon-only scenarios
- [x] Comprehensive README with quick start, feature docs, dataset download
- [x] `security-gym` CLI for dataset download from GitHub Releases
- [x] Zenodo DOI badge and archive
- [x] Code quality pass — ruff auto-fixes (unused imports, f-string), mypy type annotations (scan_stream buffers, collect_numpy return type, float cast in reward), all zero errors
- [x] Update default `db_path` fallback in `attacks/config.py` from `campaigns.db` to `campaigns_v2.db`
- [x] Document dataset schema and labeling methodology (DATASET_README.md)
- [x] Docs sync (2026-04-22): route all generic dataset links to the dataset concept DOI (README.md badges + Zenodo links, CLAUDE.md, DATASET_README.md citation); keep version-specific DOIs (v3, and v4 19482383) for reproducibility citations
- [x] Sync paper §5.2 event counts (2026-04-22): updated `research-assistant/mypapers/security-gym/drafts/v3.md` to match authoritative DB counts in DATASET_README.md (7d 4,891,541 / 25,980; 30d 21,511,208 / 609,520; 90d 63,212,997 / 549,787; 365d 257,654,256 / 1,857,178). DATASET_README confirmed canonical via direct sqlite COUNT on shipped v4 DBs.
