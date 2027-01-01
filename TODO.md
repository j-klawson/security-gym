# TODO

Open action items for security-gym. Completed items are not kept here: the history is in ROADMAP.md ("Completed Phases", "Incidents and Corrections") and CHANGELOG.md, and the checklists as they stood before the 2027-01-01 condensation are in this file at commit `1439cba`. Verdicts on decisions D1 to D20 are the author's and are recorded only in `specs/decisions/README.md`. Items cite requirement IDs from `specs/` where one exists; prefer them to line citations, which drift.

## Data Privacy Incident and Cleaned Release v4.2 (2027-01-01, BLOCKS ANY DATA RELEASE)

Every published dataset version contained personal data and was withdrawn from public access on 2027-01-01. The state of the published copies and the working rules are in AGENTS.md "Data Privacy Incident"; the narrative is in ROADMAP.md; counts by class are in `data/provenance/PRIVACY_AUDIT_20261229.md`. The repository-side corrections (published claims, `security-gym download`, sdist allowlist, scrub mapping, history rewrite, PyPI cleanup, release 0.6.3) are complete.

Published copies:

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

- [ ] Collector to CORPUS-R-024: `accept4` peer address via an entry/exit probe pair (stash `upeer_sockaddr` at `sys_enter_accept4` in a `BPF_HASH` keyed on `pid_tgid`, read it at `sys_exit_accept4`, emit `src=` on the accept line; defect 5), `sched_process_fork`, thread ID, process start time, cgroup ID, host identity, `uid` on file events; matching `parsers/ebpf.py` changes, including `src_ip` from the accept address
- [ ] Separability check (CORPUS-R-130 item 2), implemented first against the legacy streams (CORPUS-R-132), where it is expected to fail on the known leaks; binary `is_malicious` classes until D20 fixes the class set
- [ ] D20 fact-finding items 1 to 3 (service process models; the process and parent join on `campaigns_v2.db`, audit open item H3.1; `CONFIG_AUDIT` and `task->sessionid` on Isildur's kernel, which also answers OI-CORPUS-3), so the D20 verdict is made against measured class sizes
- [ ] Recorder and harness registration skeleton (CORPUS-R-020 to 023, 030, 031, 040, 041); marks keyed on an opaque registration identifier so the code holds under either D13 option
- [ ] Shakedown captures on Isildur (non-release). Redeploying the corrected collector and bumping the ISILDUR_READY snapshot need the author's go-ahead. The three baseline hosts are no longer collected from: D3 retired the three-host merge

Author review track, in order of what gates collection:

- [ ] OI-INDEX-1 and OI-INDEX-2 (purpose statement; principles P1 to P6). P1 and P5 define the separability check's classes
- [ ] D20, D13, and the D3 workload sub-item ((a), (c), or (a) with (c)). D20 must precede the first recording; the workload sub-item blocks the start of benign collection
- [ ] D15, with D13. The register lists it before the campaign plan; it affects how many runs per technique are recorded, not how capture works
- [ ] Remaining SPEC-ENV and SPEC-BENCH decisions (D4 to D10, D14, D16, D17, D11 `report` sub-item). None changes what is captured: recordings are immutable and consumed by digest (CORPUS-R-101, CORPUS-R-110), so these never force a re-recording. D4 is the exception on the capture side: the load series must be recorded from the start whatever D4 decides about the observation channel

## Capture Redesign: Standing Target and Generator Host (direction of 2026-12-29, not a register verdict)

The author's direction: Isildur runs for months on the internal network as a standing server with realistic services, a second machine generates all benign and attack traffic against it, and a collector on Isildur records the real logs, kernel telemetry, and system load. Benign and attack patterns stay modifiable, new attacks are scripted and captured as real-world attacks evolve, and each joins a later release. The capture therefore records as much as possible from the start. No telemetry is synthesized. Rationale in ROADMAP.md Phase 14; the gate in the section above still applies.

Requirements stated by the author (2026-12-29):

- [ ] The gym-to-daemon contract (AGENTS.md): what the agent receives looks exactly like real server logs and real kernel telemetry, and the target is not tailored to any deployment host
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

Points from an external review of this plan (assessed 2026-12-29, added 2027-01-01; proposed work, no verdicts). Event loss, chunked shipping, attribution across shared services, attack cleanup, and the leak test should be settled before the standing capture starts:

- [ ] Record kernel event loss. `server/ebpf_collector.py:366-378` opens its five perf buffers at the default size with no loss callback, and the wrapper sends the collector's console output to `/dev/null` (`attacks/collection/ebpf_collector.py:262-266`), so loss in past recordings was never recorded. Add a loss callback, per-probe loss counts in each recording's manifest, and larger buffers (or `BPF_RINGBUF`, which kernel 5.10 supports)
- [ ] Ship telemetry off the VM in hourly or daily chunks, each closed with a SHA-256 digest, so that a failure costs at most one chunk. Extends the recorder item above and the sealed recording of SPEC-CORPUS. Estimate for 90 days, extrapolated from two of the 24-hour baselines: 71 to 212 million kernel events, 39 to 117 GB uncompressed (552 bytes per event in `benign_v4.db`)
- [ ] Attribution across shared services. CORPUS-R-041 clears a mark only at process exit, so a pooled worker that serves one marked request stays marked. PHP and the database see nginx as their peer and not the generator, so the mark is lost at each hop. Complete the D20 fact-finding before building a mechanism
- [ ] Cut a 30-day native stream first, then 90 days and longer from the same capture. Depends on the native-capture decision above
- [ ] Attack cleanup must not become a label. Clean up without a reboot, and run the same maintenance actions at ordinary times as well
- [ ] Leak test on the shakedown data: train a classifier restricted to features that should carry no signal (time, address, port, pid, load), and treat performance above chance as a leak. On raw text the test could never pass, because attack content is legitimately informative. Complements CORPUS-R-130 item 2, which tests perfect separation by presence alone
- [ ] Run Exp 13 on shakedown data as a pipeline test only; report no result from it
- [ ] Decision for the author: Debian versions of the targets. Suggested: Debian 11 for the first host (Isildur, as in CORPUS-R-010) and a current Debian with containers for the second

## State Space: Defense-State Observability (2026-08-19, BLOCKS PUBLICATION)

Raised at the RLC 2026 Continual RL workshop (Montreal, 2026-08-15): the observation carried the host's telemetry and nothing about the agent's own control state, which was reachable only through `info`, beside the ground-truth labels. Addressed by the `defense_state` channel (2026-08-19; on by default since 0.6.0), which took the first of three options considered on 2026-08-15. The options: represent the state in the observation (cheap, and makes the block and unblock loop learnable, but a curated summary that no host offers for free); make the agent query it through introspection actions whose command output arrives on the following step (faithful to the operator setting, at the cost of a larger action space, a delayed-observation credit-assignment problem, and a synthetic command-output surface for which the replay corpus holds no ground truth); or keep it hidden (defensible under partial observability, but de-escalation is hard to learn and `info` remains the only route). Open:

- [ ] D7: decide what else belongs in the state. Candidates the current six fields omit: per-IP time remaining under `block_ttl`, a count of controls applied and reverted so far (the agent's own action history), and whether the current source has been blocked before (repeat-offender signal). Each addition widens the published observation contract, so settle the set before the benchmark run
- [ ] D7: the hybrid encoding drops the address list, since it has no fixed-width form. Decide whether that asymmetry is acceptable (the two membership flags carry the decision-relevant part) or whether hybrid needs a hashed blocklist-membership feature over recent addresses
- [ ] Revisit the query-based alternative as future work. If it is pursued, decide whether the query is a distinct action index or a modifier on `Discrete(6)`, and whether responses are synthesized by the environment or replayed from collected host state
- [ ] D8: state in the docs whether `info` is intended for agent consumption or evaluation only. With defense state in the observation, `info` can be declared evaluation-only, which removes the escape hatch that sat next to the labels
- [ ] D4: `system_stats` is documented as `[load_avg, mem_used_frac, disk_used_frac]` but is the hardcoded constant `[0.5, 0.3, 0.2]` on every non-terminal step (`envs/log_stream_env.py:363`, `envs/log_stream_env_hybrid.py:219`, `adapters/scan_stream.py:219`), so it is the one observation channel carrying no information. Populate it from the recorder or remove it before the observation space is frozen; see "Host Health"

## Control Benchmark: Protocol, Metrics, and Learning Baselines (2026-08-19, BLOCKS PUBLICATION)

Raised at the RLC 2026 Continual RL workshop (Montreal, 2026-08-15) together with the state space above. The README baselines table reports precision, recall, and F1 for per-event malicious classification plus mean reward, which measures detection rather than control; the `rlsecd` row reports F1 0.979 with no mean reward at all. No learning agent has yet been scored on the control objective, and no evaluation protocol is pinned anywhere in the repository, so a third party cannot reproduce a comparable number.

- [ ] Define control metrics and implement them in the env or an evaluation wrapper. Candidates: containment (fraction of a campaign's events after the first effective block that are actually suppressed), time to containment (events and stream-seconds from campaign start to effective block), collateral (benign events dropped, already tracked as `events_dropped` but not attributed to benign against malicious), recovery (steps from a false block to the corresponding unblock, meaningful only once unblock is reachable), isolation usage, and drift in each across the 90-day and 365-day streams
- [ ] Pin the evaluation protocol in-repo as a config plus a runner script, not as prose: which streams, step budget per stream, seed count, warm-up handling, and which statistics are reported (mean, standard deviation, and effect size where two conditions are compared). This is what makes "benchmark" an accurate word for the package
- [ ] Add at least one learning control baseline evaluated under that protocol. The current `examples/` set is a random policy, two rule-based heuristics, and a pass-only floor; `rlsecd` supplies prediction heads rather than a control policy. A streaming SARSA or equivalent over the same observation would establish whether the control problem is learnable at all
- [ ] Report the heuristic agents under the control metrics as well, so the comparison is like for like. The existing threshold and keyword numbers were produced under detection metrics and will not transfer
- [ ] Dependency: "Configurable Per-Action Rewards" (D9, below) is a prerequisite. Without reward-matrix overlays, the sensitivity of any baseline ordering to the reward specification cannot be measured, and a control benchmark whose ordering is an artifact of twelve hardcoded constants will not survive review
- [ ] State explicitly which observation mode, block-recovery configuration, and reward specification each published number was produced under. Results reported before these decisions settle will need regeneration

### Evaluation Guardrails (Arp et al. 2022; `specs/SPEC-BENCH.md` Section 9, added 2026-12-06)

- [ ] BENCH-R-070: report every result per source (each log and kernel channel) beside the pooled figure
- [ ] BENCH-R-071: add MCC and false positives against the negative base rate to `examples/benchmark.py` and the planned analyzer, and state the stream base rate (and any subset's) with every detection figure
- [ ] BENCH-R-072: implement a same-basis non-learning rule (Tukey boxplot or fixed threshold over per-window event counts) and report it beside every learned result (reviewer item C9)
- [ ] BENCH-R-073 is not met (conformance note, checked 2026-12-06, not fixed): rlsecd's default threshold 0.55 was calibrated in-sample on the 7d and 30d streams it scores; Exp 14 calibrates on a prefix of the scored stream and also reports suffix metrics at the in-sample 0.55; the heuristics' constants have no recorded provenance; `EMANormalizer` includes the current event's features. Decide OI-BENCH-6 (prefix calibration acceptable or separate stream; standing of 0.55 results), then fix in rlsecd
- [ ] BENCH-R-074: add the trace-driven, non-adaptive threat-model statement to README.md and every results report

## Action Space: Control Semantics (2026-08-19, BLOCKS PUBLICATION)

Found during the 2026-08-19 audit of the environment against the workshop feedback, not raised at the workshop itself. The state-space and control-benchmark sections above carry the workshop's own points; this section records what the audit turned up while checking them. It is nonetheless a publication blocker, since it decides what the control metrics can measure.

The core problem is that the discrete action is graded but frequently inert. `_apply_action` (`src/security_gym/envs/log_stream_env.py:433-451`) binds every stateful action to `self._current_row["src_ip"]`, so throttle, block, and unblock are silent no-ops whenever the current event carries no source IP, while `_compute_reward` (`:390-431`) grades the action from ground truth alone and never checks whether the action changed the defense state. Measured on the shipped streams: 93.50% of `exp_30d_heavy_v4` events (20,112,710 of 21,511,208) and 95.40% of `exp_7d_brute_v4` events have NULL `src_ip`. Within the 30-day stream, 11.88% of malicious events (72,409 of 609,520) pay block's +1.0 with no containment whatsoever, and 95.88% of benign events (20,040,301 of 20,901,688) pay block's -1.0 for dropping nothing. On roughly nine steps in ten the environment is therefore a per-event classifier with a reward table attached, not a control problem, which is consistent with the detection-shaped baselines table in README.md.

Addressed in 0.6.0 (2026-08-28; CHANGELOG 0.6.0): the action carries `target: Discrete(N+1)`, where 0 keeps the current-event binding and 1..N name a slot in an observable slate of addresses; an address-taking action that changed no state scores 0.0 (the reward-effect rule); and `unblock` is reachable under the default `"drop"` visibility because controlled addresses are pinned in the slate. The default `target_slate_size=64` was sized from the corpus: 200 to 400 distinct addresses are live per 5,000-addressed-event window, and the 7d and 30d streams hold 3,475 and 11,439 distinct addresses, so the full address space cannot be put on a slate. The items below are what the 2026-11-08 verification found still wrong, and what remains open.

- [ ] Reward alignment (off-by-one), confirmed 2026-11-08. Suspected in an agent-conducted review (an AI agent prompted in an RL-researcher role, 2026-11-07) and verified by reading and by test. `step()` (`src/security_gym/envs/log_stream_env.py:904-951`, duplicated in `envs/log_stream_env_hybrid.py:339-387`) applies the action to the event the agent was shown (event t), calls `_advance()`, and then passes the ground truth of the next visible event (t+1) to `_compute_reward`, so the action term and the risk term are graded on t+1's label rather than on the label of the event the action was chosen for. Four consequences, each pinned by a strict-xfail test in `tests/test_reward_alignment.py` (10 cases, both envs): (a) at every label boundary the action is graded on the opposite class (alert on the last benign event before an attack earns +0.5, not -0.3); (b) under the default `"drop"` visibility, an effective target-0 block of address X suppresses X's later events, so the block is graded on the next event not from X, which is frequently benign; (c) `_observe_address(t+1)` updates `_addr_label` before grading, so an explicitly targeted action can be graded on a label the agent had not yet been shown, contradicting the causality claim in `_action_reward`'s docstring; (d) the final action before truncation is graded against a synthetic benign label. The `_current_denied` suppression is also evaluated on t+1, so under `"deny_log"` a live action on event t is zeroed whenever t+1 is a denied line. Measured by census over the full streams (exact counts, no sampling). Under an all-pass policy, the shift changes the grading class on 1,458 of 4,891,541 steps in `exp_7d_brute_v4` (729 of 25,980 malicious steps, 2.81%, graded benign) and on 38,195 of 21,511,208 steps in `exp_30d_heavy_v4` (19,097 of 609,520 malicious steps, 3.13%). Effect (b) is the material one: taking the first event of each maximal run of consecutive same-address events as where a first block lands, the block of an attacker is graded benign in 669 of 1,223 attacker runs (54.7%) in the 7-day stream and in 13,643 of 29,583 (46.1%) in the 30-day stream; per addressed malicious event the rates are 47.7% (12,055 of 25,284) and 50.0% (268,415 of 537,111). The expected immediate action term for blocking an attacker on first sight is therefore approximately zero (-0.094 and +0.078 per run, against the nominal +1.0), and the block-attacker incentive survives only through the consequence term. Every reward-based number produced since the 0.6.0 baselines regeneration, and before it, carries this alignment. The adapter (`adapters/scan_stream.py`) pairs each observation with its own row's ground truth and is unaffected, so supervised (prediction-head) results, including the log-only session F1, do not depend on it. Fix (not yet applied, because it changes every reward number and the regenerated baselines): capture the ground truth and `_current_denied` of the event on screen before `_advance()`, grade the action and risk terms against it, keep the consequence term as accrued during the advance, and have `_observe_address` record labels only after grading; then remove the xfail markers. Sequence with the reward-matrix decision (spec D9) and regenerate baselines once
- [ ] Repeated controls are paid in full, confirmed 2026-11-08 (found by verifying the draft specification against the code; `specs/SPEC-ENV.md` ENV-R-130). `_apply_action` (`envs/log_stream_env.py:682-696`) sets `_target_effective = True` for throttle and block whether or not the address was already controlled; only `unblock` is genuinely gated. Because a controlled address is pinned in the slate and an explicit target is graded on the address's last observed label (which freezes at malicious once drop visibility hides the host), a policy that names a blocked attacker's slot on every step collects +1.0 per step indefinitely, including on benign steps and after truncation (reproduced on the `tmp_db` fixture). This contradicts the 0.6.0 rule that an action which changed no state scores 0.0. Pinned by `test_repeat_block_of_controlled_address_is_not_paid` (strict xfail). Fix with the alignment fix above: effective only on an actual state change (a block restamp under `block_ttl` needs its own decision, since it extends the ban)
- [ ] The default observation renders a per-event label proxy, confirmed 2026-11-08 (spec verification). `target_slate` and `defense_state` are on by default since 0.6.0 (`DEFAULT_TARGET_SLATE_SIZE = 64`, `DEFAULT_DEFENSE_STATE_OBS = True`, `envs/log_stream_env.py:74-75`), and both text renderings print the current event's `src_ip` on every step (`current_src`, `:602-603` and `:760-769`). On kernel events an address exists only where the composer stamped the attacker IP (Phase 14 defect 6: 100% of addressed `ebpf_file` and `ebpf_process` events in `exp_30d_heavy_v4` are malicious), so in text mode "current_src is not none on a kernel event" is a perfect label. Defect 6's note that the address is "not rendered in those channels directly" is therefore false for the default configuration. The hybrid `Box` encodings carry membership flags but not the address and are not affected by this route. Resolved structurally by the symmetric session fix (spec D1); until then, kernel-channel results in text mode with the default observation are not clean.
- [ ] D5: `isolate` is absorbing. It sets `_is_isolated = True` (`:451`) and nothing clears it except `reset()`; `unblock` only discards from the IP sets. On a continuing stream with no episode boundary, a single isolate permanently ends network observability. Either add a de-isolation path (a dedicated action, a TTL analogous to `block_ttl`, or `unblock` clearing isolation when the event has no IP) or document isolation as terminal and justify it
- [ ] D6: resolve the dormant continuous component. `include_risk_reward` defaults to `False` (commit 8725f22), so the `Box(1)` risk score half of the Dict action, the GVF-like auxiliary target (`_RISK_MAP`, `_ground_truth_risk`), carries no reward signal. Restore it in the published configuration, remove it entirely (ground-truth field, action component, `risk_reward` term, and the label-validator range check), or document it as an opt-in auxiliary task. Touch points: `envs/log_stream_env.py`, `envs/log_stream_env_hybrid.py`, `adapters/scan_stream.py`, `scripts/validate_labels.py`, and the tests in `tests/test_env.py` and `tests/test_scan_stream.py`
- [ ] Slate saturation is unbounded by design: controlled addresses are never evicted, so an agent that blocks `target_slate_size` distinct hosts fills the slate and new addresses become reachable only through target 0. A cap was considered and rejected, since evicting a pinned address would make it unreleasable and reintroduce the defect this fixes. Revisit if a policy is observed to saturate
- [ ] D11 sub-item: sequence Phase 11 (`report` / SOC escalation, ROADMAP.md) against this work. It expands `Discrete(6)` to `Discrete(7)`, so it should land before the action space is frozen for publication or be explicitly deferred to future work

## Configurable Per-Action Rewards (D9)

The 12-cell action reward matrix is hardcoded as two module-level dicts, `_ATTACK_REWARDS` and `_BENIGN_REWARDS` (`src/security_gym/envs/log_stream_env.py:56-72`), read directly by `_compute_reward` (`:416-418`) with no config indirection. The `reward_config` constructor dict (`:167-171`, threaded through the hybrid env at `envs/log_stream_env_hybrid.py:82,94`) exposes only four keys: `include_risk_reward`, `risk_weight`, `benign_drop_penalty`, `malicious_drop_reward`. Consequently the cost asymmetry that drives every policy result (block-benign -1.0 against block-attacker +1.0, isolate-benign -2.0) cannot be varied without editing the package, so sensitivity of the baseline ordering to the reward specification cannot be measured. The two workarounds are both unsatisfactory: mutating the module dicts is process-global and leaves no record in any per-run config, and a `RewardWrapper` can only reconstruct the action term exactly under the default `block_visibility="drop"`, since `_build_info` (`:453-472`) does not expose `_current_denied`.

- [ ] Accept `attack_rewards` and `benign_rewards` overlays in `reward_config`; merge over the module dicts in `__init__` (`{**_ATTACK_REWARDS, **cfg.get("attack_rewards", {})}`) and read from instance attributes in `_compute_reward`. Module dicts remain the defaults, so unconfigured behaviour stays byte-for-byte identical
- [ ] Validate overlay keys against the six action constants; reject unknown keys rather than silently ignoring them (the current `.get(action, 0.0)` fallback would mask a typo as a zero reward)
- [ ] Tests: default parity (unconfigured env matches current rewards exactly), partial overlay (one cell changed, others inherited), rejection of unknown keys, hybrid env inheritance
- [ ] Decide whether `_RISK_MAP` (`:45-52`, the attack_stage → `true_risk` mapping) is included in the same mechanism; it is also hardcoded, but is entangled with the dormant risk-reward term (D6, above)
- [ ] Record the resolved reward matrix in run metadata so published results state their reward specification rather than implying the package default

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

## Host Health: Utilization Channel, Service-Health Signal, Fault Scenarios (2026-12-13, CANDIDATE)

Direction raised by the author on 2026-12-13: the agent sees a host's telemetry and nothing about the condition of the host or the service impact of its own actions, so a false-positive block costs it only a label-indexed penalty (ENV-R-160, ENV-R-170). Three additions are under consideration: a real host-utilization series in `system_stats`, an observable service-health signal that carries the availability cost of an action, and injected fault scenarios. **None is decided.** Every item below waits on a register verdict, which is the author's, and the recorded freeze (`specs/decisions/README.md`) stands: nothing here is built before the verdicts it names. The items are listed now because the Isildur re-collection (D3) happens once, and a capture made without them forecloses all three until another re-collection.

Register verdicts this direction needs:

- [ ] **D4** (`system_stats`): the direction requires option (a), populate from the recorder, against the recorded recommendation to remove. Rule before the observation space is frozen (SPEC-ENV 5). Resolves the `system_stats` item under "State Space" above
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

## Log-Channel Text Leakage: SPEC-CORPUS Defect 9 (2026-11-19)

Reported by a course project trained on `exp_30d_heavy_v4` and reproduced exactly. The composer re-times the `timestamp` column but never the time inside `raw_line`, so in-line date tokens, the attackers' address prefix, and the absence of failed logins from the benign `auth_log` each separate the classes. Counts are in `data/provenance/TEXT_CUE_AUDIT_20261119.md` and `specs/SPEC-CORPUS.md` Section 15 (defect 9). This contradicts the earlier claim that log-only results are unaffected by the corpus defects.

- [ ] Extend the separability gate (CORPUS-R-130) from presence to token content: per source and class, tabulate in-line year, month, and timezone offset and address prefixes, and fail on any value present in one class only. Requires a spec edit to R-130; implement against the legacy streams first, where it must fail on these cues (R-132)
- [ ] Test whether recorded log-only results depend on these cues: rerun the keyword baseline and rlsecd (session F1 0.979) on text with in-line timestamps removed and addresses and numbers replaced by placeholders, and report the difference. The failed-login cue survives normalization, so a null difference does not clear the result
- [ ] Qualify the "log-only results are unaffected" statements (AGENTS.md Known eBPF Data Validity Issues, `data/DATASET_README.md`, `data/HF_DATASET_CARD.md`) once the rerun above settles what defect 9 changes
- [ ] Add defect 9 to the v4.1 erratum list in CORPUS-R-142 (currently defects 4, 5, 7 and the address and journal asymmetries) and to the known-limitations sections of `data/DATASET_README.md` and the HF card
- [ ] Composer: rewrite the in-line time of every log line from the re-timed `timestamp` column, so that each composed stream reads in chronological order as the logs of one real server would (independently reported by the ECE 5831 term project leakage audit, 2026-12). Cover the BSD syslog header (`auth_log`, `syslog`), Common Log Format (`web_access`), Apache/nginx error (`web_error`), and RFC 3339 (`journal`, RFC 3339 syslog) formats; render all of them in one host timezone, so the `-0500`/`+0000` offset split disappears, and emit a year only where the source format carries one. Acceptance: for every log line in a recomposed stream the parsed in-line time equals the column time to the format's resolution, in-line times are non-decreasing within each source, and no in-line month, year, or offset value occurs in one class only (the CORPUS-R-130 token-content gate above). Add the equality check to `scripts/validate_labels.py`. Applies to any recomposition (D12 sub-item); until one ships, correct `specs/SPEC-ENV.md` Section 4, whose column table says `timestamp` reaches the agent through line text, which is false as built
- [ ] Corrected capture (D3): the benign workload must produce ordinary failed logins and attacker and benign clients must not be separable by address prefix. Note the tension with CORPUS-R-002 (target never exposed to the internet): benign failed logins must come from workload drivers, not real scanner background
- [ ] Residual cues after masking (ECE 5831 term project, reproduced 2026-12-08 on all four streams; audit note Section 9). (a) Benign `syslog` in the 30d and 90d streams is 325 lines of a Debian installer log (`debootstrap`, `in-target`, `grub-installer`), whose format has no hostname field, so `isildur` appears in 256/256 attack lines and 0/325 benign ones; the benign syslog channel holds no running-server activity. Fix in the benign build (D3/D12): draw benign `syslog` from a running server's `/var/log/syslog`, exclude `/var/log/installer/`, and confirm the hostname-field rate matches between classes. (b) The `python-requests` user agent appears in 3,645/4,501 attack `web_access` lines and 0/493,735 benign ones (30d). Fix at capture: give `attacks/modules/log4shell.py` a configurable, realistic user-agent pool, and require the corrected capture's benign web workload to include scripted clients. (c) Add both tokens, the hostname field and the user-agent string, to the CORPUS-R-130 token-content gate
- [ ] Two further cues found 2026-12-29, not yet in the audit note. (a) A benign-only token: `Connection from` occurs in 2,932 of 3,614 benign and 0 of 6,424 malicious `auth_log` lines (30d), 254 of 403 and 0 of 401 (7d), 3,017 of 3,858 and 0 of 6,718 (90d), and 12,455 of 16,025 and 0 of 23,397 (365d). The gate must therefore test tokens exclusive to either class. (b) Process ids follow boot order: in `campaigns_v2.db` the `execve` pid ranges of the ten campaigns are disjoint and increase with capture time (1176 to 1934 on 2026-03-01, 3170 to 3280 on 2026-03-06), so a short attack recording injected into a long background is separable by pid range. Add pid continuity across attack boundaries to the gate
- [ ] The benign web data still contains probe traffic. Of the 110,182 `web_access` events from 2026 in `benign_v4.db`, 58,037 (52.7%) are 404 responses, and 46,286 of those (42.0% of the 2026 events) match a heuristic list of probe paths (`/admin`, `/config`, `.php`, `.env`, and similar). No composed v4 stream uses the 2026 data, so existing results are unaffected; any reuse of it as benign reference must account for this
- [ ] Scan `exp_90d_v4.db` and `exp_365d_realistic_v4.db` with the audit's method to confirm the date and address counts (the three residual cues above are already measured on both); the mechanism is composer-wide, but the figures are measured only on the 7-day and 30-day streams

## Phase 14: eBPF Benign-Data Validity (legacy corpus, 2026-06-05)

The legacy corpus carries nine known defects. The table is `specs/SPEC-CORPUS.md` Section 15, the summary is AGENTS.md "Known eBPF Data Validity Issues", and the evidence is in `data/provenance/`: `EBPF_IP_BYTE_ORDER_20260828.md` (defect 4), `KERNEL_LABEL_AUDIT_20261107.md` (defect 7), `BENIGN_COMPOSITION_AUDIT_20261108.md` (defect 8), and `TEXT_CUE_AUDIT_20261119.md` (defect 9). D3 (2026-11-08) settled the sequencing and target questions in favor of re-collection on Isildur; that work is tracked under "Specification Review and Re-collection" and "Capture Redesign" above. This section keeps what concerns the legacy data and the results produced on it. The exposure is specific to the eBPF ablation (Exp 13: 60% MAE reduction, Cohen's d=2.577; figure under review, `specs/README.md` OI-INDEX-4).

Status: the phase was marked BLOCKED on 2026-06-05 pending a separate bug whose specifics were never recorded. The block-recovery defect fixed in 0.5.0 (2026-06-06) may be that bug, although this phase concerns data validity and is logically independent of block dynamics.

- [ ] Author: state what the 2026-06-05 gating bug was, or withdraw the BLOCKED status

Measurement recorded only here (defect 1; cited by SPEC-BENCH and D1). By full-table scans of the live v4 DBs on hopper (2026-08-07), the consequence of the fabricated session is broader than session-level scoring: the fabricated `session_id` decides which events reach the learner at all. rlsecd steps `predict`/`update` only on session-mapped events (`tracking/session_tracker.py:60-62`, `daemon.py:234-236`, `experiments/experiment15.py:181-187`), so this column is the learning schedule. Every `ebpf_file` and `ebpf_process` event that passes that gate is malicious, in both streams without exception: 7d 23,976 file + 613 process, 30d 499,084 file + 16,841 process, all `is_malicious=1`. Benign file and process events never pass, having neither `session_id` nor `src_ip`. `ebpf_network` is the control case: it derives a real `src_ip`, so its benign events do pass (364,000 of 374,261 in the 30d). In `exp_30d_heavy_v4.db`, 9 synthetic `{ip}:ebpf_{cid}` sessions, out of 14,248 distinct session IDs, carry 526,186 events, 37.6% of the 1,398,498 events that reach the learner, and the malicious share of learner steps is 38.4% against a 2.83% (609,520 / 21,511,208) stream base rate. Gate-passing totals: 1,398,498 of 21,511,208 (6.50%) for the 30d, 225,114 of 4,891,541 (4.60%) for the 7d. Cross-referenced in rlsecd `TODO.md`, "Learner Cadence vs eBPF Resolution".

Legacy-corpus diagnostics (the diagnose-first sequence was superseded by D3; these remain for re-examining results on the legacy streams):

- [ ] Replace the synthetic per-campaign eBPF session with the symmetric process-subtree session (D1, decided: Option B, schema version 3), applied to benign and attack kernel events alike. This also removes the label correlation from rlsecd's learner-step schedule, which keys on the same `session_id`; it pairs with the rlsecd-side cadence fix, and either alone leaves a defect
- [ ] Namespace eBPF `pid`/`ppid` per collection host, if the legacy benign data is repaired rather than replaced (the corrected corpus has one host, D3)
- [ ] Repeat Exp 13 under honest delivery (D2) and measure how much of the 60% MAE reduction survives. Survival implies the legacy data was salvageable; collapse is itself a finding. Recompose and rerun only after the labeler and composer changes below land, since label noise compounds defects 1 and 6

Disposition of the shipped data (defects 4 and 5):

- [ ] Decide among a byte-reversal pass over the `ebpf_network` `connect` addresses in `campaigns_v2.db` and `benign_v4.db`, re-collection, or documentation alone (the three options of `EBPF_IP_BYTE_ORDER_20260828.md`). The collector fix of 2026-08-28 applies only to future collections. A reversal pass is mechanical and lossless for `connect` events but cannot recover the missing `accept` addresses, so it is a partial fix and must be disclosed as such if the v4 corpus is retained
- [ ] Consumers of the published data have no in-band signal. Decide whether defects 4 and 5, and the question of whether the corrected corpus supersedes the v4 streams and the 4.1 record (DOI 10.5281/zenodo.21763493), warrant a Zenodo erratum or a corrected version rather than repository documentation only. Coordinate with the downstream-consumer audit under "V4 Published-Archive Remediation" and with the v4.2 scope, since file access on the record is restricted since 2027-01-01. No proceedings deadline gates this (the companion paper is non-archival); a future archival submission would impose one
- [ ] Re-check whether any published result or claim depends on `ebpf_network` addresses. The 619 malicious network events are labeled by time window alone, so the labeling is not wrong, but claims about IP-level attribution or blocking efficacy on the network channel are not supported by this data

Kernel-label attribution (defect 7; D12, partially decided; order and acceptance checks in the audit note's Handoff Brief, H4 and H5):

- [ ] D12 open sub-item: decide the corpus policy for misattributed kernel events: relabel in place, drop with documentation, or document as a known limitation. This fixes what the remaining items must produce.
- [ ] If relabeling or dropping, replace the address test for kernel events with a process-ancestry test (pid descends from a process the campaign started), plus attacker-set destinations under either octet order for pre-2026-08-28 data. Covers the `java` callbacks, the `wget` third-party lookups, and the window inheritance of background activity.
- [ ] Inspect the phase windows for `campaign_220423a6360f` and decide whether to pad window ends (resolves the 5 benign-labeled Log4Shell requests).
- [ ] Make `StreamComposer` carry attack-caused events regardless of label once the labeler is correct (`composer.py:142` filters on the label).
- [ ] Add a semantic kernel-label check to `scripts/validate_labels.py` built from the audit's H5 acceptance checks.
- [ ] Resolve the unattributed cases: pid/ppid join for the system-service tier, the 166 `sshd` `connect` events to `0.0.0.0:22`, whether `tmux:` events are the experimenter's terminal, and whether the 80 callbacks also satisfy the time test.
- [ ] Repeat the Direction 2 tier scan on the v4 streams on hopper (only v3 `exp_30d_heavy.db` was scanned).

Open decision:

- [ ] Collection duration (the direction of 2026-12-29 is a run of months) and the specific non-stationarity required (diurnal/weekly cycles, Poisson campaign base rate); whether a shorter genuinely-continuous collection plus disclosure suffices.

## V4 Published-Archive Remediation (2026-07-26)

The stale 7d/30d/90d archives of Zenodo record 19482383 and the HuggingFace mirror were corrected by version 4.1 (2026-08-03). Evidence and remediation record: `data/provenance/V4_ARCHIVE_STALENESS_20260726.md`; summary in ROADMAP.md. Open:

- [ ] Audit downstream consumers of the published 7d/30d/90d archives (they received 3 to 5% of the intended streams), and extend the audit to downloaders of the v3 stream archives, who received v2-generation streams labeled as v3
- [ ] In the next version's file set, correct the deposited `DATASET_README.md`, whose BibTeX example still cites 19482383 and version 4.0

## V3 Deposit Stream-Archive Staleness (2026-08-31)

The four stream archives of the v3 deposit are the v2-era streams; the record is restricted (see the privacy section above). Evidence: `data/provenance/V3_ARCHIVE_STALENESS_20260831.md`; summary in ROADMAP.md. Open:

- [ ] Recompress the four final v3 streams to fresh `.zst` (roughly 500 MB total) with round-trip decompress-and-count so the final v3 corpus has a durable compressed form; the deposit cannot currently reproduce it
- [ ] Check whether any published surface (README, dataset card, papers) cites the v3 stream archives specifically, as opposed to the v3 base databases, and correct if so; the base archives are genuine, so `benign_v3` citations need no correction

## Companion-Paper Citation (2026-08-08)

- [ ] Deposit the camera-ready PDF somewhere under project control (GitHub repo or the Zenodo software record) and link it from the card as a fallback. OpenReview note IDs are stable, but post-event reader visibility is a venue setting; the non-archival status preserves the right to self-host. Blocked locally: OpenReview serves a bot challenge to non-browser clients (API and direct PDF both 403), so the file must be downloaded manually
- [ ] Decide whether the workshop paper warrants an arXiv preprint for a durable, indexable copy

## Campaign Corpus Documentation (2026-08-09)

- [ ] Decide the ATT&CK tactic correction. `full_killchain.yaml` and `redis_killchain.yaml` tag the recon phase `TA0043` (Reconnaissance); `recon_only` and `recon_ssh_log4shell` tag the identical T1046 SYN scan `TA0007` (Discovery). T1046 (Network Service Discovery) is a Discovery technique, so the two kill-chain configs are wrong and the README table is right. Fixing the YAML is one line each, but it desynchronizes the configs from the `mitre_tactics` values already written into `campaigns_v2.db` and shipped in the v4.1 deposit, so it carries the same re-collect-or-document choice as the collector defects (Phase 14 items 4 and 5). Options: fix YAML and document the DB discrepancy, fix both via a migration on the DB, or defer until a re-collection.
- [ ] Fold the new DATASET_README limitations into the next dataset version. The file ships inside the Zenodo deposit, so the current 4.1 record (DOI 10.5281/zenodo.21763493) still lacks them; pair this with the known BibTeX self-citation flaw already logged under "V4 Published-Archive Remediation".
- [ ] Mirror the campaign documentation into `data/HF_DATASET_CARD.md` and upload, so the hub card does not drift from the repo again.

## Experiments and Future Phases

Not scheduled. The recorded scope recommendation (`specs/decisions/README.md`) defers NetFlow (Phase 8), LSM enforcement (Phase 13b), the streaming server (Phase 7), and the `report` action (Phase 11) behind the environment, the control benchmark, and one learning control baseline. Designs are in ROADMAP.md.

### Phase 6: Experiments

The feature-representation and wrapper items below use the deprecated v0 feature path (ENV-R-008 schedules its removal); confirm or drop them before the prune.

- [ ] Benchmark v1 (text) vs v2 (hybrid) env on exp_7d_brute_v4.db with rlsecd
- [ ] Wire SecurityGymStream into alberta-framework's `run_multi_head_learning_loop()`
- [ ] Run baseline experiment: LMS on event features (24-dim)
- [ ] Run IDBD and Autostep comparisons
- [ ] Compare feature representations (event vs. hashed vs. session)
- [ ] Evaluate wrapper combinations (Windowed, DecayingTrace)
- [ ] Kill chain experiment: measure cross-phase predictive relationships

### Phase 11: Report Action (D11 sub-item)

- [ ] Add ACTION_REPORT = 6, expand action space to Discrete(7)
- [ ] Report queue: track reported IPs with timestamps, configurable resolution delay
- [ ] SOC resolution logic: remove attacker from stream after delay (filter by campaign_id to catch session pivots)
- [ ] Reward table entries for report on malicious/benign
- [ ] `reward_config` keys: `report_cost`, `report_resolve_reward`, `false_report_penalty`, `soc_response_delay`
- [ ] Tests for report timing, resolution, false reports, multiple concurrent reports
- [ ] Update rlsecd action mapping for report action

### Phase 13b: eBPF LSM Hooks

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

### Phase 13c: Agent-Side String Encoding (representation neutrality)

Hybrid mode currently pre-hashes string fields (command, IP, path) into the observation via MurmurHash3 in `src/security_gym/envs/ebpf_encoding.py` (`hash_string`, type-keyed seeds). On a real server, string→number encoding is an agent-side perception choice, not something the host does; pre-hashing is lossy and irreversible, so a Hybrid-mode agent cannot try alternative encodings (learned embeddings, char-level, n-grams). Flagged by self-review during the RLC submission (2026-05-29) and noted as a limitation in the RLC paper (§3.1, §7.3 "Text vs. Hybrid encoding").

- [ ] Add a raw-structured observation mode that emits string fields as raw tokens/IDs (or short byte sequences) instead of hashes, leaving encoding to the agent
- [ ] Keep the current Hybrid (pre-hashed) mode as a clearly-documented convenience option
- [ ] Offer the MurmurHash3 hashing as an optional agent-side wrapper (the `features/hasher.py` utility already exists); env emits raw, agent opts in
- [ ] Re-run baselines under raw-structured mode to confirm parity with the pre-hashed convenience path

### Phase 7: Streaming Server

- [ ] Design network protocol for stream serving (gRPC vs WebSocket)
- [ ] Add authentication and rate limiting
- [ ] Support multiple concurrent consumers on a single composed stream

## Housekeeping

- [ ] Decide whether to adopt the `I` and `UP` rule families (94 findings, all safe-autofixable; `UP017` `timezone.utc` → `datetime.UTC` accounts for 67). `BLE001` and `RUF059` are not recommended: they flag the intentional broad excepts in the attack modules and unused tuple unpacking in tests
