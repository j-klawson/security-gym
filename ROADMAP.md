# security-gym Roadmap

Phased plan for security-gym. Open action items are in TODO.md, verdicts on decisions D1 to D20 are in `specs/decisions/README.md`, and release notes are in CHANGELOG.md. Completed phases and past incidents are summarized below; their full text as it stood before the 2027-01-01 condensation is in this file at commit `1439cba`.

## Status

| Phase | Subject | Status |
|---|---|---|
| 1 to 5, 5b | Foundation, adapter, parsers, attack framework, first data collection | Complete |
| 9, 9b, 9c | Kernel event telemetry, Redis module, multi-server benign eBPF | Complete; the data are superseded by Phase 14 |
| 10 | Benign data rebuild (v3) | Complete; the published data were withdrawn 2027-01-01 |
| 13a | Structured eBPF observation channels (hybrid mode) | Complete |
| 14 | Corpus validity and re-collection | Active; re-collection decided (D3) |
| 15 | State space and control benchmark | Active; publication blocker |
| 16 | Host health | Candidate; no verdict |
| 6 | Experiments | Partly run (rlsecd Exp 8, 12, 13); remainder not scheduled |
| 11 | `report` action | Not scheduled; D11 sub-item open |
| 13b, 13c | eBPF LSM hooks; agent-side string encoding | Not scheduled |
| 7, 8 | Streaming server; NetFlow | Not scheduled |
| 12 | Analysis and publication | Future; depends on Phase 15 |

The scope recommendation recorded in the register (not a verdict) defers NetFlow, LSM enforcement, the streaming server, and the `report` action behind the environment, the control benchmark, and one learning control baseline.

## Completed Phases

**Phases 1 to 4: foundation.** Package skeleton, EventStore, the log parsers (`auth_log`, `syslog`, `web_access`, `web_error`, `journal`), `SecurityLogStreamEnv`, the `SecurityGymStream` adapter, and GitHub Actions CI (test, lint, security). The YAML-driven campaign framework followed: MITRE ATT&CK-aligned phases, the attack-module registry, non-stationary timing profiles, IPManager, LogCollector (SSH/SFTP), CampaignLabeler (time plus IP matching), an auditd parser, and the `python -m attacks` CLI. The v0 feature extractors, wrappers, and target builder from these phases are now deprecated (ENV-R-008).

**Phases 5 and 5b: first data collection.** Isildur was configured as the target (Log4Shell behind nginx, SSH, log collection over SSH) and seven campaigns were run against it: SSH brute force, Log4Shell, SYN-scan recon, a combined three-phase campaign, credential stuffing, post-auth execution, and a full kill chain. A benign database was imported from three servers (1.45M events), and the v1 experiment streams were composed (7d brute-only, 30d heavy, 90d mixed, 365d realistic). Collector fixes of 2026-02-27 covered BSD-syslog year inference, target timezone detection (`date +%z`), and routing Log4Shell through nginx on port 80. The software was archived on Zenodo (DOI 10.5281/zenodo.18810298) and the `security-gym` download CLI was added.

**Phase 9: kernel event telemetry.** The BCC collector daemon (`server/ebpf_collector.py`), its orchestration wrapper, and the eBPF parser were added; BCC was installed on Isildur (manual .deb for kernel 5.10; snapshot ISILDUR_READY_V2). Kernel events were routed through CampaignLabeler, process events gained `ppid` and `parent_comm`, and network events gained `uid`. All seven campaigns were re-run with collection enabled: 48,520 events (24,774 malicious, 23,746 benign) across 8 campaign IDs in `campaigns_v2.db`, with a 997-event benign baseline from one hour of manual collection. The v2 streams were composed at 26k (7d, 6 campaigns), 510k (30d, 284), 475k (90d, 277), and 1.64M (365d, 897) events. Label validation: 5 PASS, 1 SKIP, 3 FAIL (eBPF spot-check, temporal order, session coherence; all expected). Not done: campaigns with a deeper kernel-level footprint (privilege escalation, rootkits, fileless malware).

**Parser and store fix (2026-03-04).** `event_type` was lost during EventStore serialization because the `auth_log` parser alone did not store it in `fields`; the store now injects it as a safety net, and the `auth_log` parser enriches PAM session open and close events with `src_ip` and `session_id` from a PID cache. The streams were recomposed from the v2 databases that morning to pick up the fix, which is the composition the stale v3 archives were later cut from (see "Incidents and Corrections").

**Phase 9b: Redis CVE-2022-0543.** The `redis_lua_escape` module (raw TCP/RESP; enumeration, Lua sandbox escape through `package.loadlib()`, post-exploitation with six command profiles) and two campaigns (`redis_exploit_only`, `redis_killchain`) were added. Redis was installed on Isildur (snapshot ISILDUR_READY_V3), and the two runs brought `campaigns_v2.db` to 60,468 events (30,436 malicious, 30,032 benign).

**Phase 10: benign data rebuild (v3, 2026-03-04).** The benign dataset was rebuilt from scratch to eliminate personal data belonging to a third-party organization (staff names, phone numbers, and organization names in URL query parameters) that survived the original hostname scrub. The prior Zenodo record was deleted. `scripts/build_benign.py` (originally `build_benign_v3.py`) is a nine-stage pipeline (extract, parse, filter, scrub, insert, eBPF carryover, sort, verify, report) that filters web and authentication attack traffic, scrubs server identities through an external configuration, sorts by timestamp after the multi-server merge, and writes `data/build_benign_report.json`. The build from four servers produced 7,915,858 events (4.96 GB). The v3 streams were recomposed sequentially (parallel composition exhausts 24 GB of memory) at 140K, 1.0M, 1.9M, and 9.4M events. Correction (2027-01-01): the scrub and its verification covered server identities only.

**Release v0.3.3 (2026-03-07).** GitHub release with Zenodo archival of the software and a separate dataset deposit of six archives (502 MB). An SSH key fingerprint in `campaigns_v2.db` was replaced with a synthetic one before release. The pre-release PII audit covered server identities only and did not detect client IP addresses, login names, or email addresses.

**Phase 9c: multi-server benign eBPF (2026-03-22).** The 997-event benign baseline left the kernel channels sparse in benign periods, which would bias an agent to associate eBPF activity with attacks. Twenty-four-hour collections were taken from three Debian 13.4 servers (BCC 0.31): frodo (hypervisor; 2,355,832 events), 9600baud (public web server; 785,473), and hopper (lab and GPU server; 102,078), 3,243,383 events in total. Because 9600baud receives real attacks, `MaliciousFilter` accumulates attacker addresses from filtered authentication and web events and drops their `ebpf_network` events during carryover. `build_benign.py` gained multiple `--ebpf-source` arguments and the incremental `--base-db` mode. `benign_v4.db` holds 11,159,241 events (7.9M logs, 3.24M eBPF; 5.8 GB), and the four v4 streams were composed with 24.2% eBPF downsampling (sizes in AGENTS.md) and published as dataset version 4 (DOI 10.5281/zenodo.19482383). The three-host merge is the source of corpus defects 2 and 3 and was retired by D3 (Phase 14).

**Phase 13a: structured eBPF observation channels.** The three kernel channels became fixed-width numeric arrays in a second registered mode, `SecurityLogStream-Hybrid-v0`, beside `SecurityLogStream-Text-v0`; the log channels remain text. The motivation is that kernel events originate as typed C structs and are consumed as structured data by SOC tooling (Tetragon, Tracee, Falco), so flattening them to text is an artificial lossy step. Implemented by `StructuredRingBuffer`, `ebpf_encoding.py` (mmh3 hashing with per-field seeds, syscall enumeration, flag bitmask, log-scaled time deltas), process-tree depth tracking, and the adapter's `structured=True` mode; no schema change was needed. The observation contract is `specs/SPEC-ENV.md` Section 5. The legacy `SecurityLogStream-v1` and `-v2` aliases were removed in 0.4.1. Not yet done: a Text-against-Hybrid benchmark on one stream (Phase 6).

**PyPI publication.** `security-gym` is published through OIDC trusted publishing (build, TestPyPI, PyPI on `v*` tags) with a PEP 561 `py.typed` marker; the first release was 0.3.1. The current state of the index is in AGENTS.md.

**Block recovery (0.5.0, 2026-06-06).** The block and unblock loop was unlearnable: a blocked address's events were dropped entirely and `unblock` could target only the current event's source. Two opt-in parameters addressed it: `block_visibility="deny_log"` surfaces each blocked event as a ground-truth-blind `[FIREWALL DENY]` line, and `block_ttl` expires a block in the manner of fail2ban. Defaults reproduce the earlier behavior byte-for-byte. Detail in CHANGELOG 0.5.0; since 0.6.0 the pinned target slate is the primary route to `unblock`.

## Incidents and Corrections

**DOI and count corrections (2026-04-22).** Generic dataset references were routed to the Zenodo concept DOI, with version DOIs kept for reproducibility citations (correction 2026-08-03: the DOI first used was not the concept DOI; the correct one is 10.5281/zenodo.18901541). Direct counts on the shipped v4 databases established `data/DATASET_README.md` as canonical for stream totals (events / malicious): 7d 4,891,541 / 25,980; 30d 21,511,208 / 609,520; 90d 63,212,997 / 549,787; 365d 257,654,256 / 1,857,178.

**Stale v4 stream archives (found 2026-07-26; corrected by version 4.1, 2026-08-03).** The 7d, 30d, and 90d archives in Zenodo record 19482383 and the HuggingFace mirror were compressed from a small morning-of-2026-03-22 composition (140,315 / 1,103,255 / 1,996,031 events; 2.9 to 5.1% of the final streams) that predates the evening recomposition. Hash identity (Zenodo MD5, HuggingFace LFS SHA-256) proved the published copies were the stale ones; the live databases were correct, so locally produced results (Exp 13, rule-agent benchmarks, rlsecd runs) are unaffected and only downloaders are affected. Remediation: the three archives were regenerated (`zstd -T0 -19 --long=27`) and verified by decompress-and-count; the two base archives were downloaded, MD5-matched, and content-verified; `croissant.json` received real checksums; the mirror was corrected (HF commit fd4bcfb6); the 90d archive was renamed from `exp01_90d_v4` to `exp_90d_v4` (HF commit c301d90b). Version 4.1 (DOI 10.5281/zenodo.21763493) was assembled from fresh uploads of all files, with every server-side MD5 matching the verified manifest, and it obsoletes 19482383. The 365d stream ships as a fresh recompress (8,667,436,107 B, MD5 `493fb4d1254b4aedf39450205a09631e`) verified byte-identical to the count-verified live database; the superseded 365d copy remains very likely genuine but content-unverified. Version-DOI references were updated (HF commit ed46e035). Known flaw: the `DATASET_README.md` inside the 4.1 deposit cites 19482383 in its BibTeX example. Outstanding: the downstream-consumer audit. Evidence: `data/provenance/V4_ARCHIVE_STALENESS_20260726.md`.

**Companion-paper citation (2026-08-08).** The HuggingFace card attributed the companion paper to the NeurIPS 2026 Evaluations and Datasets Track, a submission that was withdrawn. The paper was accepted at the Continual Reinforcement Learning Workshop at RLC 2026 (Montreal, 2026-08-15), which is non-archival. The card was corrected (HF commits c0b9543b and c8916bad, the latter removing the dangling `paperswithcode_id` field) and is now tracked at `data/HF_DATASET_CARD.md`; the error was confined to the hub card. The terminology revision of 2026-08-19 followed in HF commit 882fc62b.

**CI lint failure from ruff rule-set drift (2026-08-08).** The `lint` job failed on seven consecutive pushes from 2026-07-26 (188 errors) on unchanged source. `pyproject.toml` declared no rule selection and the dev pin `ruff>=0.4.0` had no upper bound, so CI resolved ruff 0.16.1, whose implicit default selection had widened beyond `E4`, `E7`, `E9`, and `F` (67 `UP017`, 51 `RUF059`, 20 `I001`, 20 `RUF100`, 8 `BLE001`, 22 others); the local environment held 0.15.4, so the failure was invisible outside CI. The fix was configuration only: an explicit `select` and a bounded pin `ruff>=0.16.1,<0.17`. Deferred as a deliberate decision: the 94 safe-autofixable `I` and `UP` findings. `BLE001` and `RUF059` fit the codebase poorly (intentional broad excepts in the attack modules; unused tuple unpacking in tests).

**Stale v3 stream archives (found 2026-08-31; diagnosed 2026-09-01).** A pre-deletion audit of `data.old/` found the same defect class in the v3 deposit, eighteen days before the v4 occurrence, which makes v4 a repeat of an established failure mode. The four published stream archives are wholesale the v2-era streams (26,178 / 509,542 / 475,125 / 1,644,222 events, benign_v2 epoch 2023-07-24), cut from the morning-of-2026-03-04 recompose before the afternoon Phase 10 recomposition overwrote the databases (final v3 streams: 140,315 / 1,003,075 / 1,921,159 / 9,410,946 events, epoch 2012-12-30); the archives were never regenerated. The two base archives are genuine. The sole surviving copies of the final v3 streams, the never-published v1 `campaigns.db`, and a deprecated feature cache were moved into `data/` before `data.old/` was deleted; the v2-era streams survive only inside the published archives. Because those streams derive from the benign generation that the v3 rebuild replaced, the finding led to the privacy incident below. Evidence: `data/provenance/V3_ARCHIVE_STALENESS_20260831.md`.

**Data privacy incident (2027-01-01).** Every published dataset version was found to contain personal data, and all were withdrawn from public access. The v3 stream archives had been generated from a superseded source that held server logs from a third-party organization. In v4.0 and v4.1 the benign web logs carry unmasked client IP addresses, and some events carry login names and email addresses: the scrubbing step replaced server identities only, and the pre-release checks tested only for those strings. Published statements that the data were scrubbed, anonymized, or free of personal data were incorrect and have been corrected. File access on the Zenodo dataset records and the v0.3.3 software record is restricted, the HuggingFace mirror is private, the repository history was rewritten and force-pushed (every earlier commit hash is invalid), the affected PyPI files and GitHub releases were deleted, and version 0.6.3 was released with the corrected README (software DOI 10.5281/zenodo.25867790). The current state of each published copy and the working rules are in AGENTS.md "Data Privacy Incident"; the audit record is `data/provenance/PRIVACY_AUDIT_20261229.md`. Next: a cleaned release (v4.2) behind a pre-release gate (PII scan of all columns, archive-against-source comparison, SHA-256 manifest); items in TODO.md "Data Privacy Incident and Cleaned Release v4.2". The download channel is decision D14 and remains open.

## Active Work

### Phase 14: eBPF Benign-Data Validity and Re-collection

An investigation on 2026-06-05 into whether an RL agent can learn attack structure from the eBPF channels found that the benign-eBPF pipeline does not support this as intended. The defects threaten the eBPF ablation that anchors the kernel-telemetry contribution (Exp 13: 60% MAE reduction, Cohen's d=2.577; figure under review, `specs/README.md` OI-INDEX-4). The legacy corpus now has nine recorded defects (table in `specs/SPEC-CORPUS.md` Section 15; summary in AGENTS.md). Defects 1 to 3 concern the composed corpus (sessions fabricated for attack kernel events only, cross-host pid collision, three hosts stacked and cycled; 2026-06-05). Defects 4 and 5 concern the collector (byte-reversed `connect` addresses, fixed in the daemon on 2026-08-28 but not in shipped data; no peer address on `accept`; 2026-08-09). Defect 6 is address presence as a perfect label (2026-08-28), defect 7 the window-based labeler (2026-11-07), defect 8 the thin and format-separable benign corpus (2026-11-08), and defect 9 log-line text (2026-11-19, below).

The phase was marked BLOCKED on 2026-06-05 pending a separate bug that was never recorded; TODO.md carries the item to confirm or withdraw that status.

**Direction as first set (2026-06-05; superseded).** Diagnose before re-collecting: namespace pids per source, apply a symmetric process-tree session, and re-run Exp 13 to measure how much of the effect survives. The central tension identified then still holds. A single-host collection removes the cross-server merge and the transplant path, but Isildur was a frozen, near-idle VM, and a long idle collection would make attacks trivially separable, so the host must be both coherent and realistically busy.

**Update (2026-11-08 to 2026-11-09).** The diagnose-first direction above is superseded by D3 (decided 2026-11-08): re-collect on Isildur with all sources, logs and kernel, recorded together, retire the three-host merge, and release under a new dataset DOI; the busy-host workload is generated in the lab (2026-11-09). Next step (planned 2026-11-09): validate the specification set and start the re-collection in two parallel tracks. Engineering proceeds now on decided requirements (collector to CORPUS-R-024, separability check on the legacy streams, D20 fact-finding, recorder and registration skeleton, non-release shakedown captures); the author reviews the specifications in the order that gates collection (OI-INDEX-1 and 2; D20, D13, and the D3 workload sub-item; D15; then the SPEC-ENV and SPEC-BENCH decisions, none of which alters capture). No capture counts as a release candidate until D13, D20, and the workload sub-item are decided and the separability check exists. Checklist in TODO.md "Specification Review and Re-collection, Split into Two Tracks".

**Direction (2026-12-29; not a register verdict).** The re-collection becomes a standing capture rather than a single run. Isildur operates for months as a server with realistic services, a second machine generates all benign, hostile-background, and attack traffic, and the recorder keeps every source at full rate, including system load. The corpus grows as a set of immutable recordings: a new attack is scripted as a scenario package, captured against the standing target, and added to a later release. Three reasons drive the change. Labels come from the generator's own registrations, not from inspection of content as in the legacy benign build; shared processes and system reactions still need D20. Lines recorded in place need no re-timing, scrubbing, or address rewriting, so what the agent reads is what a real host wrote. Attacks executed inside the capture leave no splice for a learner to detect. Synthesizing telemetry was reconsidered and rejected again: a synthesized line has no process behind it and cannot be attributed.

The target is deliberately not modeled on any deployment host. The daemon is meant to run on any server, where only the log files and the kernel telemetry are common and their contents vary with the services; variation in services and load is therefore what the corpus should supply. Several targets built from one definition with different service sets are under consideration for this purpose, one host per stream and never merged. Sequence: capture infrastructure; target and generator build; a shakedown of a few days (non-release); the D20, D13, D15, D4, and D3 sub-item verdicts on measured numbers; the standing capture; streams cut on demand. The environment refactor proceeds in parallel. Checklist in TODO.md "Capture Redesign".

### Corpus Defect: Log-Channel Text Leakage (2026-11-19)

Two external reports (a course project, reproduced 2026-11-19; the ECE 5831 term project, reproduced 2026-12-08) showed that the log channels, previously described as unaffected by the corpus defects, admit shortcut separation for any learner that reads raw text. The composer re-times the `timestamp` column but not the time inside `raw_line`, so in-line month, year, and timezone are perfect labels within their sources; attacker addresses share the lab prefix `192.168.2.`; the benign `auth_log` holds no failed login because `MaliciousFilter` removed them; and, after dates and addresses are masked, the syslog hostname field and the `python-requests` user agent still separate the classes. The date and address cues are repairable by a composer fix, which is a definite item with an equality-to-column acceptance check. The failed-login asymmetry is not repairable in the legacy corpus and becomes a requirement on the corrected capture (D3). Whether recorded log-only results (session F1 0.979) depend on these cues is untested. Evidence: `data/provenance/TEXT_CUE_AUDIT_20261119.md` (SPEC-CORPUS defect 9); items in TODO.md "Log-Channel Text Leakage".

### Phase 15: State Space and Control Benchmark (publication blocker, 2026-08-19)

Feedback at the RLC 2026 Continual RL workshop (Montreal, 2026-08-15) placed two requirements ahead of publication: the environment must expose a state space (the agent's own control state, not only the host's telemetry), and it must ship control baselines under a fixed protocol. Phase 12 depends on both. A third item, the action-space semantics, was found on 2026-08-19 while auditing the environment against that feedback. Items are in TODO.md under "State Space", "Control Benchmark", "Action Space", and "Configurable Per-Action Rewards".

**State space (0.6.0).** The `defense_state` channel reports the agent's own control state (operator-style status text; `Box(6)` in hybrid mode), which was previously reachable only through `info`, beside the ground-truth labels. It is on by default. Open: the final field set (D7), the standing of `info` (D8), and whether the query-based alternative is pursued.

**Action space (0.6.0, with defects).** Every stateful action was bound to the current event's `src_ip`, which 93.50% of `exp_30d_heavy_v4` events lack (structurally: an `openat` has no peer address), and the reward was paid without checking that the defense state changed, so on most steps a block was a no-op paid at full value. The action now carries a `target` naming a slot in an observable address slate, with controlled addresses pinned so that a blocked host stays releasable, and the reward is meant to reflect effect. Correction (2026-11-08): as implemented, `step()` grades the action on the next visible event rather than the event acted on, a targeted action can be graded on a label the agent has not yet observed, and re-applying a control to an already-controlled address is paid in full (`specs/SPEC-ENV.md` ENV-R-130 and ENV-R-150). Every reward-based number to date carries these defects. Also open: `isolate` is absorbing (D5), and the `Box(1)` risk score is unrewarded by default (D6).

**Benchmark.** The baselines table reports per-event classification metrics, so the benchmark is at present a detection benchmark: no learning agent has been scored on control, no control metrics (containment, time to containment, collateral, recovery) exist, and no evaluation protocol is pinned in the repository (D10). The reward matrix must be configurable first (D9). Five guardrails from Arp et al. (USENIX Security 2022) bind the protocol (`specs/SPEC-BENCH.md` Section 9, BENCH-R-070 to BENCH-R-074); the existing rlsecd threshold protocol does not meet BENCH-R-073 (OI-BENCH-6).

**Contract.** `rlc2026-camera-ready` pins the state the workshop camera-ready described. That paper is non-archival, so the defaults moved rather than hiding behind opt-in flags; every previous behaviour is reconstructible with constructor arguments.

**Ordering.** The reward-alignment and repeated-control fixes precede any regenerated baseline and are sequenced with D9. Phase 11 (`report`, `Discrete(6)` to `Discrete(7)`) either lands before the action space is frozen or is explicitly deferred. Phase 14 continues to gate eBPF-channel claims independently.

### Phase 16: Host Health (candidate, 2026-12-13)

A direction raised by the author on 2026-12-13 and not yet decided: give the agent a view of the host's condition and an observable account of what its actions cost. Today `system_stats` is a constant (D4, open) and the availability cost of a control is read from the ground-truth class of the events it affects (ENV-R-160, ENV-R-170), which no deployed host has. Action items and the register verdicts they wait on are in TODO.md under "Host Health".

Three additions, in dependency order:

1. **Host-utilization series in `system_stats`** (D4 option a). CPU, memory, and disk recorded on the reference target by the one recorder, host-wide and per cgroup, through benign and attack periods. Depends on D4 and on the recorder work of Phase 14's re-collection (D3). Gated by the separability check, since utilization on a quiet host is a label.
2. **Service-health signal.** An observable, delayed, unattributed indicator per service, computed by the defense layer from the benign activity its controls suppress, offered as an observation and as a reward term selectable through the reward overlay. Depends on D9, D7, D8, the D11 consequence models, and a workload that drives real services (D3 sub-item).
3. **Fault scenarios.** Disk fill, memory exhaustion, and service stop as registered scenario packages scheduled in the campaign plan. Depends on D20 (a fault is a third attribution class) and D13.

**Why it is recorded now.** The Isildur re-collection captures every source once. Utilization and fault scenarios cost little to add to that capture and cannot be added to it afterwards, so the capture-side decisions (D4, the D3 workload sub-item, D20) are needed before the campaign plan is written, even if the environment-side work is deferred. On 2026-12-29 the author confirmed that system load must be captured during benign and attack traffic; its use as an observation channel remains D4.

**Constraints.** The recorded freeze stands: no feature lands before its verdict. Replayed utilization does not respond to the agent, so this phase supports prediction of host health on recorded streams and does not make health controllable. The environment stays single-agent and single-host, and adversary adaptation stays a non-goal (`specs/README.md` Section 4). The purpose statement (OI-INDEX-1) would need to be widened beyond "under attack" for this phase to be in scope.

**Ordering.** After Phase 15's reward-alignment fixes (ENV-R-150) and with Phase 14's re-collection for the capture side; the service-health signal lands with the D11 process-level consequence models, which places it on the same side of the first protocol freeze as they are (register "Sequencing").

## Future Phases

### Phase 6: Experiments

Connect security-gym to alberta-framework and run continual learning experiments. Run so far, with rlsecd on the v4 streams: Exp 8 (7d), Exp 12 (365d stability), and Exp 13 (90d eBPF ablation; the result is under review, Phase 14). Planned:

- Feed SecurityGymStream into MultiHeadMLPLearner
- Compare IDBD / Autostep / LMS optimizers on security log data
- Evaluate session vs. event vs. hashed feature representations
- Benchmark against chronos-sec honeypot results
- Non-stationarity analysis (concept drift across campaign phases)
- Kill chain cross-phase prediction: can agents learn that recon predicts execution?
- Text mode against Hybrid mode on the same experiment stream

### Phase 7: Streaming Server

A service that serves composed streams to remote agents: `SecurityGymStream` behind a network protocol (gRPC or WebSocket) with authentication and rate limiting, so that several researchers and agents can consume one composed stream without local database access.

### Phase 8: NetFlow Data

Extend the corpus with benign and attack NetFlow data. Attack traffic will likely be encrypted (TLS, SSH tunnels), so the agent must detect threats from flow metadata alone (packet sizes, timing, byte counts, duration, flags), which tests whether a continual learner can pick up distributional signatures when content is opaque. Work: a NetFlow v5/v9 or IPFIX collector and parser; benign flow generation (web browsing, DNS, software updates) and attack flow generation (C2 beacons, exfiltration over encrypted channels, lateral movement); ground-truth labeling for flows; composition of mixed log and flow streams; and an evaluation of whether metadata-only features suffice.

### Phase 11: Report Action and SOC Escalation

Add a `report` action (`Discrete(6)` to `Discrete(7)`) that models escalation to a SOC analyst. A report starts a resolution timer (a configurable delay representing SOC response time) during which the attack continues and the agent may take other actions. When the timer ends, a report on a malicious source resolves the incident: the source is blocked and the campaign's events cease, which is more thorough than an autonomous block. A report on a benign source is dismissed with a mild penalty, smaller than the penalty for blocking benign traffic, and every report carries a small immediate cost because analyst time is finite. The design creates a temporal credit-assignment problem: `report` is the best response to a real attack but has high latency, so the agent must choose between an immediate, incomplete block and a delayed, complete resolution. The analyst role could later be filled by a fine-tuned LLM oracle. Whether this lands before or after the action-space freeze is the open sub-item of D11; the implementation checklist is in TODO.md.

### Phase 13b: eBPF LSM Hooks

Add BPF LSM programs to the collector to capture security decision events at the kernel enforcement layer. LSM hooks fire where the kernel decides whether to allow or deny an operation, after path resolution, permission checks, and credential evaluation, which is more informative than tracepoints, which see only syscall arguments before the kernel acts. Kernel prerequisite: Isildur (Debian 11, kernel 5.10) supports BPF LSM but likely needs `CONFIG_BPF_LSM=y` and an `lsm=...,bpf` boot parameter, and therefore a new ISILDUR_READY_V4 snapshot. This phase is outside the current specification version (`specs/README.md` OI-INDEX-3).

| Priority | Hook | Signal | Attack Detection Value |
|----------|------|--------|----------------------|
| P0 | `bprm_check_security` | Binary execution with resolved path + creds | Payload execution, shell spawns, LOLBins |
| P0 | `file_open` | File access with resolved inode + mode + creds | Shadow file reads, config tampering, log deletion |
| P0 | `socket_connect` | Outbound connection with resolved socket + creds | Reverse shells, C2 callbacks, exfiltration |
| P1 | `ptrace_access_check` | Process debugging/injection attempts | Code injection, debugger attachment (common post-exploit) |
| P1 | `capable` | Capability checks (CAP_NET_RAW, CAP_SYS_ADMIN, etc.) | Privilege escalation attempts |
| P2 | `task_fix_setuid` | setuid/setgid transitions | SUID binary exploitation |
| P2 | `sb_mount` | Mount operations | Container escape, filesystem manipulation |
| P2 | `inode_link` / `inode_rename` | Hardlink creation, file renaming | Log tampering, binary replacement |

Proposed observation channel:

```python
"lsm_events":      Box(shape=(tail_events, 9))
    # [timestamp_delta, hook_type, pid, ppid, uid, capability_bits,
    #  target_inode, object_hash, decision]
```

`hook_type` maps LSM hook names to integers. `decision` is 0 (allowed) in observation mode; in control mode it becomes the agent's previous enforcement decision for that hook. Enforcement path: BPF LSM programs can return `-EPERM`, so the agent's action can be compiled into a BPF map that the hook reads, and the kernel itself enforces the decision. This is the path from `rlsecd --gym` (simulated defense) to `rlsecd --live` (kernel-enforced defense). Open questions: P2 hooks generate high event volume on normal systems and may need filtering inside the BPF program; the default `tail_events` for structured channels needs a memory and training-speed benchmark. Checklist in TODO.md.

### Phase 13c: Agent-Side String Encoding

Hybrid mode pre-hashes string fields (command, address, path) with MurmurHash3. On a real server the mapping from string to number is the agent's perception choice; pre-hashing is lossy and irreversible, so a hybrid-mode agent cannot try learned embeddings, character-level models, or n-grams. Planned: a raw-structured mode that emits string fields as raw tokens, with the current hashing kept as a documented convenience and offered as an agent-side wrapper. Noted as a limitation in the RLC paper; checklist in TODO.md.

### Phase 12: Analysis and Publication

Results analysis, dataset release, and dissertation integration: statistical analysis of learning curves across optimizers; publication-quality figures through the alberta-framework analysis tools; a public dataset release (the releases to date were not anonymized; see the privacy incident above); and a dissertation chapter presenting security-gym as an Alberta Plan Step 6/8 domain.

### Open Design Question: Attack Type Encoding

The `attack_type` head uses ordinal compression: 8 categorical types mapped to one float in [0, 1] by `index / 7`. This imposes a false distance metric (MSE treats brute_force to credential_stuffing, error 0.02, as a smaller mistake than brute_force to exfiltration, error 1.0, although the categories are unrelated), and the problem grows at ATT&CK scale (about 200 techniques across 14 tactics, increasing with each release). Options: (1) one-hot outputs with cross-entropy loss, which separate cleanly but need 200 or more outputs, retraining for each new technique, and carry no relationship information; (2) learned embeddings, which scale better but still need a growing lookup table; (3) hierarchical encoding with a tactic head and a technique-within-tactic head, which mirrors ATT&CK and absorbs new techniques within a tactic; (4) property-based encoding of observable attack properties (network or host, lateral or vertical, noisy or stealthy, automated or manual, pre-auth or post-auth), which has fixed dimension, applies to unseen techniques, and is closest to continual-learning goals. The `attack_stage` head is intentionally ordinal, since the kill chain is a real progression and confusing adjacent stages is a smaller error than confusing distant ones. Current decision: keep ordinal compression for the Phase 6 experiments, where it also serves as a comparison baseline, and revisit before the taxonomy expands (Phase 8).
