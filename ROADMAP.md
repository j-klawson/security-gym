# security-gym Roadmap

Phased development plan for the security-gym Gymnasium environment.

## Phase 1 — Foundation ✅

Package skeleton, data layer, auth_log parser, event/hashed feature extractors, target builder, SecurityLogStreamEnv. 58 tests passing, `gymnasium.utils.check_env` passes.

## Phase 2 — Alberta Integration ✅

`SecurityGymStream` adapter (`adapters/scan_stream.py`), GitHub Actions CI (test + lint + security). 86 tests passing.

## Phase 3 — Parsers + Wrappers ✅

syslog, web_access, web_error, journal parsers; SessionFeatureExtractor (20-dim); HashedFeatureWrapper, SessionAggregationWrapper, WindowedWrapper, DecayingTraceWrapper; enriched env info dict (event_type, src_ip, username). 172 tests passing.

## Phase 4 — Attack Scripts ✅

YAML-driven campaign framework, MITRE ATT&CK-aligned phases, AttackModuleRegistry (recon/ssh_brute_force/log4shell/credential_stuffing/ssh_post_auth/redis_lua_escape), non-stationary timing profiles, IPManager (spoofed + aliased), LogCollector (SSH/SFTP), CampaignLabeler (time+IP matching), auditd parser, CampaignOrchestrator, CLI (`python -m attacks`). 6 attack modules covering 6 MITRE ATT&CK tactics (Reconnaissance, Credential Access, Initial Access, Execution, Discovery, Command and Control) with kill chain campaign support.

## Phase 5 — Data Collection ✅

Generate labeled attack datasets by running campaigns against the Isildur VM.

- Isildur VM fully configured (researcher user, SSH key + password auth, NOPASSWD sudo for ausearch)
- Docker stack deployed (Log4Shell on :8080, Nginx reverse proxy on :80)
- All log sources verified readable (auth_log, syslog, nginx access/error, journal)
- LogCollector auto-detects target timezone via SSH (`date +%z`), corrects BSD syslog timestamps
- SSH brute force campaign: 1,124 events (230 malicious, 894 benign)
- Log4Shell campaign: 169 events (151 malicious, 18 benign)
- Recon SYN scan campaign: 712 events (19 malicious, 693 benign)
- Combined 3-phase campaign (recon → SSH → Log4Shell): 1,029 events (868 malicious, 161 benign)
- Credential stuffing campaign: 361 events (197 malicious, 164 benign)
- Post-auth execution campaign: 591 events (237 malicious, 354 benign)
- Full kill chain campaign (recon → cred stuffing → post-auth): 1,156 events (562 malicious, 594 benign)
- Benign DB imported from 3 servers (1.45M events), scrubbed of identifying hostnames/domains/emails
- v1 experiment streams composed: 7d brute-only, 30d heavy, 90d mixed, 365d realistic (136k events, 897 campaigns)
- v2 experiment streams re-composed with eBPF: 7d (26k events, 6 campaigns), 30d (510k, 284), 90d (475k, 277), 365d (1.64M, 897)
- Dataset published to GitHub Releases and Zenodo (software DOI: 10.5281/zenodo.18810298)
- `security-gym` CLI for dataset download (`security-gym download`, `security-gym list`)

## Bugfix — event_type serialization & session enrichment (2026-03-04)

Fixed `event_type` being lost during EventStore serialization — the auth_log parser was the only parser that didn't store `event_type` in `fields["event_type"]`. Also added a safety net in EventStore to inject `event_type` into the parsed JSON if any parser omits it. Additionally, the auth_log parser now enriches PAM session open/close events with `src_ip` and `session_id` by caching PID→(ip, session_id) from preceding auth events. This unblocks rlsecd's `GymEventStoreSource` which needs `event_type` to distinguish auth_success from auth_failure without pattern-matching workarounds.

## Feature — Block recovery: `block_visibility` + `block_ttl` (2026-06-06, v0.5.0)

The defensive action set exposes `block_source` and `unblock`, but the block→unblock loop was unlearnable. Once an IP was blocked, `_advance` dropped 100% of its events so it never reappeared as an observation, and `unblock` only targets the current event's `src_ip`; an `unblock` directed at a blocked IP was therefore unreachable. Two opt-in, default-off, composable constructor parameters on `SecurityLogStreamEnv` (inherited by the Hybrid env) fix this without changing default behavior.

- `block_visibility="deny_log"` (default `"drop"`) keeps the firewall drop (events still do not reach the server; the consequence reward still fires) but surfaces each blocked event as a ground-truth-blind `"[FIREWALL DENY] "` line. A wrongly-blocked benign IP keeps surfacing as denied entries, so an explicit `unblock` on it becomes reachable and meaningful; the deny rendering leaks no `is_malicious` label into the observation.
- `block_ttl` (event-seconds, default `None`) adds fail2ban-style auto-expiry: a block lapses after the TTL and the IP re-surfaces for a fresh decision. Composes with `deny_log`.

Reward accounting: a surfaced deny-log step contributes only the consequence term (action and risk zeroed) to avoid double-counting; episode-total consequence is unchanged from drop mode (only redistributed across steps). The default config (`"drop"`, `None`) reproduces the prior permanent-block semantics byte-for-byte, verified by a dedicated regression test. Implemented in the inherited `_advance`/`_apply_action`/`_compute_reward`; the Hybrid env threads the two params and mirrors the reset state. 11 new tests; full suite 324 passing (27 skipped), ruff/mypy/bandit clean. See CHANGELOG 0.5.0.

## Phase 6 — Experiments (Future)

Connect security-gym to alberta-framework and run continual learning experiments.

- Feed SecurityGymStream into MultiHeadMLPLearner
- Compare IDBD / Autostep / LMS optimizers on security log data
- Evaluate session vs. event vs. hashed feature representations
- Benchmark against chronos-sec honeypot results
- Non-stationarity analysis (concept drift across campaign phases)
- Kill chain cross-phase prediction: can agents learn that recon predicts execution?

## Open Design Question — Attack Type Encoding

The attack_type head (Head 1) currently uses **ordinal compression**: 8 categorical types mapped to a single float in [0, 1] via `index / 7`. This creates a false distance metric — MSE loss treats brute_force→credential_stuffing (error 0.02) as a smaller mistake than brute_force→exfiltration (error 1.0), even though these are unrelated categories. In practice, ObGD gradient capping and strong shared-trunk features mitigate this, but it's architecturally unsound.

The problem deepens at MITRE ATT&CK scale. The current 8-type taxonomy is a simplified subset; the full framework has ~200 techniques across 14 tactics, and grows with each ATT&CK release. Any encoding must handle this scale and remain stable as new techniques are added.

### Options

1. **One-hot (N neurons, cross-entropy loss)** — Standard classification. Clean separation, no false distances. But 200+ output neurons is expensive, every new technique requires retraining the output layer, and the encoding carries zero information about technique relationships.

2. **Learned embeddings (fixed-dim vector per technique)** — Each technique gets a dense vector (e.g., 16-dim) learned during training. Techniques with similar behavioral signatures converge to nearby embeddings. Scales better than one-hot, but still requires a growing lookup table and retraining when new techniques appear.

3. **Hierarchical encoding (tactic + technique, two heads)** — Encode MITRE tactic (14 categories) and technique-within-tactic separately. Mirrors ATT&CK's own structure. Tactically meaningful — confusing two techniques within the same tactic is a smaller error than confusing tactics. Scales to new techniques within existing tactics without changing the tactic head.

4. **Property-based encoding (behavioral features, not IDs)** — Encode observable attack *properties* rather than technique identity: network vs. host, lateral vs. vertical, noisy vs. stealthy, automated vs. manual, pre-auth vs. post-auth, etc. Fixed-dimension output regardless of technique count. A novel technique the agent has never seen still has recognizable properties. Most aligned with how human analysts think and with continual learning goals (generalization over memorization).

### Note: attack_stage is intentionally ordinal

Unlike attack_type, the attack_stage head (Head 2) has genuine sequential structure — the kill chain is a real progression (recon → initial_access → execution → persistence → exfiltration). Confusing adjacent stages is a smaller conceptual error than confusing distant ones, so the ordinal encoding's distance metric is meaningful here rather than arbitrary. Attackers can skip stages (e.g., stolen credentials → straight to post-auth host recon), but skipping stages doesn't break the ordering — it just means not every attack traverses every stage. Stages are assigned per-event based on campaign phase, so parallel kill chains (recon on host A while exfiltrating from host B) are already handled correctly.

### Current Decision

Keep ordinal compression for Phase 6 experiments. The 8-type taxonomy is a stepping stone; investing in one-hot now is throwaway work if the eventual answer is option 3 or 4. The ordinal baseline also provides a comparison point for whatever encoding replaces it. Revisit before Phase 8 (NetFlow) when the attack taxonomy will need to expand.

## Phase 7 — Streaming Server (Future)

Internet-facing service that serves composed streams to remote agents. Wraps SecurityGymStream with a network protocol (gRPC/WebSocket), authentication, and rate limiting. Enables multiple researchers and agents to consume the same composed stream without local DB access.

## Phase 8 — NetFlow Data (Future)

Extend security-gym with benign and attack NetFlow data generation. Attack traffic will likely be encrypted (TLS/SSH tunnels), making payload inspection useless — the learning agent must detect threats from flow metadata alone (packet sizes, timing, byte counts, duration, flags). This is an interesting test of whether continual learning agents can pick up on subtle distributional signatures in metadata when content is opaque.

- NetFlow v5/v9 or IPFIX collector and parser
- Benign flow generation (normal web browsing, DNS, software updates, etc.)
- Attack flow generation (C2 beacons, exfiltration over encrypted channels, lateral movement)
- Flow feature extractor (bytes/packets per flow, duration, inter-flow timing, port entropy)
- Ground-truth labeling for flow data (time+IP matching, same as log campaigns)
- StreamComposer support for mixed log + NetFlow experiment streams
- Evaluate whether metadata-only features are sufficient for detection without payload inspection

## Phase 9 — Kernel Event Telemetry ✅

Hook the RL agent directly into the Linux kernel for real-time observation of system-level events. Moves beyond log parsing to native kernel telemetry — the agent observes syscalls, process creation, file access, and network connections as they happen. This is the path toward an agent that can detect and respond to threats at the OS level rather than after the fact in log files.

- [x] eBPF-based event collection daemon (`server/ebpf_collector.py`, BCC tracepoints)
- [x] eBPF event parser and orchestration wrapper (`attacks/collection/ebpf_collector.py`)
- [x] eBPF labeling fix — kernel events during attack windows correctly labeled malicious via CampaignLabeler
- [x] All campaign YAMLs updated with `ebpf: {enabled: true, baseline_seconds: 30}`
- [x] Benign eBPF baseline collection script (`scripts/collect_ebpf_baseline.py`)
- [x] BUILD.md updated with BCC install, sudoers, V2 snapshot procedure
- [x] Composition configs updated for v2 databases (benign_v2.db, campaigns_v2.db)
- [x] Install BCC on Isildur (manual .deb install for kernel 5.10)
- [x] Sudoers rules for researcher (eBPF collector, pkill, python3)
- [x] Fix BPF compilation for Debian 11 / BCC 0.18 (kernel includes, `bpf_probe_read_kernel` for task_struct)
- [x] Fix orchestrator: Ed25519 key, sudo/nohup ordering, SSH transport keepalive
- [x] Collect benign eBPF baseline (997 events from ~1 hour manual collection)
- [x] Re-run all 7 campaigns with eBPF collection — 48,520 events (24,774 malicious, 23,746 benign)
- [x] Validate v2 labels — 5 PASS, 1 SKIP, 3 FAIL (all known/expected: eBPF spot-check, temporal order, session coherence)
- [x] Fix label validator crash (check 5: target array consistency — `collect_numpy` returns list of dicts, not numpy array)
- [ ] Create ISILDUR_READY_V2 snapshot on Frodo
- [x] Re-compose experiment streams from v2 databases — 4 streams with eBPF kernel events
- [x] Enrich eBPF event lines: PPID + parent_comm on process events, UID on network events
- **Extended benign eBPF baseline** — 24+ hour collection from Isildur covering cron jobs, log rotation, Docker health checks, diurnal patterns, with synthetic benign traffic (legitimate SSH sessions, web browsing through nginx). **Critical for Phase 13a v2 env:** current benign eBPF is only 997 events from 1-hour manual collection; structured channels will be sparse during benign periods without this, biasing the agent to associate eBPF activity with attacks. Re-compose experiment streams after collection to populate benign_v3.db with eBPF events.
- Attack campaigns that generate kernel-level telemetry (privilege escalation, rootkits, fileless malware)
- ~~Periodic kernel state summary as text~~ → superseded by Phase 13a structured eBPF channels (timestamp_delta encodes event rate natively)
- ~~Real-time streaming from kernel to agent (low-latency path, not log-based)~~ → addressed by Phase 13b LSM enforcement path
- ~~Integration with existing log + NetFlow streams for multi-modal observation~~ → addressed by Phase 13a hybrid observation space
- ~~Evaluate agent performance on kernel events vs. log-only vs. combined~~ → Phase 13a benchmark: v1 (text) vs v2 (hybrid)

## PyPI Publication

Publish `security-gym` to PyPI as a `0.x` alpha package (API may change). Packaging audit completed — source code and config are ready, only build artifacts need refreshing.

**Already done:**
- `pyproject.toml` metadata (description, classifiers, license, keywords, URLs)
- Hatch build config targets `src/security_gym` only (attacks/server/scripts excluded from wheel)
- CLI entry point (`security-gym` → download/list commands)
- Gymnasium env auto-registration via entry point
- Optional dependency extras (alberta, attacks, collection, dev, all)
- No hardcoded paths — all defaults overridable

**Remaining steps:**
- [x] Add `src/security_gym/py.typed` marker (empty file for type checker discovery)
- [x] Delete stale `dist/` (v0.1.0 wheels, missing 9 source files added since)
- [x] Bump version if needed (`git tag --sort=-v:refname | head -5` to check) — already at v0.3.0
- [x] Rebuild: `python -m build` — v0.3.0 wheel verified
- [x] Test install from wheel in clean venv, verify imports + CLI + `gym.make()`
- [x] GitHub Actions publish workflow (OIDC trusted publishing: build → TestPyPI → PyPI on `v*` tags)
- [x] Configure `testpypi` and `pypi` environments in GitHub repo settings (trusted publisher)
- [x] Publish to TestPyPI (v0.3.0 test, v0.3.1 full pipeline)
- [x] Publish to PyPI — v0.3.1 live at https://pypi.org/project/security-gym/

## Phase 9b — Redis CVE-2022-0543 Attack Module

Added `redis_lua_escape` attack module — exploits the Debian-specific Lua sandbox escape in Redis (CVSS 10.0) for unauthenticated RCE. Three-stage attack: Redis enumeration (INFO, CONFIG, DBSIZE, CLIENT LIST), Lua sandbox escape via `EVAL` + `package.loadlib()`, and post-exploitation system commands. Raw TCP/RESP protocol (no new dependencies). Six command profiles (system_info, user_enum, network_enum, redis_enum, persistence, full_recon).

- [x] `redis_lua_escape` attack module (`attacks/modules/redis_lua_escape.py`)
- [x] RESP protocol helpers (encode, read, command) — inline, ~80 lines
- [x] Campaign configs: `redis_exploit_only.yaml` (standalone), `redis_killchain.yaml` (recon → Redis → SSH pivot)
- [x] Tests: registration, RESP encoding, command profiles, dry-run, mocked execute, campaign YAML loading (30 total, all pass)
- [x] `server/BUILD.md` updated with Redis setup and CVE-2022-0543 documentation
- [x] Install Redis on Isildur (`apt install redis-server`, bind 0.0.0.0, protected-mode no)
- [x] Create ISILDUR_READY_V3 snapshot on Frodo
- [x] Run `redis_exploit_only` and `redis_killchain` campaigns against Isildur
- [x] campaigns_v2.db now 60,468 events (30,436 malicious, 30,032 benign) — +~12K from Redis campaigns
- [x] Labels validated: 5 PASS, 1 SKIP, 3 FAIL (all pre-existing/expected: eBPF spot-check, temporal order, session coherence)
- [x] Campaign YAMLs updated from `en0` (macOS) to `enp3s0` (Hopper/Linux) for all 8 aliased-strategy configs
- [x] Re-compose experiment streams with Redis attack data — completed as part of Phase 10 recompose (campaigns_v2.db already included Redis campaigns, labeled as web_exploit/execution/discovery by MITRE stage)

## Phase 9c — Multi-Server Benign eBPF Collection

Extend benign eBPF kernel telemetry from a 1-hour single-server manual collection (997 events) to 24-hour multi-server collections. Without this, v2 structured eBPF channels are sparse during benign periods, biasing the agent to associate eBPF activity with attacks.

**Sources:** 3 Debian 13.4 servers collected for 24 hours each: 9600baud (public web), hopper (lab/GPU), frodo (hypervisor). Combined data scrubbed to match isildur/192.168.2.201.

**Key concern:** 9600baud gets real attacks — eBPF network events from attacker IPs must be filtered.

- [x] `collect_ebpf_baseline.py` — allow omitting `--source` (create fresh DB), add `--ssh-port`
- [x] `build_benign.py` — `MaliciousFilter` accumulates IPs from filtered auth/web events
- [x] `build_benign.py` — `_carryover_ebpf()` filters `ebpf_network` events from malicious IPs
- [x] `build_benign.py` — `--ebpf-source` supports multiple values (`action="append"`)
- [x] Tests: 13 new tests for IP tracking, eBPF filtering, multiple sources, report counts
- [x] `server/BUILD.md` — Debian 13 eBPF setup section
- [x] Install BCC + kernel headers on 9600baud, hopper, frodo (Debian 13.4, BCC 0.31)
- [x] Configure sudoers on each server (`/etc/sudoers.d/ebpf_collector`)
- [x] Run 24-hour eBPF collection on all 3 servers (2026-03-21/22) — 3,243,383 total events
  - frodo: 2,355,832 events (`data/ebpf_frodo.db`) — hypervisor, VMs, high file/process activity
  - 9600baud: 785,473 events (`data/ebpf_9600baud.db`) — public web server, real internet traffic
  - hopper: 102,078 events (`data/ebpf_hopper.db`) — lab/GPU server, quieter baseline
- [x] Rename `build_benign_v3.py` → `build_benign.py`, add `--base-db` incremental mode, PII scrub on eBPF carryover, SHA256 hash in report
- [x] Build benign_v4.db from v3 base + eBPF from 3 servers: 11,159,241 events (7.9M logs + 3.24M eBPF), 5.8 GB, all checks PASS
- [x] Compose and validate v4 experiment streams (with 24.2% eBPF downsampling):
  - exp_7d_brute_v4.db: 4.9M events (4.87M benign, 26K malicious), 1.9GB
  - exp_30d_heavy_v4.db: 21.5M events (20.9M benign, 610K malicious), 8.5GB
  - exp_90d_v4.db: 63.2M events (62.7M benign, 550K malicious), 25GB (named exp01_90d_v4.db until the 2026-08-02 rename)
  - exp_365d_realistic_v4.db: 257.7M events (255.8M benign, 1.86M malicious), 101GB
- [x] Update CLAUDE.md with new eBPF event counts
- [x] Publish v4 dataset to Zenodo (DOI: 10.5281/zenodo.19482383) — but see "Dataset Publication Defect" below (2026-07-26): the 7d/30d/90d stream archives in that deposit are stale; corrected by v4.1 ([10.5281/zenodo.21763493](https://doi.org/10.5281/zenodo.21763493), 2026-08-03)

## Phase 10 — Benign Data Rebuild (v3)

Rebuild the benign dataset from scratch to eliminate personal data belonging to a third-party organization (staff names, phone numbers, and organization names in URL query parameters) that survived the original hostname scrub. The prior Zenodo record was deleted.

- [x] Create `scripts/build_benign.py` (originally `build_benign_v3.py`) — generic, reproducible build tool accepting any server log tarballs via `--source NAME:PATH`
- [x] 9-stage pipeline: Prep → Extract → Parse → Filter → Scrub → Insert → eBPF carryover → Sort → Verify → Report
- [x] Malicious traffic filtering: web attacks (path traversal, SQLi, XSS, JNDI, RFI, scanner UAs, exploit paths, suspicious methods) + auth attacks (failed password, invalid user, preauth close, max auth attempts)
- [x] PII scrubbing via external JSON config (`--scrub-config`) or `--no-scrub` for logs without PII; case-insensitive replacements; default config maps all sources to campaign target (`isildur` / `192.168.2.201`) with `.internal` TLD domains (2027-01-01: the built-in default was removed; the mapping is kept outside the repository and one of `--scrub-config` or `--no-scrub` is now required)
- [x] Hostname regex support for common-word hostnames that need contextual syslog-header-only replacement (can, dallas)
- [x] Update all 4 composition configs (`benign_v2.db` → `benign_v3.db`)
- [x] Automated verification: PII absence, attack content absence, source distribution, temporal order, all-benign check
- [x] Build report JSON (`data/build_benign_report.json`) with full audit trail for methodology reproducibility
- [x] Temporal sort stage — re-orders all events by timestamp after multi-server merge, rebuilds sequential IDs
- [x] Build complete: 4 servers (can, dallas, isildur, sak) → 7,915,858 events (4.96 GB), all 5 checks PASS
- [x] Re-compose experiment streams from benign_v3.db + campaigns_v2.db (sequentially to avoid OOM on 24GB system)
  - exp_7d_brute.db: 140K events (114K benign, 26K attack), 6 campaigns, 101MB
  - exp_30d_heavy.db: 1.0M events (494K benign, 509K attack), 284 campaigns, 643MB
  - exp_90d.db: 1.9M events (1.4M benign, 475K attack), 277 campaigns, 1.3GB (named exp01_90d.db until the 2026-08-02 rename)
  - exp_365d_realistic.db: 9.4M events (7.8M benign, 1.6M attack), 897 campaigns, 6.5GB
  - All 4 streams validated: temporal order PASS, label consistency PASS, session coherence PASS
- [x] Publish v3 dataset to Zenodo
- [x] Update README / CITATION.cff with new DOI

## v0.3.3 Release (2026-03-07)

GitHub release and Zenodo archival of software and datasets.

- [x] Pre-release PII audit of all datasets (campaigns_v2.db, experiment streams, benign_v3.db) (Correction 2027-01-01: the audit covered server identities only and did not detect client IP addresses, login names, or email addresses; see "Data Privacy Incident" below)
- [x] Scrub SSH key fingerprint from campaigns_v2.db (replaced with synthetic)
- [x] Recompress campaigns_v2.db.zst and benign_v3.db.zst for release
- [x] Create DATASET_README.md with schema docs, quick start, and citation
- [x] GitHub release v0.3.3 — triggers Zenodo software archive (DOI: 10.5281/zenodo.18810298)
- [x] Separate Zenodo dataset deposit — 6 .zst files (502MB total)
- [x] Update CITATION.cff, README.md, .zenodo.json, ROADMAP.md, TODO.md with new DOIs
- [x] Tests: 233 passed, lint clean, no dependency vulnerabilities

## Docs Correction (2026-04-22)

- DOI audit: routed all generic "dataset" references in README.md, DATASET_README.md, and CLAUDE.md to the Zenodo **concept DOI** (always resolves to latest version). Version-specific DOIs (v3, and v4: 19482383) retained for reproducibility citations. Software DOI (18810298) unchanged. (Correction 2026-08-03: the DOI first used was not the dataset concept DOI; docs now use the correct concept DOI 18901541 — see CHANGELOG.)
- Stream event-count sync: the security-gym paper draft (`research-assistant/mypapers/security-gym/drafts/v3.md` §5.2) carried stale/rounded per-stream totals that disagreed with DATASET_README.md. Queried the shipped v4 DBs directly to establish ground truth — DATASET_README is canonical. Updated the paper table to match (7d: 4,891,541 / 25,980; 30d: 21,511,208 / 609,520; 90d: 63,212,997 / 549,787; 365d: 257,654,256 / 1,857,178).

## Dataset Publication Defect — Stale v4 Stream Archives (2026-07-26)

Read-only validation on hopper confirmed that the v4 dataset deposit (Zenodo [10.5281/zenodo.19482383](https://doi.org/10.5281/zenodo.19482383), mirrored at HuggingFace `j-klawson/security-gym-v4`) contains stale archives for the 7d, 30d, and 90d streams. The archives were compressed from a small morning-of-2026-03-22 composition (140,315 / 1,103,255 / 1,996,031 events; 2.9–5.1% of the final streams) that predates the evening recomposition which produced the final v4 databases (4,891,541 / 21,511,208 / 63,212,997 events). Hash identity (Zenodo MD5 and HuggingFace LFS SHA-256 both match the local archives) proves the published copies are the stale ones; the live databases on hopper hold the correct final streams and are unmodified. The 365d archive is very likely genuine (frame-reported size byte-identical to the live database, nanosecond-identical mtime, Zenodo MD5 match) pending a full decompress-and-count. Local `.zst` archives were deleted after measurement. All locally produced results (Exp 13, rule-agent benchmarks, rlsecd runs) used the live databases and are unaffected; only downloaders of the published archives are affected. Full evidence, timeline reconstruction, and per-file verdicts: `data/provenance/V4_ARCHIVE_STALENESS_20260726.md`. Remediation checklist: TODO.md "V4 Published-Archive Remediation".

Remediation (2026-07-26, provenance report Section 9): the three archives were regenerated from the live databases (`zstd -T0 -19 --long=27`) and each round-trip verified by full decompress-and-count (exact match to the live streams; fresh sizes 163,895,433 / 719,156,975 / 2,122,545,681 bytes). The published `benign_v4.db.zst` and `campaigns_v2.db.zst` were downloaded from Zenodo, MD5-matched against the deposit, and content-verified against the live databases (11,159,241 / 60,468 events), upgrading their freshness evidence from mtime-only to content-level proof; the verified copies are retained in `data/`. `data/croissant.json` now carries real checksums for all six distribution entries and corrected sizes. The HuggingFace mirror was corrected the same day (commit fd4bcfb6, replacing the three LFS objects and uploading the corrected `croissant.json` and dataset card; the uploaded LFS SHA-256s were verified against the fresh archives via the HuggingFace API). Outstanding: corrected Zenodo version under the concept DOI, the deferred 365d decompress-and-count, version-DOI citation updates, and the downstream-consumer audit.

Remediation progress (2026-08-02): the 90d stream files were renamed from the `exp01_` to the `exp_` prefix locally and in publication metadata, and the HuggingFace mirror file was renamed via server-side LFS copy (commit c301d90b; sha256 and size API-verified unchanged), so the archive now publishes as `exp_90d_v4.db.zst`. A corrected Zenodo version 4.1 draft was assembled under the concept DOI with reserved version DOI [10.5281/zenodo.21763493](https://doi.org/10.5281/zenodo.21763493). All six archives are re-uploaded fresh rather than carried over, as an end-to-end identity check: five archives plus `DATASET_README.md` are uploaded and their Zenodo-displayed MD5s match the verified manifest, with the two base archives matching the 19482383 deposit MD5s (server-side proof of byte-identity with the previous version). Metadata carries version `4.1`, the restored keyword set (`cybersecurity` typo fixed), the three supplemented-by relations, and `Obsoletes -> 10.5281/zenodo.19482383`. Publication is gated on the fresh 365d recompress from the live database (in progress) and its streaming byte-identity verification, which will simultaneously close the deferred 365d verification.

Remediation completed (2026-08-03): dataset version 4.1 published at [10.5281/zenodo.21763493](https://doi.org/10.5281/zenodo.21763493) under concept DOI [10.5281/zenodo.18901541](https://doi.org/10.5281/zenodo.18901541), superseding and obsoleting 19482383. All seven files were re-uploaded fresh and every server-side MD5 matches the locally verified manifest; the two base archives match the 19482383 deposit MD5s, proving byte-identity with the previous version. The 365d stream ships as a fresh recompress (8,667,436,107 B, MD5 493fb4d1254b4aedf39450205a09631e) verified byte-identical to the count-verified live database; its MD5 differs from the superseded copy (different compression settings), so the 19482383 365d archive remains "very likely genuine" but content-unverified, a question now relevant only to the downstream audit. Version-DOI references were updated across croissant.json, DATASET_README.md, README.md (including stale mirror and deposit size figures), and the HuggingFace card (commit ed46e035). Remaining: the downstream-consumer audit of the stale 7d/30d/90d downloads.

Companion-paper citation corrected (2026-08-08): the HuggingFace card attributed the companion paper to the NeurIPS 2026 Evaluations & Datasets Track, a submission that was withdrawn. The paper was accepted at the Continual Reinforcement Learning Workshop at RLC 2026 (Montreal, 2026-08-15), which is non-archival and issues no proceedings or DOI. The card now carries the Lawson and Malik byline, the workshop venue, the OpenReview PDF link, an explicit statement that the paper must not be cited as a conference publication, and a redirect of dataset citations to the v4.1 DOI (HF commit c0b9543b). The pointer to a numbered section of the paper was dropped, as it could not be verified against the camera-ready. A second commit (c8916bad) removed the `paperswithcode_id` frontmatter field, which advertised an index entry that no longer resolves. The erroneous attribution was confined to the hub card; the Zenodo 4.1 record, croissant.json, DATASET_README.md, README.md, and CITATION.cff never carried it. The card is now tracked in-repo at `data/HF_DATASET_CARD.md` to prevent further hub-versus-repo drift.

## Dataset Publication Defect — Stale v3 Stream Archives (2026-08-31)

A pre-deletion audit of `data.old/` found that the v3 dataset deposit carries the same defect class as the v4 deposit above, predating it by eighteen days and undocumented until now. The four stream archives were compressed from small morning-of-2026-03-04 compositions (archives written 08:01 to 08:02; decompressed frame sizes 13,819,904 / 281,206,784 / 254,820,352 / 890,892,288 bytes for the 7d, 30d, 90d, and 365d streams) that predate the afternoon recomposition producing the final v3 stream databases (13:51 to 15:05; 105,881,600 / 673,599,488 / 1,385,906,176 / 6,925,238,272 bytes). All six local archives MD5-match the Zenodo record, so the published copies are the stale ones. The two base archives are genuine: `benign_v3.db.zst` decompresses byte-identical to the local `benign_v3.db` (MD5 `db08ea929f3488ed304bb9c930900a48`), and `campaigns_v2.db.zst` is byte-identical to the copy in `data/` that was content-verified during the v4 remediation. The local `exp_7d_brute.db` still matches the MD5 recorded in the v4 staleness report (`3743327301d64f04bbbbe8fd96e392a8`), so the final v3 streams on disk are unchanged since the 2026-07-26 measurements.

Disposition (2026-08-31): the final v3 stream databases, the never-published v1 `campaigns.db`, and the deprecated `exp01_90d.cache_h256.npz` feature cache were the only surviving copies anywhere; they were moved from `data.old/` into `data/` before `data.old/` was deleted. The working-tree deletion of `data/build_benign_report.json`, an artifact of the earlier directory move, was restored from git (byte-identical to the `data.old/` copy). Everything else in `data.old/` was verified replicated (hash-identical in `data/`, recoverable from git history, or MD5-matched against the Zenodo deposit) before deletion. Exposure parallels the v4 case: local results are unaffected, and only downloaders of the v3 deposit's stream archives are affected. v3 is superseded by v4.1; open items are tracked in TODO.md "V3 Deposit Stream-Archive Staleness".

Diagnosis completed (2026-09-01, report: `data/provenance/V3_ARCHIVE_STALENESS_20260831.md`): the published archives were downloaded from the record, MD5-verified, decompressed, and counted. They are not truncated v3 streams but wholesale the v2-era streams: 26,178 / 509,542 / 475,125 / 1,644,222 events on the benign_v2 epoch (2023-07-24), matching the documented v2 recomposition sizes exactly, against final v3 streams of 140,315 / 1,003,075 / 1,921,159 / 9,410,946 events on the benign_v3 epoch (2012-12-30). The reconstruction: the morning-of-2026-03-04 recompose from the v2 databases (run to pick up the event_type and session-enrichment parser fixes) wrote the stream databases at 08:01 to 08:02; the archives were cut from those files; the afternoon Phase 10 recomposition from benign_v3 overwrote them at 13:54 to 15:05; the archives were never regenerated. The v4 incident of 2026-03-22 is therefore a repeat of an established failure mode, not a one-off. Two consequences: the v2-era streams survive only inside the published archives (payload MD5s recorded in the report), and, since the streams derive from benign_v2, the generation the v3 clean rebuild replaced, the deposit must be assessed for content the rebuild was intended to exclude (priority follow-up in TODO.md). The report also closes the v4 report's open byte-level comparison: the stale v4 7d payload is summary-identical but not byte-identical to the final v3 `exp_7d_brute.db`.

## Data Privacy Incident: Published Datasets Withdrawn (2027-01-01)

Every published dataset version was found to contain personal data, and all were withdrawn from public access. The v3 stream archives had been generated from a superseded source that held server logs from a third-party organization (the stale-archive defect described above). In v4.0 and v4.1 the benign web logs carry unmasked client IP addresses, and some events carry login names and email addresses: the scrubbing step replaced server identities only, and the pre-release checks tested only for those server-identity strings. Published statements that the data were PII-scrubbed, anonymized, or free of personal data were incorrect and have been corrected in README.md, `data/DATASET_README.md`, `data/HF_DATASET_CARD.md`, and `data/croissant.json`.

State as of 2027-01-01: file access on the Zenodo dataset records and on the v0.3.3 software record is restricted, and the HuggingFace mirror is private. The repository history was rewritten and force-pushed the same day, which removed the script and the replaced strings from every commit and changed every commit hash. The GitHub release carrying the v3 archives and a draft release carrying v1-era databases are deleted. PyPI holds the 0.6.3 wheel and sdist and the 0.6.2 wheel, and nothing else: every version from 0.3.1 to 0.6.1 was deleted entirely and the 0.6.2 sdist was deleted, because the earlier source distributions carried material that should not have been published. TestPyPI holds 0.6.3 only. Deleted version numbers and file names cannot be reused, so the next release needs a version above 0.6.3. Version 0.6.3 was released on 2027-01-01 with the corrected README (software DOI 10.5281/zenodo.25867790). In the repository, a legacy scrub script that embedded real hostnames of the third party was removed, the test fixtures that used such a hostname now use example.com names, the `security-gym download` command reports that the datasets are temporarily unavailable and exits non-zero, the source distribution is restricted to an explicit allowlist, and the scrub mapping that `scripts/build_benign.py` carried as a built-in default (real server hostnames, domains, and IP addresses) was moved to a configuration file outside the repository.

Audit record: `data/provenance/PRIVACY_AUDIT_20261229.md` gives the counts, by class, of personal data in the published v3 stream archives and the local v4 sources. Beyond client IP addresses and login names it found third-party email addresses in request URLs and referers and, pending review, email-form strings in user agents and `syslog`, person-like query parameters, and phone-like patterns. The 365-day v4 stream, the published v4.0, v4.1, and HuggingFace archives themselves, and `benign_v3.db` were not scanned.

Next: a cleaned release (v4.2) that excludes unsuitable source logs, pseudonymizes client IP addresses consistently, scrubs login names and email addresses in every column, and passes a pre-release gate (PII scan of all columns, comparison of each decompressed archive with its source database, and a manifest of SHA-256 hashes, sizes, and event counts). Items are in TODO.md "Data Privacy Incident and Cleaned Release v4.2". The download channel is decision D14 and remains open.

## CI Correction — Ruff Default Rule-Set Drift (2026-08-08)

The `lint` job had been failing on every push since 2026-07-26 (seven consecutive runs) while `test` and `security` passed. The failure was tooling drift, not a code regression. `pyproject.toml` declared `[tool.ruff]` with only `target-version` and `line-length`, never a rule selection, and the `[dev]` extra specified `ruff>=0.4.0` with no upper bound. CI resolved ruff 0.16.1, which widened ruff's implicit default selection beyond the historic `E4`/`E7`/`E9`/`F` to include `I`, `UP`, and subsets of `RUF`, `BLE`, `SIM`, `PERF`, `FURB`, and `S`, yielding 188 errors on source unchanged since the last green run: 67 `UP017`, 51 `RUF059`, 20 `I001`, 20 `RUF100`, 8 `BLE001`, and 22 others. The local environment held ruff 0.15.4, so the failure was invisible outside CI.

Diagnosis was confirmed by installing ruff 0.16.1 in a scratch environment and running `ruff check src/ tests/ attacks/ --select E4,E7,E9,F`, which returned zero errors. The fix is configuration-only, with no source edits: the enforced rule set is now declared explicitly as `select = ["E4", "E7", "E9", "F"]`, and the dev pin is bounded to `ruff>=0.16.1,<0.17` so CI and local development resolve compatibly. Verified clean under both 0.16.1 (the version that failed) and 0.16.2 (what the new bound resolves to).

Deferred, as a deliberate decision rather than an upgrade side effect: the 94 findings from the `I` (import sorting) and `UP` (pyupgrade, predominantly `timezone.utc` → `datetime.UTC`) families are entirely safe-autofixable and are candidates for adoption. The remaining families fit the codebase poorly — `BLE001` flags the intentional broad `except Exception` handlers in the attack modules, and `RUF059` is dominated by unused tuple unpacking in tests.

## Phase 11 — Report Action / SOC Escalation (Future)

Add a `report` action (ACTION_REPORT = 6, expanding Discrete(6) → Discrete(7)) that simulates the agent escalating an event to a SOC analyst. Unlike `block`/`isolate` which are immediate and autonomous, `report` models the real-world path of filing an incident report and waiting for a human analyst to investigate and remediate.

**Mechanics:**
- Agent takes `report` action on a suspicious event → starts a "resolution timer" (configurable delay in events or wall-clock seconds, simulating SOC response time)
- During the delay, the attack continues — the agent still observes events and can take other actions
- After the delay, if the reported IP was truly malicious, the SOC "resolves" the incident: the attacker's IP is blocked and any persistence is cleaned up (events from that campaign cease)
- If the reported IP was benign, the SOC dismisses the report (no effect, mild penalty for false report)
- Resolution removes the attacker's source IP from the stream entirely (simulating the SOC stopping the attack at the network/host level)

**Reward design:**
- Correct report on malicious: large delayed positive reward when SOC resolves (higher than autonomous block, since SOC resolution is more thorough — cleans up persistence, not just blocks IP)
- False report on benign: negative penalty (wasted SOC time), but less than blocking benign traffic (no service disruption)
- Report cost: small immediate negative reward (SOC analyst time is a finite resource — prevents spamming reports)
- Key tradeoff: report is the *best* response to a real attack (thorough resolution) but has high latency — the agent must decide whether to block immediately (fast but incomplete) or report and wait (slow but complete)

**Why this matters:**
- Models the real-world SOC workflow — most security agents don't act alone, they escalate
- Creates a meaningful temporal credit assignment problem — the reward is delayed by the SOC response time
- Bridges to the autoresearch oracle pipeline — the "SOC analyst" can eventually be the fine-tuned LLM oracle
- Tests whether SARSA can learn to prefer delayed-but-larger rewards over immediate-but-smaller ones (report vs. block)

**Implementation:**
- [ ] Add ACTION_REPORT = 6, expand action space to Discrete(7)
- [ ] Report queue: track reported IPs with timestamps, configurable resolution delay
- [ ] SOC resolution logic: remove attacker from stream after delay (filter by campaign_id to catch session pivots)
- [ ] Reward table entries for report on malicious/benign
- [ ] `reward_config` keys: `report_cost`, `report_resolve_reward`, `false_report_penalty`, `soc_response_delay`
- [ ] Tests for report timing, resolution, false reports, multiple concurrent reports
- [ ] Update rlsecd action mapping for report action

## Phase 13 — Hybrid Observation Space & eBPF LSM (Future)

Restructure the observation space to reflect how security signals are actually consumed in production SOC tooling. Log channels (auth_log, syslog, web_log) stay as raw text — that's what analysts read in Splunk/Elastic. eBPF kernel channels switch from text to structured numeric arrays — mirroring Tetragon/Tracee/Falco JSON output that SOC platforms consume programmatically. New eBPF LSM hooks add security-decision-point signals that tracepoints can't provide, and create a path to kernel-level enforcement for Step 4a SARSA control.

**Motivation:** The current eBPF text format (`"2026-03-18T12:00:00Z execve pid=1234 ppid=1200 uid=0 comm=bash"`) is an artificial lossy step. These events are born as typed C structs in kernel space — the collector already has `event.pid`, `event.ppid`, `event.uid` as integers before flattening to text. No human reads eBPF events as raw text; SOC analysts consume them through structured dashboards. The agent wastes representational capacity learning to parse text that was never text to begin with.

### Phase 13a — Structured eBPF Observation Channels ✅

Convert the three eBPF text channels to fixed-width numeric arrays. No new kernel work required — restructures data that's already collected.

**Observation space change:**
```python
# Text channels (unchanged) — human-readable logs
"auth_log":         Text(max_length=max_chars)
"syslog":           Text(max_length=max_chars)
"web_log":          Text(max_length=max_chars)

# Structured eBPF channels — sliding window of N events × M fields
"process_events":   Box(shape=(tail_events, 8))
    # [log_delta, pid, ppid, uid, syscall_type, comm_hash, parent_comm_hash, tree_depth]
"network_events":   Box(shape=(tail_events, 7))
    # [log_delta, pid, uid, syscall_type, dst_ip_hash, dst_port, comm_hash]
"file_events":      Box(shape=(tail_events, 6))
    # [log_delta, pid, uid, syscall_type, flags_int, path_hash]

# System stats (unchanged)
"system_stats":     Box(shape=(3,))

# Agent's own control state and addressable targets (0.6.0, both on by default)
"defense_state":    Box(shape=(6,))
    # [n_blocked, n_throttled, is_isolated, current_src_blocked,
    #  current_src_throttled, seconds_since_last_change]
"target_slate":     Box(shape=(target_slate_size, 3))
    # [addr_hash, is_blocked, is_throttled]
```

`log_delta` = `log(1 + dt_seconds)` since previous event in that channel (log-scaled for gradient stability). String fields hashed via mmh3 with per-field seeds (SEED_COMM=0, SEED_IP=1, SEED_PATH=2) to prevent cross-channel aliasing. Process events include `tree_depth` derived from pid/ppid ancestry.

**Implementation:**

- [x] `StructuredRingBuffer` — circular numpy buffer with O(1) append and chronological snapshot (`envs/structured_buffer.py`)
- [x] `ebpf_encoding.py` — mmh3 hashing with per-field seeds, syscall enum, flag bitmask, log-scaled deltas, per-channel row extraction
- [x] `SecurityLogStreamHybridEnv` — subclass with hybrid text + structured observation space, process tree depth tracking, per-channel timestamp deltas (`envs/log_stream_env_hybrid.py`)
- [x] Hybrid mode registered as `SecurityLogStream-Hybrid-v0` alongside `SecurityLogStream-Text-v0`. Legacy `SecurityLogStream-v1` / `SecurityLogStream-v2` IDs were briefly retained as deprecated aliases in 0.4.0 and removed in 0.4.1.
- [x] `SecurityGymStream` `structured=True` mode — same hybrid observation in batch/streaming adapter
- [x] Tests: 288 passing (47 new: ring buffer, encoding, hybrid env integration, adapter structured mode)
- [x] Read structured fields from existing `parsed` JSON column in EventStore — no schema changes needed
- [ ] Benchmark: compare agent training on Text mode vs Hybrid mode on same experiment stream

**Data prerequisite resolved:** v4 experiment streams include 3.24M benign eBPF events from 24-hour multi-server collections (Phase 9c). eBPF events now dominate event volume (~93% of all events), providing dense kernel telemetry during both benign and attack periods. Text-vs-Hybrid mode benchmarks are now feasible.

### Phase 13b — eBPF LSM Hooks

Add BPF LSM programs to the collector to capture security decision events at the kernel enforcement layer. LSM hooks fire at the point where the kernel decides whether to allow or deny an operation — after path resolution, permission checks, and credential evaluation. This is strictly more informative than tracepoints, which only see syscall arguments before the kernel acts.

**Kernel prerequisite:** Isildur (Debian 11, kernel 5.10) supports BPF LSM but likely needs `CONFIG_BPF_LSM=y` and `lsm=...,bpf` boot parameter. Requires kernel reconfig or boot param change → new ISILDUR_READY_V4 snapshot.

**New LSM hooks (prioritized by security-gym value):**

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

**New observation channel:**
```python
"lsm_events":      Box(shape=(tail_events, 9))
    # [timestamp_delta, hook_type, pid, ppid, uid, capability_bits,
    #  target_inode, object_hash, decision]
```

`hook_type` enum maps LSM hook names to integers (0=bprm_check, 1=file_open, 2=socket_connect, ...). `decision` is 0=allowed in observation mode; in control mode (Step 4a), it becomes the agent's previous enforcement decision for that hook, closing the perception-action loop.

**Enforcement path (bridges to rlsecd Step 4a):**

BPF LSM programs can return `-EPERM` to deny operations. This creates a direct mechanism for the SARSA control demon: instead of simulating `block`/`throttle` by dropping log events, the agent's action is compiled into a BPF map that the LSM hook reads in real-time. The kernel itself enforces the agent's decisions. This is the path from `rlsecd --gym` (simulated defense) to `rlsecd --live` (kernel-enforced defense).

**Implementation:**

- [ ] Check `CONFIG_BPF_LSM` on Isildur: `cat /boot/config-$(uname -r) | grep BPF_LSM`
- [ ] Enable BPF LSM if needed (boot param or kernel reconfig)
- [ ] Create ISILDUR_READY_V4 snapshot on Frodo
- [ ] New `BPF_LSM` C program strings in `server/ebpf_collector.py` — P0 hooks first
- [ ] LSM event struct: `lsm_event_t` with hook_type, pid, uid, capability, inode, decision fields
- [ ] Perf buffer + callback for LSM events (`_on_lsm`)
- [ ] LSM event parser in `src/security_gym/parsers/`
- [ ] `lsm_events` structured channel in env + adapter
- [ ] EventStore source type: `ebpf_lsm`
- [ ] Campaign labeling: LSM events labeled by same time+IP window matching as existing eBPF events
- [ ] Re-run campaigns with LSM collection enabled (campaigns_v3.db)
- [ ] Collect benign LSM baseline (24h) for normal capability checks, file opens, binary execution patterns
- [ ] Tests: LSM observation space, hook type enum, enforcement map read/write
- [ ] Enforcement map prototype: BPF hash map (`blocked_pids`, `blocked_inodes`) readable by LSM hooks, writable from userspace — proof-of-concept for Step 4a live control

### Phase 13 Dependencies & Ordering

- **13a is independent** — can start immediately, uses existing data, no kernel changes
- **13b depends on kernel config** — needs Isildur access for BPF LSM verification
- **13a should complete before Phase 6 experiments** — hybrid obs space is the representation the agent should be evaluated on
- **13b enforcement prototype feeds into rlsecd Step 4a** — the BPF enforcement map is the mechanism SARSA uses for live control
- **Phase 11 (Report Action) is independent** — can be developed in parallel with Phase 13

### Open Design Questions

1. **Hash collision strategy**: xxhash32 has ~1/4B collision rate. At the scale of Linux command names (~few thousand) and file paths (~few thousand unique during a campaign), collisions are negligible. But should we use a consistent hash→embedding lookup that the agent learns, rather than feeding raw hash values as floats?

2. **tail_events default**: Text channels use `tail_lines=500`. For structured channels, each "event" is a fixed-width row, so memory is predictable. Higher values (1000–2000) give the agent more temporal context without the truncation issues of text channels. Need to benchmark memory and training speed.

3. **Backward compatibility**: Hybrid mode registered as `SecurityLogStream-Hybrid-v0` alongside `SecurityLogStream-Text-v0`. Legacy `SecurityLogStream-v1` / `SecurityLogStream-v2` IDs were removed in 0.4.1. The Text→Hybrid migration in rlsecd needs the adapter to support both modes directly.

4. **LSM hook granularity**: P2 hooks (mount, inode_link, inode_rename) generate high event volume on normal systems. May need filtering (e.g., only log mount operations outside known mount points, only log inode operations on sensitive paths). This filtering logic lives in the BPF C program to avoid flooding the perf buffer.

## Phase 14 — eBPF Benign-Data Validity (BLOCKED)

Investigation (2026-06-05) into whether an RL agent can actually learn attack structure from the eBPF channels. The current benign-eBPF pipeline does not support this as intended, and the defect specifically threatens the eBPF ablation that anchors the kernel-telemetry contribution (Exp 13: 60% MAE reduction, Cohen's d=2.577 (figure under review; see `specs/README.md` OI-INDEX-4)). Log-only results (session F1 0.979) do not use eBPF ancestry or sessions and are not implicated by defects 1 to 6; defect 7 touches the log channels only marginally (1.43% of Log4Shell web requests).

**STATUS: BLOCKED** on a separate bug (found 2026-06-05) that must be resolved before this work resumes. See TODO.md Phase 14 for the action checklist and open decisions.

Six defects, with code evidence. Defects 1 to 3 were identified 2026-06-05 and concern the composed corpus; defects 4 and 5 were identified 2026-08-09 and concern the collector itself, so they are baked into every eBPF collection to date and would be reproduced by any re-collection that runs the current daemon. Defect 7 (numbered to match TODO.md, where defect 6 is a manifestation of defect 1) was identified 2026-11-07 and concerns the labeler.

1. **Sessionization asymmetry (label leakage).** Kernel events have no native session. The composer fabricates a per-campaign session only for attack eBPF (`data/composer.py:226-237`, keyed on the attacker IP), while benign eBPF stays NULL and collapses to a single "unknown" pseudo-session (process and file events carry no `src_ip`). A session-level scorer can separate benign from attack on the key structure alone, independent of kernel behavior.

2. **Cross-server ancestry breakage.** `scripts/build_benign.py` merges eBPF from frodo, hopper, and 9600baud with unnamespaced `pid`/`ppid`. The `tree_depth` feature (Phase 13a, derived from a single pid-keyed depth tracker in `envs/log_stream_env_hybrid.py:167-170`) is therefore corrupted for benign events by cross-host PID collision, while single-host attack campaigns retain valid chains. Any "ancestry helps" effect is confounded with host-of-origin.

3. **Distributional realism.** Three heterogeneous hosts stacked and timestamp-cycled do not reproduce any single host's kernel-event distribution; the benign baseline is a statistical chimera.

4. **Byte-reversed IPv4 addresses on `connect` events (collector fixed 2026-08-28; shipped data unchanged).** `_ip_str` serialized the address with `struct.pack("!I", addr)`, but BCC decodes the `u32 daddr` field in host byte order, so the network-byte-order address read from `sin->sin_addr` is emitted reversed. The destination port on the same line is correct because it applies the compensating idiom (`struct.unpack("!H", struct.pack("H", event.dport))`, `:300`); the address was never given the equivalent treatment. Observed in `campaigns_v2.db`: `dst=3.0.18.172:8080` is the Log4Shell container at `172.18.0.3`, and `113.2.168.192` is `192.168.2.113`. The parser derives `src_ip` from this field for network events (`parsers/ebpf.py:87-89`), so the corruption propagates into the DB column that drives both time-plus-IP labeling and the environment's IP-keyed blocklist. Six of the eight distinct connect addresses in `campaigns_v2.db` are reversed; the other two (`0.0.0.0`, `8.8.8.8`) are invariant under byte reversal and therefore hide the defect. Fixed 2026-08-28 by packing `"=I"` (native), which reproduces the original byte sequence and is correct on either host endianness, with regression tests over non-palindromic addresses in `tests/test_ebpf_collector.py`. The fix applies only to future collections: all six published artifacts still carry reversed addresses, quantified per artifact in `data/provenance/EBPF_IP_BYTE_ORDER_20260828.md`. Existing collections still need either re-collection or a documented reversal pass, and a reversal pass cannot recover the `accept` addresses missing under defect 5.

5. **`accept` events carry no peer address.** The `sys_enter_accept4` probe submits `pid`, `uid`, and `comm` only, never reading `upeer_sockaddr` (`server/ebpf_collector.py:156-166`), and `_on_accept` emits no `dst=` field (`:306-312`). This is structural rather than a formatting slip: at syscall entry the kernel has not yet filled the peer address, so capturing it requires an entry/exit probe pair with the pointer stashed in a BPF hash map keyed on `pid_tgid`. The consequence is that inbound connections, the direction that carries attacker identity, are the direction with no address. In `campaigns_v2.db` all 619 malicious `ebpf_network` events are `accept` events with a NULL `src_ip`, and all 603 addressed events are `connect` events labeled benign. The network channel therefore contains no correctly-addressed malicious event at all: every malicious network label rests on time-window matching alone, and no IP-keyed block can ever suppress one. This also qualifies the claim under defect 1 that `ebpf_network` is the clean control case; its benign events do pass the learner gate, but on a byte-reversed address.

7. **Window-based labeling misattributes kernel events (audit 2026-11-07).** The labeler (`attacks/collection/labeler.py:120-127`) tests time-window membership plus attacker-address membership, and labels addressless events on the window alone. Kernel events break both halves. Attack-caused connections to non-attacker addresses are labeled benign: in `campaigns_v2.db`, 86 of 602 addressed `ebpf_network` events are unambiguously attack-caused (80 Log4Shell JNDI callbacks, 6 payload-download DNS lookups) and 436 including the nginx proxy hops, with none of the 602 labeled malicious; since the composer loads only malicious-labeled rows, these never reach a composed stream. Conversely, host activity inside a window inherits the malicious label: unrelated background is at most 0.51% of a malicious kernel channel, but system-service reactions are 22.70% to 47.56% and need pid-ancestry attribution. A small log-channel effect also appears (5 of 350 Log4Shell requests labeled benign, 1.43%). The proposed direction is a process-ancestry labeler for kernel events, a composer that carries attack-caused events regardless of label, and a semantic validator check; the corpus policy (relabel, drop, or document) is undecided. Evidence: `data/provenance/KERNEL_LABEL_AUDIT_20261107.md`.

Direction: diagnose before re-collecting. Defects 4 and 5 are collector bugs and must be fixed before any re-collection, otherwise the replacement corpus inherits them; they do not require the re-collection decision to be settled first. Defect 4 is now fixed in the daemon (2026-08-28), which removes it from the preconditions but changes nothing about the shipped corpus; defect 5 remains open and is the harder of the two, needing an entry/exit probe pair. Namespace PIDs per source, replace the synthetic per-campaign session with a process-tree-rooted session applied symmetrically to benign and attack eBPF, then re-run Exp 13. If most of the effect survives, the corpus is salvageable and re-collection is a realism upgrade; if it collapses, re-collection is mandated and the collapse is itself a finding. The gold-standard fix is a single-host collect-with-attacks (e.g., 30 days), which removes the cross-server merge and the eBPF-transplant path entirely, but it must run on a host that is both coherent and realistically busy. Isildur is a frozen, near-idle Debian 11 VM, so coherence versus workload-realism is the central tension (a long idle collection would make attacks trivially separable). Candidate hosts: Isildur plus a synthetic realistic workload, or a new dedicated realistic target VM.

**Update (2026-11-08 to 2026-11-09).** The diagnose-first direction above is superseded by D3 (decided 2026-11-08): re-collect on Isildur with all sources, logs and kernel, recorded together, retire the three-host merge, and release under a new dataset DOI; the busy-host workload is generated in the lab (2026-11-09). Next step (planned 2026-11-09): validate the specification set and start the re-collection in two parallel tracks. Engineering proceeds now on decided requirements (collector to CORPUS-R-024, separability check on the legacy streams, D20 fact-finding, recorder and registration skeleton, non-release shakedown captures); the author reviews the specifications in the order that gates collection (OI-INDEX-1 and 2; D20, D13, and the D3 workload sub-item; D15; then the SPEC-ENV and SPEC-BENCH decisions, none of which alters capture). No capture counts as a release candidate until D13, D20, and the workload sub-item are decided and the separability check exists. Checklist in TODO.md "Specification Review and Re-collection, Split into Two Tracks".

**Direction (2026-12-29; not a register verdict).** The re-collection becomes a standing capture rather than a single run. Isildur operates for months as a server with realistic services, a second machine generates all benign, hostile-background, and attack traffic, and the recorder keeps every source at full rate, including system load. The corpus grows as a set of immutable recordings: a new attack is scripted as a scenario package, captured against the standing target, and added to a later release. Three reasons drive the change. Labels come from the generator's own registrations, not from inspection of content as in the legacy benign build; shared processes and system reactions still need D20. Lines recorded in place need no re-timing, scrubbing, or address rewriting, so what the agent reads is what a real host wrote. Attacks executed inside the capture leave no splice for a learner to detect. Synthesizing telemetry was reconsidered and rejected again: a synthesized line has no process behind it and cannot be attributed.

The target is deliberately not modeled on any deployment host. The daemon is meant to run on any server, where only the log files and the kernel telemetry are common and their contents vary with the services; variation in services and load is therefore what the corpus should supply. Several targets built from one definition with different service sets are under consideration for this purpose, one host per stream and never merged. Sequence: capture infrastructure; target and generator build; a shakedown of a few days (non-release); the D20, D13, D15, D4, and D3 sub-item verdicts on measured numbers; the standing capture; streams cut on demand. The environment refactor proceeds in parallel. Checklist in TODO.md "Capture Redesign".

## Corpus Defect — Log-Channel Text Leakage (2026-11-19)

Reported by a course project trained on `exp_30d_heavy_v4`; reproduced and extended in `data/provenance/TEXT_CUE_AUDIT_20261119.md` and recorded as SPEC-CORPUS defect 9. The composer re-times the `timestamp` column but not the time inside `raw_line`, so in-line month (`auth_log`, `syslog`), year, and timezone (`web_access`) carry each class's capture time and are perfect labels within their sources; attacker addresses share the lab prefix `192.168.2.`, absent from every benign log line; and the benign `auth_log` holds no failed login because `MaliciousFilter` removed them. The log channels, previously described as unaffected by the corpus defects, therefore admit shortcut separation for any learner that reads raw text. The date and address cues are repairable by normalization or a composer fix; the failed-login asymmetry is not repairable in the legacy corpus and becomes a requirement on the corrected capture (D3). Whether recorded log-only results (session F1 0.979) depend on these cues is untested. A second external report (ECE 5831 term project, reproduced 2026-12-08 on the 30d, 90d, and 365d streams; audit note Section 9) measured cues that survive masking of dates and addresses: the failed-login asymmetry, the syslog hostname `isildur` (absent from benign `syslog` in the 30d and 90d streams because those 325 lines are a Debian installer log, a format with no hostname field), and the `python-requests` user agent of the Log4Shell module (0 benign `web_access` lines in the 30d and 90d streams). The composer fix to the in-line time is now a definite item with an equality-to-column acceptance check, not conditional on a spec correction. Action items in TODO.md "Log-Channel Text Leakage".

## Phase 15 — State Space & Control Benchmark (Publication Blocker, 2026-08-19)

Feedback at the RLC 2026 Continual RL workshop (Montreal, 2026-08-15) placed two requirements ahead of publication: the environment must expose a state space (the agent's own control state, not only the host's telemetry), and it must ship control baselines under a fixed protocol. Phase 12 depends on both. A third item, the action-space semantics below, was found while auditing the environment against that feedback rather than raised at the workshop. Action items are in TODO.md under "State Space — Defense-State Observability", "Control Benchmark — Protocol, Metrics, and Learning Baselines", and "Action Space — Control Semantics".

**State space (implemented 2026-08-19, on by default 2026-08-28).** The observation carried the host's telemetry and nothing about the agent's own control state; `blocked_ips`, `throttled_ips`, `is_isolated`, and `events_dropped` were reachable only through the `info` dict, which also carries the ground-truth labels. An operator would run `fail2ban-client status` or `iptables -L`. An opt-in `defense_state` channel (`defense_state_obs=True`, default-off) now reports that state: text mode renders command-style status output, hybrid mode encodes the same facts as `Box(6)`, and the `current_src` field reports whether the source of the current event is already under a control, which is what makes de-escalation decidable from the observation rather than from agent memory. Every field is agent-caused, so the channel is ground-truth-blind. Now on by default (`defense_state_obs=True`). Open: what else belongs in the state, and whether the query-based alternative is pursued.

**Action space (implemented 2026-08-28).** Every stateful action bound to the current event's `src_ip`, which forecloses most of the stream: 93.50% of `exp_30d_heavy_v4` events carry no source address, 99.9% of those are eBPF, and `ebpf_file` alone is 94.6% of them. The share is structural (an `openat` has no peer address), so it cannot be reduced by parsing harder. The action now carries a `target`: 0 is the current event's source, 1..N name a slot in an observable slate of addresses seen anywhere in the stream, with controlled addresses pinned so a blocked host stays releasable under `"drop"` visibility. Reward now reflects effect (an action that changed nothing scores 0.0) and a targeted action is graded on the target's last observed label. Correction (2026-11-08): neither rule holds as implemented. `step()` grades the action on the next visible event rather than the event acted on, a targeted action can be graded on a label the agent has not yet observed, and re-applying `throttle` or `block_source` to an already-controlled address is paid in full; see TODO.md "Action Space" and `specs/SPEC-ENV.md` ENV-R-130 and ENV-R-150. Default `target_slate_size=64`, sized from the corpus. Remaining action-space defects: `isolate` is still absorbing, and the `Box(1)` risk score is still unrewarded by default.

**Contract.** `rlc2026-camera-ready` pins the state the workshop camera-ready described. That paper is non-archival, so the defaults moved rather than hiding behind opt-in flags; every previous behaviour is reconstructible with constructor arguments.

**As found on 2026-08-19, before 0.6.0: the action space was graded but frequently inert.** Every stateful action binds to the current event's `src_ip` (`envs/log_stream_env.py:433-451`), and the reward is computed from the action and the ground-truth label alone (`:390-431`) without checking that the defense state changed. On the shipped streams, 93.50% of `exp_30d_heavy_v4` events and 95.40% of `exp_7d_brute_v4` events carry no source IP, so on the large majority of steps a block is a no-op that is nonetheless paid at its full value (+1.0 on malicious, -1.0 on benign). Two further defects compound this: `unblock` cannot be reached at all under the default `block_visibility="drop"`, because a blocked IP never becomes the current event again, and `isolate` is absorbing, with no path back short of `reset()` on a stream that never terminates. The `Box(1)` risk component is unrewarded by default (`include_risk_reward=False`), so half of the Dict action carries no signal.

**The benchmark is a detection benchmark.** The baselines table reports per-event classification metrics; no learning agent has been scored on control, no control metrics (containment, time to containment, collateral, recovery) exist, and no evaluation protocol is pinned in the repository.

**Evaluation guardrails (2026-12-06).** Five guardrails from Arp et al. (USENIX Security 2022) now bind the protocol (`specs/SPEC-BENCH.md` Section 9, BENCH-R-070 to BENCH-R-074): no one-class construction and per-source reporting, base-rate-aware metrics, a same-basis non-learning baseline, no in-stream calibration or non-causal normalization, and an explicit non-adaptive threat model. The existing rlsecd threshold protocol does not meet BENCH-R-073 (OI-BENCH-6); items in TODO.md.

**Ordering.** The target-binding decision comes first, since the reward-effect coupling, the `unblock` default, and the choice of control metrics all follow from it. Phase 11 (`report` action, `Discrete(6)` to `Discrete(7)`) either lands before the action space is frozen or is explicitly deferred. The defense-state observability question (TODO.md, 2026-08-15) is promoted from open design question to blocker, as it determines what a control agent can condition on. Phase 14 (eBPF benign-data validity) remains blocked independently and continues to gate eBPF-channel claims.

## Phase 16 — Host Health (Candidate, 2026-12-13)

A direction raised by the author on 2026-12-13 and not yet decided: give the agent a view of the host's condition and an observable account of what its actions cost. Today `system_stats` is a constant (D4, open) and the availability cost of a control is read from the ground-truth class of the events it affects (ENV-R-160, ENV-R-170), which no deployed host has. Action items and the register verdicts they wait on are in TODO.md under "Host Health".

Three additions, in dependency order:

1. **Host-utilization series in `system_stats`** (D4 option a). CPU, memory, and disk recorded on the reference target by the one recorder, host-wide and per cgroup, through benign and attack periods. Depends on D4 and on the recorder work of Phase 14's re-collection (D3). Gated by the separability check, since utilization on a quiet host is a label.
2. **Service-health signal.** An observable, delayed, unattributed indicator per service, computed by the defense layer from the benign activity its controls suppress, offered as an observation and as a reward term selectable through the reward overlay. Depends on D9, D7, D8, the D11 consequence models, and a workload that drives real services (D3 sub-item).
3. **Fault scenarios.** Disk fill, memory exhaustion, and service stop as registered scenario packages scheduled in the campaign plan. Depends on D20 (a fault is a third attribution class) and D13.

**Why it is recorded now.** The Isildur re-collection captures every source once. Utilization and fault scenarios cost little to add to that capture and cannot be added to it afterwards, so the capture-side decisions (D4, the D3 workload sub-item, D20) are needed before the campaign plan is written, even if the environment-side work is deferred. On 2026-12-29 the author confirmed that system load must be captured during benign and attack traffic; its use as an observation channel remains D4.

**Constraints.** The recorded freeze stands: no feature lands before its verdict. Replayed utilization does not respond to the agent, so this phase supports prediction of host health on recorded streams and does not make health controllable. The environment stays single-agent and single-host, and adversary adaptation stays a non-goal (`specs/README.md` Section 4). The purpose statement (OI-INDEX-1) would need to be widened beyond "under attack" for this phase to be in scope.

**Ordering.** After Phase 15's reward-alignment fixes (ENV-R-150) and with Phase 14's re-collection for the capture side; the service-health signal lands with the D11 process-level consequence models, which places it on the same side of the first protocol freeze as they are (register "Sequencing").

## Phase 12 — Analysis & Publication (Future)

Results analysis, dataset release, and dissertation integration.

- Statistical analysis of learning curves across optimizers
- Publication-quality figures via alberta-framework analysis tools
- Public dataset release (log streams with ground-truth labels; the releases to date were not anonymized, see "Data Privacy Incident")
- Dissertation chapter: security-gym as an Alberta Plan Step 6/8 domain
