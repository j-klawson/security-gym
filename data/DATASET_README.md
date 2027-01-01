# Security-Gym Dataset: Labeled Linux Log Streams for Continual Learning

Ground-truth-labeled Linux server log and eBPF kernel event streams for cybersecurity continual learning research. Designed for use with the [security-gym](https://github.com/j-klawson/security-gym) Gymnasium environment.

> **Availability and privacy notice (2027-01-01).** The files described in this document are not publicly downloadable. File access on the Zenodo dataset records is restricted and the HuggingFace mirror is private, pending a cleaned release (v4.2). Versions 4.0 and 4.1 contain personal data that was not scrubbed: client IP addresses, login names, and email addresses in the benign logs. The scrubbing step replaced server identities only (hostnames, domains, and server IP addresses). Statements in earlier copies of this document that the data were PII-scrubbed were incorrect. This repository copy is newer than the copy inside the version 4.1 deposit.

## Overview

These datasets contain real benign server traffic mixed with scripted attack campaigns executed against a purpose-built vulnerable Linux server. All events are stored in SQLite databases with WAL mode, sorted by timestamp, and labeled with ground truth (benign/malicious, attack type, campaign ID, MITRE ATT&CK stage).

All files are compressed with [Zstandard](https://facebook.github.io/zstd/). Decompress with `zstd -d <file>.zst`.

## Files

### Source Databases

| File | Compressed | Decompressed | Events | Description |
|------|-----------|-------------|--------|-------------|
| `benign_v4.db.zst` | 434 MB | 5.8 GB | 11,159,241 | Real benign server traffic (auth.log, syslog, nginx) + 3.24M eBPF kernel events from 3 servers. Server hostnames and server IPs normalized to a single target host. Not scrubbed: client IP addresses, login names, and email addresses (see the notice above). |
| `campaigns_v2.db.zst` | 4.2 MB | 41 MB | 60,468 | 10 campaign runs from 9 configurations, across 5 attack types, with log + eBPF kernel events. 30,436 events labeled malicious; see [Campaigns](#campaigns). |

### Pre-Composed Experiment Streams

Composed from `benign_v4.db` + `campaigns_v2.db` using StreamComposer with Poisson-scheduled attack insertion and 24.2% eBPF downsampling (chosen to approximate a single busy host's kernel event rate). Ready for direct use with `SecurityGymStream` or either observation mode (`SecurityLogStream-Text-v0`, `SecurityLogStream-Hybrid-v0`). eBPF events dominate volume: 97.51% of `exp_30d_heavy_v4` events are ebpf_file/process/network, with ebpf_file alone accounting for 90.77%. Only 2.49% of events come from log sources, and 93.50% of all events carry no source IP, since file and process syscall events have no peer address to record.

| File | Compressed | Decompressed | Events | Malicious | Campaigns | Duration |
|------|-----------|-------------|--------|-----------|-----------|----------|
| `exp_7d_brute_v4.db.zst` | 156 MB | 1.9 GB | 4,891,541 | 25,980 | SSH brute force only | 7 days |
| `exp_30d_heavy_v4.db.zst` | 686 MB | 8.5 GB | 21,511,208 | 609,520 | Mixed, heavy attack rate | 30 days |
| `exp_90d_v4.db.zst` | 2.0 GB | 25 GB | 63,212,997 | 549,787 | Mixed, moderate rate | 90 days |
| `exp_365d_realistic_v4.db.zst` | 8.1 GB | 101 GB | 257,654,256 | 1,857,178 | Mixed, realistic rate | 365 days |

## Attack Types

| Type | MITRE ATT&CK | Description |
|------|--------------|-------------|
| `brute_force` | T1110.001 | SSH password brute force (paramiko) |
| `credential_stuffing` | T1110.004 | SSH credential stuffing with unique credential pairs |
| `discovery` | T1046 | SYN port scanning (scapy) |
| `web_exploit` | T1190 | Log4Shell (CVE-2021-44228) JNDI injection; Redis Lua sandbox escape (CVE-2022-0543) |
| `execution` | T1059.004 | Post-authentication Unix shell command execution |

## Campaigns

`campaigns_v2.db` is the recorded output of nine campaign configurations run against the target VM. Six configs are single-phase (one attack module each); three chain multiple phases. The database carries ten campaign IDs because `recon_only` was run twice, and the first of those runs was aborted after 18 seconds (0 attempts recorded, 1 event); it is retained for provenance and should be excluded from analysis.

| Campaign ID | Configuration | Phases | Malicious events |
|---|---|---|---|
| `campaign_f1e3fd24735f` | Recon Only (aborted run) | recon | 1 |
| `campaign_4be8af976748` | Recon Only | recon | 77 |
| `campaign_9d867320ecdd` | SSH Brute Force Only | ssh_brute_force | 3,494 |
| `campaign_0bd8f6b12d53` | Log4Shell Only | log4shell | 300 |
| `campaign_1194b24e7e9b` | Credential Stuffing Only | credential_stuffing | 3,079 |
| `campaign_d950c97bd4e5` | Post-Auth Execution Only | ssh_post_auth | 1,684 |
| `campaign_220423a6360f` | Recon to SSH to Log4Shell | recon, ssh_brute_force, log4shell | 9,898 |
| `campaign_e269a921f580` | Full Kill Chain | recon, credential_stuffing, ssh_post_auth | 6,241 |
| `campaign_c8f0bc4d91c2` | Redis Lua Sandbox Escape Only | redis_lua_escape | 947 |
| `campaign_8197f8bcbf31` | Redis Kill Chain | recon, redis_lua_escape, ssh_post_auth | 4,715 |
| | | **Total** | **30,436** |

Full per-campaign metadata (start and end times, MITRE mappings, per-phase attempt and success counts, module parameters) is in the `campaigns` table of the same database.

### Label composition

Of the 60,468 events, 30,436 are labeled malicious and 30,032 are labeled benign. The benign half is not a benign traffic baseline. Campaign collection captures every event on the target host inside the campaign window (plus a 60-second buffer on each side and a 30-second eBPF baseline), and the labeler marks an event malicious only when it matches an attacker IP within an attack phase. Everything else captured in that window is labeled benign, and much of it is the measurement apparatus itself: the BCC collector compiling its BPF program at startup accounts for 7,639 of the 19,456 benign `ebpf_file` events, with further contributions from the `pkill` that stops the collector, the `sudo` that launches it, and the SSH sessions used to retrieve the logs. The realistic benign baseline is supplied by `benign_v4.db` when experiment streams are composed; use the pre-composed streams above rather than `campaigns_v2.db` alone if a representative benign distribution matters.

### Known limitations

- **Total capture is short.** All ten campaigns were recorded in two sessions: eight on 2026-03-01 between 22:00 and 23:04 UTC, and the two Redis campaigns on 2026-03-06 between 18:20 and 18:31 UTC. The corpus represents roughly 75 minutes of wall-clock activity, replayed and redistributed by `StreamComposer` to build the multi-day streams.
- **Exploit outcomes are deterministic.** Credential attacks never succeed (0 of 76 brute-force attempts, 0 of 50 credential-stuffing attempts) because the credential lists are fabricated. Exploitation always succeeds (350 of 350 Log4Shell attempts, 4 of 4 Redis attempts, 6 of 6 post-auth logins, the last using valid credentials). The dataset therefore contains no partially successful or failed exploitation, and only 8 successful SSH authentications in total.
- **Kill-chain phase progression is scripted.** Phases advance on a timer, not as a consequence of the preceding phase succeeding.
- **Two campaign configs carry an incorrect ATT&CK tactic.** `full_killchain` and `redis_killchain` label the `recon` phase `TA0043` (Reconnaissance) in the `mitre_tactics` column, while `recon_only` and `recon_ssh_log4shell` label the identical T1046 SYN scan `TA0007` (Discovery). T1046 (Network Service Discovery) belongs to Discovery; the `TA0043` values are wrong. The `attack_type` and `attack_stage` columns used for training are unaffected.
- **eBPF network events have two collector defects.** IPv4 addresses on `connect` events are byte-reversed (a `dst` of `3.0.18.172` is really `172.18.0.3`), and `accept` events carry no peer address at all, so all 619 malicious `ebpf_network` events have a NULL `src_ip` and were labeled by time window alone. Neither defect affects log-derived events or the `is_malicious` labels, but IP-level analysis of the `ebpf_network` channel is not supported by this data. The byte-order defect was fixed in the collector on 2026-08-28, after this dataset was built; **every published artifact still carries it**, and reading those addresses correctly requires reversing the octets. See "Reading byte-reversed eBPF addresses" below.

## Event Sources

- `auth_log` — SSH authentication, PAM sessions
- `syslog` — system daemon messages
- `web_access` — nginx/apache access logs (Combined Log Format)
- `web_error` — nginx/apache error logs
- `journal` — systemd journal entries (JSON)
- `ebpf_process` — kernel process exec/exit events (includes ppid + parent_comm)
- `ebpf_network` — kernel connect/accept events (includes uid)
- `ebpf_file` — kernel file open/unlink events

## Schema

```sql
CREATE TABLE events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp     TEXT NOT NULL,       -- ISO 8601 UTC
    source        TEXT NOT NULL,       -- event source (see above)
    raw_line      TEXT NOT NULL,       -- original log line or eBPF event text
    parsed        TEXT,                -- JSON parsed fields

    -- Ground truth
    is_malicious  INTEGER,             -- 0=benign, 1=malicious
    campaign_id   TEXT,                -- attack campaign identifier
    attack_type   TEXT,                -- see attack types above
    attack_stage  TEXT,                -- MITRE ATT&CK stage
    severity      INTEGER,             -- 1-5

    -- Session linkage
    session_id    TEXT,
    src_ip        TEXT,
    username      TEXT,
    service       TEXT
);
```

## Quick Start

```bash
pip install security-gym
```

```python
from security_gym import SecurityGymStream

# Stream events from a dataset
stream = SecurityGymStream("exp_7d_brute_v4.db", speed=0)  # full speed
for obs, info in stream:
    print(obs["auth_log"])  # ring-buffered text channels
    print(info["is_malicious"])  # ground truth
```

## Baselines

Evaluated on `exp_30d_heavy_v4.db` (1M steps, all 5 attack types):

| Agent | Precision | Recall | F1 | Mean Reward |
|-------|----------:|-------:|---:|------------:|
| pass-only | 0.000 | 0.000 | 0.000 | -0.073 |
| random | 0.003 | 0.665 | 0.005 | -3.985 |
| threshold(5) | 1.000 | 0.005 | 0.011 | -0.084 |
| keyword | 0.987 | 0.013 | 0.025 | -0.073 |
| rlsecd (MLP) | 0.979 | 0.979 | 0.979 | — |

See `examples/` in the [source repository](https://github.com/j-klawson/security-gym) for runnable baseline agents.

## Labeling Methodology

### Attack labeling (campaigns_v2.db)

Each attack campaign is executed against the target VM by the campaign orchestrator, which records the start time, end time, and source IPs for every attack phase. The `CampaignLabeler` then labels collected events using **time-window + source-IP matching**:

1. An event is labeled **malicious** if its timestamp falls within a phase's time window AND its `src_ip` matches one of that phase's attacker IPs.
2. Events with no `src_ip` (e.g., syslog daemon messages during an attack window) match on time window alone.
3. eBPF kernel events use the identical labeler — there is no separate labeling path for kernel telemetry.

Malicious events receive five ground truth fields: `is_malicious=1`, `campaign_id`, `attack_type`, `attack_stage`, and `severity` (1-5). Benign events have `is_malicious=0` with the remaining fields NULL.

### Benign data filtering (benign_v4.db)

Real server logs are filtered to remove attack traffic before inclusion as benign data. The `MaliciousFilter` applies:

- **Web rules** (auth.log, web_access, web_error): path traversal, SQL injection, XSS, JNDI injection, shell access, RFI, known exploit paths, scanner user-agents, suspicious HTTP methods
- **Auth rules** (auth_log): failed passwords, invalid users, authentication failures, preauth disconnects, max auth attempts exceeded
- **IP tracking**: source IPs from filtered events are accumulated and used to filter eBPF network events from the same IPs during eBPF carryover

Syslog and eBPF process/file events pass through unfiltered — they contain no attacker-identifiable content in benign baseline collections.

### Scrubbing (server identity only)

Scrubbing in version 4.1 and earlier covers server identity only: server hostnames, domain names, and server IP addresses are normalized to a single target host (`isildur` / `192.168.2.201`) so all benign and attack data appears to originate from one server. Replacement is case-insensitive and applied across all event sources. It does not cover the parties who connected to the servers: client IP addresses, login names, and email addresses in the benign logs were not scrubbed, and remain in the log text and in the columns derived from it (including `src_ip` and `username`). The data therefore contain personal data and must not be redistributed.

### Validation

The `validate_labels.py` script runs 9 automated checks:

| # | Check | Description |
|---|-------|-------------|
| 1 | Label consistency | `is_malicious=1` requires non-NULL attack_type/stage/severity; `is_malicious=0` requires NULL |
| 2 | Raw line spot-checks | Regex patterns per attack_type against sampled malicious events |
| 3 | Campaign boundaries | All malicious events fall within their campaign's start/end times |
| 4 | Campaign type cross-validation | Event attack_type matches campaign's declared type |
| 5 | Target array consistency | SecurityGymStream round-trip: NaN masking, array shape |
| 6 | Attack type distribution | Actual proportions vs composition config weights (WARN-only) |
| 7 | Temporal order | Events sorted by timestamp (monotonically non-decreasing by id) |
| 8 | No unlabeled events | `is_malicious` is never NULL |
| 9 | Session coherence | All events in a session share the same `is_malicious` label |

### Known data quality

- **campaigns_v2.db**: 24 temporal order violations (multi-server import boundary) and 3 mixed-label sessions (labeler edge cases at phase boundaries). These are in the source campaigns only — composed experiment streams are clean because StreamComposer re-sorts by timestamp.
- **benign_v3.db / benign_v4.db**: Zero temporal order violations (build script sorts after multi-server merge).
- **Check 2 limitation**: Raw line spot-checks cannot pattern-match eBPF kernel event lines (file opens, process exits). These events are correctly labeled by time+IP matching but fail the regex-based spot-check.

### Reading byte-reversed eBPF addresses

Every artifact in this release carries byte-reversed IPv4 addresses on `ebpf_network` `connect` events, in both the `raw_line` `dst=` field and the derived `src_ip` column. The collector packed a host-byte-order value as network byte order, reversing the octets; the destination port on the same line is correct, as are all addresses derived from log sources (`auth_log`, `web_access`, `web_error`). The defect was fixed in the collector on 2026-08-28, after this data was built, so it affects the published corpus and not future collections.

To read an affected address, reverse the octets:

```python
def unreverse(ip: str) -> str:
    return ".".join(reversed(ip.split(".")))

unreverse("3.0.18.172")     # -> "172.18.0.3"   (the Log4Shell container)
unreverse("113.2.168.192")  # -> "192.168.2.113"
```

Two consequences to be aware of when using the data as published:

- Addresses that are palindromic under octet reversal (`0.0.0.0`, `8.8.8.8`) are unaffected and look correct, which is why the defect survives casual spot-checking.
- The same host appears under two identities depending on channel: `192.168.2.113` in `auth_log`, `113.2.168.192` in `ebpf_network`. Any analysis that joins the log and kernel channels on IP, or that evaluates per-IP blocking in the Gymnasium environment, must normalize first.

Per-artifact affected-event counts and the full root-cause analysis are in the repository at `data/provenance/EBPF_IP_BYTE_ORDER_20260828.md`.

## Data Provenance

- **Benign traffic**: Collected from 4 personal Linux servers (can, dallas, isildur, sak) running standard services (SSH, nginx, syslog). 7,915,858 log events. Hostnames, domains, and server IPs scrubbed to a single normalized target. Not scrubbed: client IP addresses, login names, and email addresses.
- **Benign eBPF**: 24-hour baseline collections from 3 Debian 13 servers (frodo: 2,355,832 events; 9600baud: 785,473; hopper: 102,078). 3,243,383 total kernel events.
- **Attack traffic**: 10 scripted campaigns executed against a purpose-built Debian 11 VM (Isildur) with intentionally vulnerable services (OpenSSH, Log4Shell via Docker, Redis CVE-2022-0543). 60,468 events (30,436 malicious) labeled via time-window + source-IP matching.
- **eBPF kernel events**: Collected via BCC tracepoints (`sys_enter_execve`, `sched_process_exit`, `sys_enter_connect`, `sys_enter_accept4`, `sys_enter_openat`, `sys_enter_unlinkat`) on the target VM during both benign baseline collection and attack campaigns.

## Citation

The dataset has a Zenodo **concept DOI** ([10.5281/zenodo.18901541](https://doi.org/10.5281/zenodo.18901541)) that always resolves to the latest version, and a per-version DOI for reproducibility (v4.1: [10.5281/zenodo.21763493](https://doi.org/10.5281/zenodo.21763493)). Cite the version-specific DOI in papers. As of 2027-01-01 the records remain citable, but file access on them is restricted.

A HuggingFace mirror of the three smaller composed streams (7d, 30d, 90d, totaling 2.8 GB compressed) was hosted at [huggingface.co/datasets/j-klawson/security-gym-v4](https://huggingface.co/datasets/j-klawson/security-gym-v4) for low-friction reviewer access; the mirror has been private since 2027-01-01. The 365-day stream and the underlying base databases (`benign_v4`, `campaigns_v2`) live on Zenodo only due to size. A Croissant (MLCommons 1.0) metadata file with Responsible AI fields lives both at `data/croissant.json` in this repository and at the root of the HuggingFace dataset.

```bibtex
@dataset{lawson_security_gym_dataset_2026,
  author    = {Lawson, Keith},
  title     = {Security-Gym Dataset: Labeled Linux Log and eBPF
               Streams for Continual Learning Research},
  version   = {4.1},
  year      = {2026},
  doi       = {10.5281/zenodo.21763493},
  url       = {https://doi.org/10.5281/zenodo.21763493},
  license   = {Apache-2.0}
}

@software{lawson_security_gym_2026,
  author    = {Lawson, Keith},
  title     = {Security-Gym: Gymnasium Environments for Cybersecurity
               Threat Detection with Continual Learning},
  year      = {2026},
  url       = {https://github.com/j-klawson/security-gym},
  license   = {Apache-2.0}
}
```

## License

Apache-2.0. See [LICENSE](https://github.com/j-klawson/security-gym/blob/main/LICENSE).
