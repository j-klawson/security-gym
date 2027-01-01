# Privacy Audit: Personal Data in the Published v3 Stream Archives and the Local v4 Sources

Date: the local v4 sources were scanned on 2026-12-29; the v3 stream archives were scanned in the same audit (the hand-off does not state that scan's date). This record was written on 2027-01-01.
Scope: a count-only audit of personal data in (a) the four experiment-stream archives of the v3 Zenodo dataset deposit and (b) the local v4 sources, namely the 7-day, 30-day, and 90-day v4 streams and the base database `benign_v4.db`. The audit changed no artifact. This document reports counts and classes only: it contains no hostname, organization name, account name, email address, domain, or client address, and none may be added to it.
Provenance of the figures: the scans were run in a separate audit session, whose worktree has since been removed. Sections 3 and 4 transcribe the counts that session handed over; they were not re-run for this record. Section 6 lists the figures that were re-computed independently on 2027-01-01.

## 1. The Question

Every published dataset version was documented as scrubbed of personally identifying information. The scrubbing step replaced server identities only (hostnames, domains, and server IP addresses), and its verification step tested only for those configured strings. The audit asked which classes of personal data the published v3 stream archives and the v4 sources contain, and in what quantity.

## 2. Method

1. The four v3 stream archives were downloaded from the v3 Zenodo dataset record and MD5-verified against the record. Their payload MD5s equal the values recorded in `V3_ARCHIVE_STALENESS_20260831.md`, Section 3.4, so the scanned files are the published ones.
2. All databases were opened read-only.
3. Two scanners were used. A synthetic positive control was detected by both.
4. The raw-byte scans covered the database files in full, including free pages, so content in deleted rows was in scope.
5. Matches were counted by class. No matching value was recorded.

## 3. v3 Stream Archives

The published v3 stream archives are the v2-era streams (`V3_ARCHIVE_STALENESS_20260831.md`, Section 4).

| Measure | 7d | 30d | 90d | 365d |
|---|---|---|---|---|
| Events | 26,178 | 509,542 | 475,125 | 1,644,222 |
| Benign events | 198 | 202 | 210 | 210 |
| Benign `web_access` | 154 | 158 | 163 | 163 |
| Benign `web_error` | 44 | 44 | 47 | 47 |
| Rows carrying a personal account name (`username` column and `raw_line`) | 45 | 49 | 50 | 50 |
| Rows with an internal client address | 198 | 202 | 210 | 210 |

1. All benign events come from one web server of a third-party organization. They comprise 168 distinct lines, 156 of which are present in all four streams.
2. The personal account name is a single distinct account.
3. Every benign row carries an internal client address; there are 4 distinct private addresses.
4. 24 benign rows carry a vulnerability-scanner user agent (reported without a per-stream breakdown). The error lines disclose an authentication module and file paths.
5. Zero matches were found for email addresses, phone numbers, telephone extensions, URL query strings, and the 14 organization keywords.
6. The malicious rows contain the lab host, the lab subnet, and attack-list account names only.

## 4. Local v4 Sources (scanned 2026-12-29)

All counts are for benign `web_access` rows unless stated otherwise.

| Measure | 7d | 30d | 90d | `benign_v4.db` |
|---|---|---|---|---|
| Rows | 114,335 | 493,735 | 1,446,244 | 7,898,456 |
| Distinct client IP addresses | 3,309 | 11,179 | 29,149 | 149,963 |
| Third-party login names in email form, rows | 9 | 129 | 264 | 2,687 |
| Third-party login names in email form, distinct | 1 | 4 | 5 | 8 |
| The author's own email-form login name, rows | 16 | 40 | 43 | 6,800 |
| Other login names, rows | 76 | 323 | 1,349 | 9,079 |
| Other login names, distinct | 2 | 2 | 3 | 13 |
| Third-party email addresses in request URLs, rows | 2 | 4 | 14 | 118 |
| Third-party email addresses in request URLs, distinct | 1 | 2 | 6 | 35 |
| Third-party email addresses in referers, rows | 0 | 0 | 182 | 218 |
| Third-party email addresses in referers, distinct | 0 | 0 | 2 | 10 |

1. Of the 149,963 distinct client addresses in the base database, 149,960 are public.
2. The author confirmed that the third-party login names in email form belong to real third parties. Six had successful requests. Of the 2,687 rows in the base database, 2 have a bot-like user agent.

The following classes were counted in the base database only and have not been reviewed, so they are pattern matches and not confirmed personal data:

| Class (`benign_v4.db`) | Count |
|---|---|
| Email-form strings in user agents | 43,040 rows, 50 distinct |
| Query parameter `fname` | 866 rows |
| Query parameter `emailto` | 87 rows |
| Query parameter `lname` | 16 rows |
| Query parameter `invlname` | 16 rows |
| Query parameter `to_user` | 13 rows |
| Query parameter `username` | 9 rows |
| Query parameter `authuser` | 6 rows |
| Query parameter `deptid` | 2 rows |
| Phone-like patterns in request URLs | 73 |
| Phone-like patterns in referers | 6 |
| Phone-like patterns in user agents | 23 |
| Email-form strings in `syslog` | 1,866 rows (385 distinct internal, 4 distinct external) |

Regarding the third-party organization of Section 3: 87 `web_access` rows of the base database match its strings, mostly as incidental substrings of crawler tokens, and 2 requests on 2013-06-17 name files after it. The base database holds no web rows from the third-party server that supplied the benign events of the v3 stream archives.

## 5. Not Scanned

1. The 365-day v4 stream.
2. The published v4.0 and v4.1 archives and the HuggingFace archives themselves (the scans in Section 4 used the local databases).
3. `benign_v3.db`.
4. The earlier Zenodo record, since deleted, that ROADMAP.md Phase 10 mentions.

## 6. Independent Re-Check (2027-01-01)

The following figures were re-computed for this record, with each database opened read-only and immutable, and agree with Section 4 exactly:

| Database | Benign `web_access` rows | Distinct client addresses | Of which public |
|---|---|---|---|
| `exp_7d_brute_v4.db` | 114,335 | 3,309 | 3,309 |
| `exp_30d_heavy_v4.db` | 493,735 | 11,179 | 11,179 |
| `exp_90d_v4.db` | 1,446,244 | 29,149 | 29,149 |
| `benign_v4.db` | 7,898,456 | 149,963 | 149,960 |

The event totals of Section 3 equal the totals recorded for the published archives in `V3_ARCHIVE_STALENESS_20260831.md`. No other figure in Sections 3 and 4 was re-computed.

## 7. Findings

1. The v3 stream archives contain personal data of a third-party organization: one personal account name, internal client addresses, and server details in error lines. The affected benign rows number at most 210 per stream and derive from a single web server.
2. The v4 sources contain client IP addresses at scale (149,963 distinct in the base database) and login names, including names that belong to real third parties.
3. The v4 sources also contain classes that the first description of the incident did not name: third-party email addresses in request URLs and referers, and, pending review, email-form strings in user agents and in `syslog`, person-like query parameters, and phone-like patterns.
4. None of these classes was within reach of the scrubbing step or of its verification step, both of which operate on a configured list of server-identity strings.
5. Strings of the third-party organization of Section 3 are nearly absent from the v4 base database (87 rows, mostly incidental).

## 8. Follow-Up

The work items are in TODO.md, "Data Privacy Incident and Cleaned Release v4.2". The pre-release gate there must cover every class in Section 4, including the unreviewed ones, and the artifacts of Section 5 must be scanned or excluded before any of them is relied on or released.
