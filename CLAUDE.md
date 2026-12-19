# CLAUDE.md

This file provides guidance when working with code in this repository.

## What This Is

**mAIpper** is a single-file Python CLI tool (`mAIpper.py`) for pentesters. It ingests scan output from multiple tools, queries a local LLM via **Ollama**, and writes structured **Obsidian notes** (Markdown + Canvas JSON) for use in an Obsidian vault.

Supported input formats:
- **Nmap XML** (`scans/nmap/*.xml`)
- **Nessus** (`scans/nessus/*.nessus`)
- **Burp Suite Issues XML** (`scans/burp/*.xml`)
- **Nikto** (`scans/nikto/`) — directory is created by `--init` but **is not yet parsed**; drop nikto output in `scans/misc/` instead (it is auto-detected there). See roadmap gap #5.
- **AutoRecon** (`scans/autorecon/<target>/scans/` or `--autorecon <dir>`)
- **Loot** (`scans/loot/` or `--loot <dir>`) — credentials, hashes, keys, sensitive files
- **Misc** (`scans/misc/` or `--misc <dir>`) — arbitrary tool text output for LLM interpretation

## Planned: agent-based analysis

The local Ollama analysis is planned to be replaced by an agent (Claude Agent SDK or headless `claude -p`), with parsing staying in Python. Read [`plans/agent-analysis-plan.md`](plans/agent-analysis-plan.md) before working on the analysis path (`ollama_chat`, the `build_*_ollama_prompt` builders, `validate_ai_output`).

## Running the Tool

```bash
# Basic usage — processes all scan files with full LLM analysis
python mAIpper.py

# Initialize scan directory structure + config file
python mAIpper.py --init

# Interactive mode — fast start (no LLM), analyze on demand
python mAIpper.py -i
python mAIpper.py -i --watch-interval 60
# Then in interactive mode:
#   /analyze       — process checked [x] investigation/analysis boxes
#   /analyze-full  — check all boxes then analyze everything
#   /deepdive      — cross-source correlation per host (## Cross-Source Analysis)
#   /merge         — merge duplicate host notes (IP note + hostname note)

# Single Nmap file
python mAIpper.py --xml scans/nmap/internal.xml

# Skip AI, skip canvas, custom vault output dir
python mAIpper.py --no-ollama --no-canvas --vault MyNotes

# Skip specific parsers
python mAIpper.py --no-nessus --no-burp --no-autorecon --no-loot --no-misc

# Remote Ollama instance, different model
python mAIpper.py --ollama-url http://10.10.10.5:11434 --model llama3:8b

# Export to Excel (requires openpyxl)
python mAIpper.py --excel

# Force re-analysis of all files (ignore incremental state)
python mAIpper.py --reanalyze

# Hallucination mitigation tuning
python mAIpper.py --temperature 0.1    # lower = less creative (default: 0.15)
python mAIpper.py --skip-validation    # bypass post-processing validator

# Verbose / debug logging
python mAIpper.py -v      # INFO
python mAIpper.py -vv     # DEBUG
```

Dependencies beyond stdlib:

```bash
pip install requests          # required
pip install openpyxl          # required only for --excel
pip install pypdf             # required only for RAG with PDFs
```

Ollama must be running locally (`ollama start`) before invoking unless `--no-ollama` is used. Default model: `llama3.1:8b` (Llama 3.1 8B Instruct).

## Configuration

`maipper.conf` (INI format) in the working directory. Created by `--init`. CLI flags override config values.

Sections: `[general]` (scans_dir, vault, tool_name, verbose), `[ollama]` (ollama_url, model, temperature), `[canvas]` (canvas_name, canvas_cols, canvas_groups_per_row), `[interactive]` (interactive, watch_interval), `[parsers]` (no_ollama, no_canvas, no_nessus, etc.).

Set `interactive = true` in `[interactive]` to start in interactive mode by default.

## Architecture

Everything lives in `mAIpper.py`. The flow is linear:

1. **`main`** — loads config, parses args, handles `--init` and `-i` interactive mode, dispatches to `_run_processing`
2. **`_run_processing`** — loads operator notes, resolves scan files across all parsers, skips unchanged files (incremental state), collects `scan_host_map` and `all_analyses`, processes deep dives, calls vault writers and canvas builder, optionally exports Excel
3. **`parse_nmap_xml`** — parses Nmap XML; filters hosts with no open ports. Also parses `<hostscript>` (NSE scripts that run without a specific port context, e.g. `smb-vuln-ms17-010` — a sibling of `<ports>`, not nested under any `<port>`) into `host["host_scripts"]`; `_extract_critical_nse_findings` scans both this and per-port `scripts` for the shared vulns.lua `State: VULNERABLE` marker to produce deterministic, tool-verified critical findings (see `## Critical Findings` under Host Note Format)
4. **`parse_nessus_xml`** — parses `.nessus` files; filters hosts with only informational findings
5. **`parse_burp_xml`** — parses Burp Issues XML into hosts with issues
6. **`parse_autorecon_results`** — walks AutoRecon results; filters targets with no scan data
7. **`parse_loot_dir`** — walks loot directory; Python extractors parse credentials, hashes, file listings
8. **`parse_misc_dir`** — walks misc directory; reads text files for LLM interpretation
9. **`build_operator_notes_lookup`** — reads `## Operator Notes` from existing host notes for feedback into all prompt builders
10. **`build_ollama_prompt` / `build_nessus_ollama_prompt` / `build_burp_ollama_prompt` / `build_autorecon_ollama_prompt` / `build_loot_ollama_prompt` / `build_misc_ollama_prompt`** — assemble structured prompts with grounding rules; Nessus and AutoRecon use two-pass (fact extraction → analysis)
11. **`validate_ai_output`** — post-processing validator that cross-references CVEs, IPs, ports, and hostnames against source data
12. **`create_obsidian_vault`** / **`create_nessus_vault`** / **`create_burp_vault`** / **`create_autorecon_vault`** / **`create_loot_vault`** / **`create_misc_vault`** — writes and merges host notes; `status` and `## Operator Notes` are always preserved on re-run — each of the six underlying `_write_host_note` / `_update_host_note_*` / `_write_nxc_host_enrichment` writers reads existing state via `_read_host_note_state`, overwrites only the section it owns, and re-emits the note via `_render_host_note_body` in `BODY_SECTION_ORDER`
13. **`_process_deep_dives`** — scans host notes for checked `[x] Investigate:` checkboxes, runs focused LLM analysis, writes results as collapsible callouts, marks `[/]` when complete
14. **`_process_analyze_requests`** — scans scan notes for checked `[x] Analyze:` checkboxes, re-parses source files, injects scan-level operator notes, runs scan-type-specific LLM analysis, updates `## Analysis` sections
15. **`_check_all_pending_boxes`** — marks every unchecked `[ ]` investigate/analyze box as `[x]`; used by `/analyze-full`
16. **`build_cross_source_prompt`** / **`_run_cross_source_deepdive`** / **`_write_cross_source_result`** — per-host cross-source correlation: collects all sections from host note, synthesizes in one prompt, writes `## Cross-Source Analysis`
17. **`_detect_and_merge_host_notes`** / **`_merge_two_host_notes`** / **`_replace_vault_host_refs`** — detect duplicate notes (IP + hostname name the same host), merge frontmatter and body sections, rewrite canvas/note links
18. **`build_canvas`** — full rebuild: Campaign Overview → Priority Targets → scan cards → subnet groups → Next Steps
19. **`build_users_canvas`** — builds Users Canvas: credential → host → service relationship graph with confirmed access edges
20. **`_detect_misc_tool`** — auto-detects tool type from filename/content signatures, returns (tool_name, analysis_level)
21. **`_process_injestor`** — parses Injestor drop zone, creates host notes, extracts credentials and standalone usernames, writes to `Loot/Credentials.md`, archives to Scans/, resets page
22. **`_append_injestor_to_credentials_md`** — appends Injestor creds/usernames directly to `Loot/Credentials.md`; deduplicates by username; creates file and Campaign-Level section if needed
23. **`_write_campaign_targets_note`** — generates copy-paste target lists from all vault data
24. **`_build_rag_index`** — chunks PDFs + markdown, embeds via Ollama, stores in SQLite with float16 embeddings
25. **`_rag_retrieve`** / **`_load_rag_matrix`** / **`_get_rag_context`** — vectorized cosine similarity over a cached in-memory numpy matrix (falls back to streaming SQLite + heapq top-k when numpy is absent), formats `[REF: source]` blocks for prompt injection
26. **`export_excel`** — generates `Export.xlsx` with Summary, Nmap, Nessus, Burp, AutoRecon, and Loot sheets
27. **`_write_finding_note`** / **`_write_nessus_finding_notes`** / **`_write_burp_finding_notes`** — create/update `Findings/*.md` PlexTrac notes; deduplicate by plugin_id or issue name; merge affected_assets across hosts
28. **`export_plextrac`** — reads all `Findings/*.md`, writes `Findings/PlexTrac Export.csv` matching PlexTrac v3.2 import format
29. **`detect_kiwi_secretsdump`** — detects kiwi/mimikatz/secretsdump output format from text; returns `"sam"`, `"kiwi_sekurlsa"`, `"kiwi_lsa_dump"`, or `None`
30. **`parse_kiwi_secretsdump`** — Python fast-path parser for four kiwi formats: SAM dump lines (`user:RID:LM:NTLM:::`), sekurlsa blocks (`* Username / * NTLM`), meterpreter lsa_dump_sam (`RID: / User: / Hash NTLM:` blocks), and meterpreter lsa_dump_secrets (`Secret: <name> / cur/text: <value>` blocks — only secrets with a decoded `cur/text` become credentials; hex-only secrets like `DPAPI_SYSTEM` are DPAPI key material, not a crackable password hash, so no credential is fabricated for them). The secret's *name* (e.g. `DefaultPassword`) is not a username — this format never reveals the associated account — so the row is recorded as username `LSA Secret: <name>` with a note prompting manual correlation, never a fabricated identity. Skips empty/null NTLM hashes. Host attribution for all kiwi/mimikatz pastes goes through `_infer_host_from_pasted_text`, which falls back from IP matching to known vault hostnames since mimikatz/meterpreter output identifies the target by hostname, not IP
31. **`_llm_extract_tool_output`** — LLM-based credential/host extraction for freeform Notes content; temperature 0.05, JSON-only output; results written to `## Pending Review` in the archive note for operator confirmation
32. **`_interpret_credential_operator_notes`** — on Credentials.md change, scans `### Operator Notes` blocks for freeform text; Pass 1 (Python) matches known host identifiers and auto-appends `[x] Confirmed on`; Pass 2 (LLM) handles ambiguous access-implying language and prints a suggestion
33. **`_reattribute_campaign_credentials_by_notes`** — scans Campaign-Level credential table rows; when the Notes column contains a known host identifier (short or prose), moves the row to the correct host section and creates the section if needed
34. **`_parse_creds_host_key`** / **`_patch_credential_operator_notes`** — helpers: parse `## [[Hosts/stem|key]]` headers; targeted in-place append to operator notes blocks without full file rewrite
35. **`_find_section_bounds`** / **`_set_body_section`** — index-based, fence-aware `## ` section replace/append. **Use these for any note section write.** They replaced string-reconstruction + `re.sub`, which silently no-opped on whitespace drift and crashed on backslashes in LLM output
36. **`_carry_forward_fm`** / **`PRESERVED_FM_KEYS`** — copies host-level frontmatter (`ips`, `domain`, loot counts, severity) that a single-source writer does not own. **Call in every host-note writer** after building `fm`
37. **`_force_utf8_stdio`** — reconfigures stdout/stderr to UTF-8 at startup so Windows legacy codepages do not crash on arrows/box-drawing output
38. **`_sync_host_creds_tables`** / **`_parse_host_creds_table`** / **`_merge_creds_sections`** / **`_ensure_host_creds_section`** — per-host `## Creds` table (`Username | Password | Notes`): one-way, idempotent push of each host note's rows into that host's `Loot/Credentials.md` section via `_append_injestor_to_credentials_md(..., host_stems=...)`; `_host_creds_section_key` reuses whichever section already belongs to the host (loot keys by display name, Injestor by IP) so it never gets a second one. Runs right after `_process_injestor` in `_run_processing` and on host-note changes in `_process_vault_changes`. Inserts the empty table into notes that predate it
39. **`_parse_pivot_line`** / **`_find_pivot_entities`** / **`_build_pivot_host_index`** / **`_read_pivots`** / **`_add_pivots`** / **`_refresh_pivots`** / **`_add_pivots_to_canvas`** — pivot tracking. `Pivots.md` is the source of truth; `_refresh_pivots` regenerates every host's `## Pivots` section (via `_set_host_section_ordered`, which inserts at the `BODY_SECTION_ORDER` position or removes the section) and, given a canvas name, re-overlays the canvas in place. `build_canvas` applies the same overlay before writing. See **Pivots** below
40. **`FileLockedError` / `_atomic_write_text`** — the replace step retries with backoff before raising this instead of a bare `PermissionError` when the destination is held open (Obsidian, AV, sync client, indexer). **Catch this specifically at every per-host/per-scan-file loop iteration** (see the 6 `create_*_vault` writers) so one locked note is skipped with a warning instead of aborting the run; batch `main()` and the interactive loop each have a last-resort catch for anything else

## Incremental Analysis

mAIpper tracks which files have been analyzed via `.maipper_state.json` in the vault directory. On re-run, unchanged files are skipped. Use `--reanalyze` to force a full re-run.

## Interactive Mode

`-i` / `--interactive` starts an interactive session. Initial processing is **fast (no LLM)** — all Python parsing, host notes, scan notes, and canvases are generated immediately. LLM analysis is on-demand only.

**Commands:**
- `/hosts` — list discovered hosts
- `/status` — assessment summary
- `/analyze` — analyze checked `[x]` items (investigation checkboxes + scan analysis boxes)
- `/analyze-full` — check ALL unchecked boxes then run full analysis (equivalent to checking everything and running `/analyze`)
- `/deepdive` — cross-source correlation per host: synthesizes Nmap + Nessus + Burp + AutoRecon + Loot into one analysis per host, writes `## Cross-Source Analysis`
- `/merge` — detect and merge duplicate host notes (e.g., `10.10.10.5.md` + `dc01.domain.local.md`); also collapses multi-IP notes via `ips` frontmatter
- `/chat <question>` — ask the LLM about the assessment (full vault context injected); explicit prefix required — freeform text no longer fires LLM calls
- `/refresh` — re-process all scan files (no analysis)
- `/paste` — multiline paste (auto-detects IPs, credentials, or saves to misc)
- `+cred user:pass [host_ip]` — add credential to loot
- `/help` — command list
- Empty Enter — check for scan + vault changes, process Injestor, report pending items; if pending items found, prompts `Analyze now? [Y/n]:` (Enter = yes)
- Ctrl+C — cancel current operation / exit at prompt
- Unknown input — prints short command reminder; no accidental LLM calls

**Analysis workflow:** Check `[x]` on any investigate checkbox (host notes) or analyze checkbox (scan notes) in Obsidian, then run `/analyze`. The LLM processes only checked items. Investigation results appear as callouts in `## Deep Dives`; scan analysis fills the `## Analysis` section. Checkboxes turn `[/]` (green) when complete.

**Vault change detection:** The watch loop monitors both `scans/` and vault files (`Hosts/*.md`, `Injestor.md`, `Loot/Credentials.md`). On vault changes:
- **Host notes changed** → operator notes reloaded; pending checkboxes reported
- **Injestor.md changed** → Python processing runs (host creation, targets update)
- **Credentials.md changed** → Users Canvas rebuilt
- No LLM calls happen automatically — always explicit via `/analyze`, `/analyze-full`, or `/deepdive`

## Loot Integration

Assessors drop loot files into `scans/loot/` — credentials, hashes, keys, sensitive files.

**Host association:**
- **Subdirectory:** `loot/10.10.10.5/` or `loot/corp-ws03/` (IP or short hostname)
- **Filename prefix:** `loot/10.10.10.5_creds.txt`, `loot/corp-ws03_dump.txt`, `loot/dc01.domain.local_sam.txt`
- **Unassociated:** `loot/cracked_hashes.txt` — campaign-level

**Output:** Centralized `Loot/Credentials.md` and `Loot/Hashes.md` with per-host tables. Host notes get lightweight `## Loot` sections with summary stats and links. File listings stay inline.

`_write_loot_credentials_page` fully rebuilds `Loot/Credentials.md` from a fresh `scans/loot/` scan on every run — but a row added by Injestor (kiwi/NXC paste, LSA secret, `+cred`) has no backing loot file to be re-derived from, so a naive rebuild silently deleted it the moment this ran after it was added. It now diffs the fresh scan against the existing page and carries forward (`_orphan_raw_rows`) any row this run's scan didn't reproduce, so a routine re-scan never drops a credential that only ever existed in the file.

## Host Creds Table

Every host note has a `## Creds` section (second in `BODY_SECTION_ORDER`, after `## Critical Findings`) holding a `| Username | Password | Notes |` table. Operators add a row per credential found on/for that host; the Password cell takes a cleartext password, a hash (classified by `_split_cred_value` and filed in the Hash column) or `hash:cracked`. Rows are synced into the host's section of `Loot/Credentials.md` (source `Host note`) on every run and whenever a host note changes in interactive mode.

- **One way, idempotent.** A username already in that host's Credentials.md section is skipped, so rows simply stay in the table as the host's record. Editing a password in the host table later does **not** update the existing Credentials.md row.
- **Always present.** `_render_host_note_body` emits the blank table when a note has none; `_ensure_host_creds_section` backfills notes written before it existed; Injestor-created notes include it. All writers pass a filled table through untouched.
- **`/merge`** unions both notes' rows into one table (dedup on username+password).

## Pivots

The Injestor's `## Pivots` section takes one pivot per line in plain words; `_parse_pivot_line` (Python only, no LLM) extracts entities — hosts (IPs, `[[Hosts/...]]` links, or any stem/hostname/short-name/IP from `Hosts/` frontmatter), subnets (CIDR, or `172.16.2.x` / `172.16.2.*` → /24) and IPs with no note yet — plus the tool (`_PIVOT_METHODS`, first match wins) and the direction:

| Form | Pivot |
|---|---|
| `A -> B -> C` (also `=>`, `→`) | chain: A→B, B→C |
| `from A to B` | A |
| `B via/through/behind/from A` (entities on both sides) | A |
| anything else | first entity; every later one is a target |

A subnet can't be the pivot side. Lines that don't resolve are reported (console + `## Pivots` in the archive note), never guessed. IPs named in a pivot line get host notes like any other new Injestor IP.

**`Pivots.md`** (vault root, created by `_install_injestor`) holds `| From | To | Method | Notes | Source |`, deduplicated on (from, to). Host cells are written `[[Hosts/stem\|stem]]` (Obsidian needs the escaped pipe inside tables). Entities are **re-resolved on every read**, so an IP turns into a link once its note exists and a stem `/merge` deleted resolves to the survivor through its IP/hostname; `_refresh_pivots` rewrites the cells canonically. Operator text outside the table is preserved.

**Derived from it, never edited directly:**
- Host `## Pivots` section (after `## Access` in `BODY_SECTION_ORDER`): "Pivot point — gives access to" (with known hosts inside a target subnet) and "Reached through" (direct, or via a subnet containing any of the host's IPs). Removed when no pivot applies. Writers pass it through; `/merge` drops it and then refreshes.
- Canvas: purple (`PIVOT_CANVAS_COLOR`) edges labelled `pivot · <method>` from the pivot's host card to the target card or `/24` subnet group, a **Pivot Paths** panel of full chains (a target subnet containing another pivot host continues the chain), and cards for targets not on the canvas. Everything carries `PIVOT_ID_PREFIX` and is stripped before re-adding, so the overlay is idempotent and removal works.

**Refresh points:** `_run_processing` (after all writers, before the canvas), the Injestor (sections only), `/merge`, and in interactive mode on a `Pivots.md` change or Injestor pivots (sections + canvas overlay, no rebuild).

## Credential Annotations

`Loot/Credentials.md` includes `### Operator Notes` sections under each host's credential table. These are preserved across re-runs.

**Confirmed access syntax** — used by the Users Canvas:
- `- [x] Confirmed on 10.10.10.5` — marks confirmed access, creates green edge in Users Canvas
- `- [x] Works on 10.10.10.5` — alternate syntax, same effect
- Free-text notes are also preserved (e.g., "svc_sql also works on MSSQL")

## Users Canvas

`Users Canvas.canvas` visualizes credential → host relationships. Generated from loot data + credential annotations. Skip with `--no-users-canvas`.

**Layout:**
- Left side: user nodes grouped by **source host** (where the credential was found), not account type
- Right side: host file nodes grouped by subnet
- Each user node shows: source file, cred type, and inline Notes from the Credentials.md table
- Nodes are dynamically sized to fit their content
- Edges: standard edges show where credentials were found (labeled with cred type + notes); green edges show operator-confirmed access

**Edge labels** include the Notes column content, e.g. `cleartext · Verified - SMB + RDP` or `cleartext · DB only on this server`.

## Campaign Targets Note

`Hosts/_Campaign Targets.md` is auto-generated on every run. Contains copy-paste-ready target lists:
- **IPs** — all discovered IPs, sorted numerically
- **Subnets** — all /24 subnets seen
- **Hostnames** — all FQDNs from host notes, loot files, and misc files
- **Domains / URLs** — web-only domains not already in Hostnames

Each list is in a fenced code block for easy copy-paste into tools.

## Smarter Misc Analysis

`parse_misc_dir` auto-detects the tool that produced each misc file via `_detect_misc_tool()`. Detection uses filename hints and content signature matching against 25+ tools.

**Analysis levels:**
- **full** — recognized tool with 2+ signature matches. Full LLM prompt with tool-specific hints.
- **standard** — partial match or unknown tool. Standard LLM prompt.
- **minimal** — detected as notes/todo/free-text. Short LLM prompt extracting only key facts (IPs, creds, versions). Saves LLM tokens and time.

**Detected tools include:** nikto, gobuster, dirb, dirsearch, feroxbuster, ffuf, wpscan, linpeas, winpeas, enum4linux, smbmap, smbclient, nmap, masscan, hydra, crackmapexec, bloodhound, impacket, kerbrute, nuclei, testssl, ldapsearch, and more.

Scan notes show `Detected tool:` and `Analysis level:` metadata.

## On-Demand Analysis

Interactive mode starts with **no LLM analysis**. All structured data is generated by Python instantly. Analysis is triggered explicitly:

**Investigation checkboxes** (in host notes) — next to ports, Nessus findings (medium+), Burp issues (high/medium):
1. `- [ ] Investigate: SMB (tcp/445)` — unchecked, normal
2. `- [x] Investigate: SMB (tcp/445)` — user checked, **yellow highlight** (pending)
3. Run `/analyze` → LLM generates deep dive
4. `- [/] Investigate: SMB (tcp/445)` — **green highlight** (complete), results in `## Deep Dives`

**Scan analysis checkboxes** (in scan notes) — one per scan note:
1. `- [ ] Analyze: Nmap` — unchecked
2. `- [x] Analyze: Nmap` — user checked
3. Run `/analyze` → LLM re-parses source file, fills `## Analysis` section (scan-level operator notes injected automatically)
4. `- [/] Analyze: Nmap` — complete

Scan analysis checkboxes exist for: Nmap, Nessus, Burp, AutoRecon, Misc, and per-host Loot (`- [ ] Analyze: Loot — {host}`). Injestor archive notes also get a `- [ ] Analyze: Misc` checkbox, a `## Analysis` section, and a `## Operator Notes` section (marked `- **Source:** Injestor`).

**Operator-guided credential re-extraction (Misc/Injestor notes):** writing a correction into a Misc scan note's `## Operator Notes` — e.g. "it missed the cleartext password in the comment from that LDAP dump, make sure this gets entered" — and re-running `/analyze` doesn't just get echoed back as prose. `_reparse_and_analyze_scan`'s `misc` branch prepends the operator note to the note's original raw content and calls `_llm_extract_tool_output` a second time; anything genuinely new it finds is normalized (`_normalize_llm_extracted_cred`) and written straight to `Loot/Credentials.md` and the relevant host's `## Loot` section, with a one-line summary prepended to `## Analysis`. This applies to any Misc-labeled scan note with operator notes, not just Injestor-originated ones — a partial answer to known gap #32 (still no *dedicated* `Analyze: Operator Notes` checkbox, and this doesn't cover Nmap/Nessus/Burp/AutoRecon/host-note operator notes, only Misc's credential-extraction path).

**`/analyze-full`** — marks every unchecked `[ ]` box across all host notes and scan notes as `[x]`, then runs the full analysis pass. Equivalent to checking everything manually and running `/analyze`.

**Batch mode** (`python mAIpper.py` without `-i`) runs full analysis upfront as before. Checkboxes appear pre-set to `[/]`.

CSS snippet auto-installed in `.obsidian/` for yellow `[x]` and green `[/]` highlighting.

## Operator Notes Feedback Loop

The `## Operator Notes` section in **host notes** is a live feedback channel. On re-run, notes are injected as `[OPERATOR]` context into ALL prompt builders.

**Scan notes also have `## Operator Notes`** — preserved across re-runs. When `/analyze` re-analyzes a scan note, the scan-level operator notes are prepended to the prompt as `[OPERATOR SCAN NOTES]` context, letting you guide per-scan analysis without touching host notes.

## Host Note Format

```yaml
---
ip: 10.10.10.5
ips: ["172.16.1.100"]      # secondary IPs for multi-interface hosts; populated by /merge
hostnames: ["dc01.domain.local"]
status: not-started        # not-started / in-progress / done / exploited / blocked
tags: ["smb", "kerberos", "ldap", "domain-controller", "autorecon", "loot"]
sources: ["InternalScan - Nmap", "InternalScan - Nessus", "Loot"]
nessus_max_severity: 4
autorecon_tools_run: 15
loot_file_count: 3
loot_credential_count: 5
loot_hash_count: 2
critical_flags: ["Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010) (CVE-2017-0143) - tcp/445"]
---
```

`ips` is optional — only present on multi-interface hosts. All IPs in `ips` resolve to this note in `_build_known_hosts_lookup`, so loot files prefixed with any of the host's IPs attribute correctly. `/merge` populates `ips` automatically when collapsing separate IP notes.

`critical_flags` is optional — only present when `_extract_critical_nse_findings` found a confirmed-VULNERABLE Nmap NSE script result (the shared vulns.lua `State: VULNERABLE` marker used by `smb-vuln-*`, `ssl-heartbleed`, `http-vuln-*`, etc.). Backs the always-visible `## Critical Findings` host-note section (first in `BODY_SECTION_ORDER`) and lets the Priority Targets fallback and prompt rank the host above pure port-count/Nessus-severity ties instead of relying on the LLM to mention it in prose.

## Output Layout

```
Obsidian/
├─ .obsidian/snippets/maipper.css   # auto-installed CSS for investigation checkboxes
├─ Hosts/<hostname-or-ip>.md        # frontmatter + ports + findings + deep dives + operator notes
├─ Hosts/_Campaign Targets.md       # copy-paste target lists (IPs, subnets, hostnames, domains)
├─ Injestor.md                     # operator drop zone — paste anything, processed on next run
├─ Pivots.md                       # pivot table (From | To | Method) — source for host ## Pivots + canvas edges
├─ Scans/<scan-name> - Nmap.md      # per-scan note with AI analysis
├─ Scans/<scan-name> - Nessus.md
├─ Scans/<scan-name> - Burp.md
├─ Scans/<target> - AutoRecon.md
├─ Scans/<filename> - Misc.md       # misc tool output with LLM interpretation
├─ Loot/
│   ├─ Overview.md                  # summary, host links, AI analysis
│   ├─ Credentials.md              # Username | Password | Hash | Hash Type | Source | Notes
│   └─ Hashes.md                   # all hashes organized by host
├─ Assessment Canvas.canvas
├─ Users Canvas.canvas              # credential → host → service graph
├─ Findings/
│   ├─ _Template.md                 # copy in Obsidian to create manual findings
│   ├─ <finding-name>.md            # one note per unique finding (auto from Nessus/Burp, or manual)
│   └─ PlexTrac Export.csv          # generated by --plextrac or /plextrac
└─ Export.xlsx                      # optional; --excel flag
```

## Hallucination Mitigation

1. **Python pre-processing** — structured fact extraction before LLM sees raw data
2. **Prompt grounding rules** — `[CONFIRMED]`/`[INFERRED]`/`[ASSUMED]` tagging, English-only, explicit anti-hallucination instructions
3. **Temperature control** — default 0.15. Adjustable via `--temperature` (applies to both the `/api/chat` path and the `/api/generate` fallback)
4. **Post-processing validator** — cross-references CVEs, IPs, ports, hostnames against source data

Nessus and AutoRecon use **two-pass analysis**: Pass 1 extracts facts, Pass 2 analyzes them.

## Key Conventions

- `safe_filename()` strips characters illegal in Obsidian/Windows filenames.
- Obsidian internal links use `[[Hosts/<stem>|display]]` syntax — no `.md` extension.
- Canvas file node paths are relative to the vault root, forward slashes only.
- Ollama called with `stream: false`; response in `response.json()["response"]`.
- **Versioning**: the file is `mAIpper.py` (no version suffix). `__version__` near the top is
  the single source of truth; `--version`, `--help` and the interactive header all read it.
  Bump `__version__` **and** the module docstring header together — `tests/test_version.py`
  fails if they drift, if a hardcoded `mAIpper vX.Y` string goes stale (this happened: `--help`
  sat at v0.13 for two releases), or if CHANGELOG.md has no section for the current version.

  **Release checklist:**
  1. Bump `__version__` and the docstring header.
  2. Add a `## vX.Y` section to `CHANGELOG.md`.
  3. Run all three suites in `tests/` — all must pass.
  4. Commit, then `git tag -a vX.Y -m "..."` and `git push origin main && git push origin vX.Y`.

  Tag every release, even small ones. Tags are what make "this worked, that broke" recoverable:
  `git checkout vX.Y` returns the tool to exactly that release.
- Host association (loot and misc): subdirectory name > filename IP prefix > filename FQDN prefix > campaign-level.
- `--init` creates all scan subdirectories + `maipper.conf`; partial directories auto-completed on every run.
- **Example data must be generic.** Never use hostnames, subnets, domains or hashes from a
  real engagement or a commercial training lab (HackTheBox, TryHackMe, OffSec PG, etc.) in
  code comments, docstrings, prompts, user-facing strings, docs or tests — including ones
  that only look like a naming scheme. Use `10.10.10.x`, `CORP` / `corp-ws01` /
  `dc01.corp.local`, and placeholders like `<32 hex chars>` for hash examples. Real values
  are hard to remove later because they persist in git history.

## Prompt Architecture

Seven prompts, each with GROUNDING RULES header (English-only, anti-hallucination):

| Prompt | Function | Key sections |
|--------|----------|--------------|
| Nmap | `build_ollama_prompt` | Environment Assessment, Key Observations, Enumeration Suggestions, Potential Attack Paths, Notable Risks |
| Nessus | `build_nessus_ollama_prompt` | Key Observations, Exploitation Priority, Attack Chains, Remediation Focus |
| Burp | `build_burp_ollama_prompt` | Key Observations, Exploitation Priority, Attack Chains, False Positive Risk, Remediation Focus |
| AutoRecon | `build_autorecon_ollama_prompt` | Key Observations, Service-Specific Findings, Credential & Access Findings, Attack Paths, Manual Follow-Up |
| Loot | `build_loot_ollama_prompt` | Commands to Try, Notes (only if non-obvious) |
| Misc (full/standard) | `build_misc_ollama_prompt` | Tool Identification (auto-detected or ask LLM), Key Findings, Notable Items, Recommended Next Steps; tool-specific hints for 25+ tools |
| Misc (minimal) | `_build_misc_minimal_prompt` | Key Facts only (IPs, creds, versions); used for notes/todo files |
| Deep Dive | `build_deep_dive_prompt` | Commands, Findings (only if non-obvious), Next Step |
| Cross-Source | `build_cross_source_prompt` | Correlated Findings, Attack Path Synthesis, Coverage Gaps, Priority Actions |
| Priority Targets | `build_priority_targets_prompt` | Numbered ranked list, evidence citation required |

Nmap and Priority Targets are both grounded with `_extract_critical_nse_findings` output (confirmed-VULNERABLE Nmap NSE script results, e.g. MS17-010) injected as a "CONFIRMED VULNERABILITIES" block — the LLM is instructed to lead with these rather than re-deriving them from the version banner, and Priority Targets is instructed to rank that host near #1 regardless of port count.

**Brevity policy (v0.19):** every narrative prompt's GROUNDING RULES carries three shared bullets — don't explain what a well-known service/protocol/tool is, keep every bullet to one line (no paragraphs), and omit a section entirely rather than padding it. `_ASSESSMENT_CONFIG_TEMPLATE`'s System Prompt (the `_active_system_prompt` global, prepended to every `ollama_chat` call by default — see `_load_assessment_config`) carries the same policy, so it's the single global lever for tone/verbosity without touching individual prompt builders. Reported gap: the per-port Deep Dive callouts and the Loot analysis were reading as generic IT-textbook explanation ("this service allows X, which could expose Y") instead of commands — Deep Dive and Loot were also restructured directly (5 sections → 3, 3 sections → 2) to lead with ready-to-run commands and only include a findings/notes bullet when it's genuinely non-obvious.

## Cross-Source Deep Dive

`/deepdive` runs a **cross-source correlation** per host rather than re-running each scanner in isolation. For each host note, it collects all existing sections (Ports, Findings, Loot, Deep Dives, Operator Notes) and passes them to a single prompt: `build_cross_source_prompt`. Output is written to `## Cross-Source Analysis` in the host note.

Sections produced: **Correlated Findings** (connections across tools), **Attack Path Synthesis** (end-to-end chains), **Coverage Gaps** (what's missing), **Priority Actions** (ranked next steps).

`_write_cross_source_result(host_path, analysis)` — inserts or replaces `## Cross-Source Analysis` before `## Scan References` or `## Operator Notes`.

`_run_cross_source_deepdive(vault_dir, args, operator_notes_lookup)` — walks all non-campaign host notes and runs the correlation pass.

## Injestor Page

`Injestor.md` is a drop zone at the vault root. Assessors paste anything — arp tables, host lists, tool output, notes — and on the next mAIpper run (batch or interactive Enter), the content is:

1. **Parsed** for IPs, hostnames, FQDNs, URLs, credentials, and **standalone usernames**
2. **New host notes** created for each IP not already in the vault, with:
   - MAC address (if from arp output)
   - Ready-to-run nmap scan commands in `## Next Steps`
   - `injestor` tag and `Injestor` source
3. **Credentials and usernames written directly to `Loot/Credentials.md`** — both `user:pass` pairs and bare usernames (marked `potential`) are appended to the Campaign-Level section immediately; no separate loot pipeline run needed
4. **Archived** to `Scans/Injestor <timestamp>.md` with links to new/existing hosts, extracted hostnames, a `## Credentials Found` table, a `## Potential Usernames` list, tool detection metadata, `- [ ] Analyze: Misc` checkbox, and the original input in a collapsible block
5. **Campaign Targets** updated with newly discovered IPs/hostnames
6. **Injestor page reset** to blank template for the next drop

Three sections with distinct processing pipelines:

**`## Notes`** — smart detection runs in priority order:
1. **NXC fast-path** — `NXC_STATUS_LINE_RE` match → `parse_nxc_stdout`; goes directly to `Loot/Credentials.md`, no review
2. **Kiwi fast-path** — `detect_kiwi_secretsdump` match → `parse_kiwi_secretsdump`; handles SAM lines, sekurlsa blocks, meterpreter lsa_dump_sam, and meterpreter lsa_dump_secrets format; goes directly to `Loot/Credentials.md`, no review. Host attribution (`_infer_host_from_pasted_text`) tries an in-scope IP first, then falls back to matching a known vault hostname/short-name in the pasted text — mimikatz/meterpreter output names the target host, not its IP
3. **LLM → Pending Review** — freeform/unknown content; `_llm_extract_tool_output` at temperature 0.05; results held in `## Pending Review` in the archive note until operator confirms

**`## Tool Output`** — same smart detection priority order as Notes; NXC and kiwi bypass LLM; anything else adds to the LLM batch

**`## Access`** — access tracking entries written to host note `## Access` tables

`_append_injestor_to_credentials_md(vault_dir, creds, usernames, source_label)` — appends new entries to `Loot/Credentials.md`, creating the file or a `## Campaign-Level` section if needed. Skips duplicates by username (case-insensitive).

Supports arp -a output (Linux and Windows formats), plain IP lists, tool output with embedded IPs/URLs, free-text notes, and credential dumps.

## RAG — Reference Library

Index PDF security books and a local HackTricks clone. Analysis gets cited references injected as `[REF: source]` context.

**Setup:** `pip install pypdf`, `ollama pull nomic-embed-text`, drop PDFs in `docs/`, optionally clone HackTricks into `docs/hacktricks`.

**Index:** `--build-index` CLI flag or `/build-index` in interactive mode. Saves to `.maipper_rag_index.db` (SQLite) in the working directory (not the vault — survives vault rebuilds). Embeddings stored as float16 BLOBs (~half the size of float32). Checkpoints via `conn.commit()` every 200 chunks. Incremental — only re-embeds changed files, cleans up deleted files. WAL mode for concurrent read/write (background builder + retrieval).

**Config** (`[rag]` section in `maipper.conf`): `docs_dir`, `hacktricks_dir`, `embedding_model` (default: `nomic-embed-text`), `max_chunks`, `auto_build` (default: `true` — prompts on startup if unindexed or changed docs found).

**At analysis time:** Embeds query from scan context, then scores it against the chunk embeddings. With `numpy` installed, all embeddings are loaded once into an in-memory matrix (cached per run, keyed by DB path + mtime) and scored with a single vectorized cosine op — fast even at 50k+ chunks. Without numpy, it falls back to a streaming SQLite scan with heapq top-k (never loads all embeddings into memory, but pure-Python and slow on large indexes). Injects results as a `[REFERENCE MATERIAL]` block. Nmap gets top 5, deep dives get top 8.

**Optional dependencies:** `pypdf` for PDFs (same pattern as `openpyxl`); `numpy` strongly recommended for fast RAG retrieval (falls back to slow pure-Python scan without it). Markdown files parsed natively. RAG is silently disabled if no index exists and no docs configured.

## PlexTrac Integration

Generates `Findings/` notes compatible with PlexTrac's CSV import format. Each finding note has frontmatter with all PlexTrac fields and a markdown body with `## Description`, `## Recommendations`, and `## References` sections.

**Finding note creation:**
- **Auto (Nessus):** medium+ severity findings → one note per unique plugin; `affected_assets` accumulates all IPs across hosts; enabled by default, skip with `--no-findings`
- **Auto (Burp):** medium+ severity issues → one note per unique issue name; `affected_assets` accumulates all URLs/paths; same `--no-findings` flag
- **Manual:** copy `Findings/_Template.md` in Obsidian, fill in the fields

**Finding note format (frontmatter):** `title`, `severity`, `status` (Draft/Open/Closed/In Review), `affected_assets` (list), `tags` (list), `cvss_temporal`, `cwe`, `cve`, `category`, `sources`

**Deduplication:** keyed by plugin_id (Nessus) or issue name (Burp). On re-run, existing notes are only updated on `affected_assets` — operator edits to description, recommendations, severity, and status are preserved.

**Export:**
- `--plextrac` flag (batch) or `/plextrac` command (interactive) → writes `Findings/PlexTrac Export.csv`
- CSV columns match the PlexTrac v3.2 import format exactly: `title, severity, status, description, recommendations, references, affected_assets, tags, cvss_temporal, cwe, cve, category`
- `description` and `recommendations` pulled from `## Description` / `## Recommendations` body sections; `references` pulled from `## References` as comma-separated list

**Key functions:**
- `_write_finding_note(findings_dir, finding)` — create or update one finding note
- `_write_nessus_finding_notes(vault_dir, nessus_data, scan_source)` — batch from Nessus
- `_write_burp_finding_notes(vault_dir, burp_data, scan_source)` — batch from Burp
- `export_plextrac(vault_dir)` — reads all `Findings/*.md`, writes CSV
- `_install_findings_template(vault_dir)` — creates `Findings/_Template.md` on vault init

## Testing

`tests/test_note_writing.py` guards the note-writing regression classes found in the
v0.15 audit: section writes surviving whitespace drift, backslash-bearing LLM output,
and host-level frontmatter preservation across all six writers.

```bash
python tests/test_note_writing.py      # behavioural guarantees
python tests/test_writer_output.py     # golden snapshots of writer output
python tests/test_version.py           # version/CHANGELOG consistency
pytest tests/                          # if pytest is installed
```

- `tests/fixtures.py` holds the shared inputs. Both behavioural and golden tests
  use it, so they cannot drift apart.
- `tests/test_note_writing.py` asserts specific guarantees (sections survive
  whitespace drift, backslashes are literal, frontmatter is carried forward).
- `tests/test_writer_output.py` snapshots each writer's **complete** output in two
  scenarios (fresh note, merge into a note holding every other source plus operator
  sections). It does not assert output is *correct*, only *unchanged* — which is the
  right check for a refactor. It catches reordering, spacing and dropped lines that
  targeted assertions miss.

  When a change is *meant* to alter writer output:

  ```bash
  python tests/test_writer_output.py --update
  git diff tests/golden/     # this diff IS the behaviour change — review it closely
  ```

  Never regenerate snapshots to make a red test go green without reading that diff.
- `tests/test_version.py` keeps `__version__`, the docstring header, every hardcoded
  `mAIpper vX.Y` string, and the CHANGELOG in step.

It imports `mAIpper.py` directly and writes only into `tempfile` directories, so it
never touches a real vault. **Run it after any change to a host-note or scan-note
writer, to `_set_body_section`, or to `PRESERVED_FM_KEYS`.** When adding a new
host-level frontmatter key, add it to `PRESERVED_FM_KEYS` *and* to the `PRESERVED`
dict in the test.

## Assessment & Roadmap (v0.17)

### Recently resolved (v0.15) — full-codebase audit

A full-codebase review found four crashes and two data-loss bugs, each reproduced
with a runnable test before being fixed. Those tests are now `tests/test_note_writing.py`
(see **Testing** below) — 11 of its 12 cases fail against v0.14.

**Crashes:**

- **`--init` never worked** — `_init_scan_dirs` referenced a module-global `args` that does not exist, so `python mAIpper.py --init` died with `NameError` on every invocation, before creating `maipper.conf`, `docs/`, or `_Assessment Config.md`. It was masked because a normal run auto-generates the config separately. Now takes `vault_dir` as a parameter.
- **`/analyze` and `/deepdive` crashed on backslashes in LLM output** — both passed raw model output as the *replacement template* of `re.sub`, where `\A`, `\W`, `\1` etc. are parsed as escapes/group references. Every realistic pentest string (`DOMAIN\Administrator`, `C:\Windows\Temp`, `\\host\share`) raised `re.error: bad escape`, the exception was swallowed, the analysis was lost and the LLM call wasted.
- **Loot pipeline aborted any run with credentials** — `_CRED_TABLE_ROW_RE` was defined twice; the later loose 1-group matcher shadowed the 6-group column parser, so `_rebuild_campaign_aggregates` raised `IndexError: no such group`. The loose matcher is now `_CRED_TABLE_ANY_ROW_RE`.
- **Windows `UnicodeEncodeError`** — arrows and box-drawing characters in CLI output crashed whenever stdout was redirected under a legacy codepage. `_force_utf8_stdio()` reconfigures stdout/stderr at startup.

**Data loss:**

- **Deep dive results silently discarded** — `_write_deep_dive_result` rebuilt the old section as a string and called `str.replace`. A blank line between `## Analysis` and its first content (standard Markdown, and what Obsidian produces on edit) made the match fail, so the write was a no-op — while the checkbox still flipped to `[/]` (green/done). Worst failure mode in the tool: it looked like success.
- **Frontmatter keys dropped by every writer** — each of the six host-note writers rebuilt `fm` from scratch and kept only the keys it owned. `ips` (written only by `/merge`) was dropped by **all six**, silently un-merging multi-interface hosts on the next scan; `loot_*` counts and `autorecon_tools_run` were dropped by most, so the canvas, priority targets, Excel export and `/status` under-reported after a re-scan.

**Correctness / cleanup:**

- `validate_ai_output` read `target["nmap_scans"]`, a key the AutoRecon parser never writes — port hallucination checking was a silent no-op for AutoRecon. Now parses `nmap_xml_files`.
- `/analyze` on an AutoRecon scan note only ever re-analyzed `targets[0]`; now matches the target named by the note.
- The `/api/generate` fallback passed `temperature` at the top level instead of under `options`, silently discarding `--temperature` — the headline hallucination control was off in the fallback path.
- NXC SQLite connections now close in a `finally` block instead of leaking on query failure.
- `[rag] auto_build` and `[rag] max_chunks` were parsed from config but never reached `args`, so both were documented no-ops. Now wired via `--no-auto-build` and `--rag-max-chunks`.
- Removed dead code: `_cosine_similarity`, `_decode_embedding_f16`, an unused `threading.local()`, an unreachable `_skip_words` re-check, the unused `base64` import, the dead `no_excel` config mapping.

**Two helpers now guard the regression classes above** — use them rather than hand-rolling section or frontmatter merges:

- `_set_body_section(text, header, content, *, append=False)` / `_find_section_bounds` — index-based, fence-aware section replacement. Never depends on reconstructing the old section as an exact string, and inserts content verbatim (no regex template parsing).
- `_carry_forward_fm(fm, existing_fm)` over `PRESERVED_FM_KEYS` — call in every host-note writer after building `fm`.

### Recently resolved (v0.16)

**Section-dict serializer for host notes** — the six writers no longer hand-list
all 11 body sections as repeated `if existing_X: lines += [...]` chains (~250 lines
removed). `_read_host_note_state(host_path)` reads frontmatter, preamble and every
body section into one dict; a writer overwrites the entry for the section it owns
and calls `_render_host_note_body(...)` to re-emit everything in
`BODY_SECTION_ORDER`. Verified behaviour-identical against
`tests/test_writer_output.py`: all 13 golden snapshots passed with **zero diffs**
after the rewrite.

Refactoring it surfaced a real, previously undocumented bug: the NXC writer
(`_write_nxc_host_enrichment`) has never preserved an existing `## Access` section
on any host it touches, contradicting the v0.14 changelog's claim that "all six
writers" preserve Access — NXC was the missed one. The refactor deliberately
**keeps** this bug (`sections.pop("## Access", None)`, called out in the function's
docstring) so the golden diff stayed empty. **Fixed in v0.17** — see below.

Also lands `tests/test_writer_output.py` (golden-output tests for all six writers)
and `tests/test_version.py` + `__version__` (see **Testing** and gap history — the
version previously existed only as prose in this docstring, with `--help` having
silently drifted two releases stale). Full detail in `CHANGELOG.md`.

### Recently resolved (v0.18)

**A note open in Obsidian no longer crashes the whole run.** Reported bug:
`os.replace()` inside `_atomic_write_text` failed with `PermissionError`
([WinError 5]/[WinError 32]) whenever the destination host note was held
open without `FILE_SHARE_DELETE` (Obsidian, an antivirus scan, a search
indexer, a sync client), and the exception was unhandled all the way up to
`main()` — batch mode died with a traceback, and interactive mode's `while
True` loop had the same exposure.

Fix has two parts:
- `_atomic_write_text` retries the replace step with backoff (~3.8s total)
  before giving up, absorbing the common transient case. If still locked,
  it raises the new `FileLockedError(OSError)` instead of a bare
  `PermissionError`, so callers can distinguish "this file is locked" from
  "the write is actually broken."
- Every per-host and per-scan-file write loop (all 6 `create_*_vault`
  writers, `_process_deep_dives`, the canvas/campaign-targets/PlexTrac/state
  writes at the end of `_run_processing`, and the per-scan-file call sites in
  `_run_processing` itself) now catches `FileLockedError` at the smallest
  loop iteration available, logs a warning, and moves on — one locked host
  note skips only that host, not the rest of the scan file or the run.
  Nothing is marked "analyzed" for a skipped file, so it's retried
  automatically on the next run or watch cycle. Batch mode's `main()` and
  interactive mode's outer loop each still have a last-resort catch for
  anything not individually wrapped, so the worst case is a clean early
  stop with an actionable message, never a raw traceback.

Verified with a synthetic test: a 3-host Nmap scan with the middle host's
note held open (simulating Obsidian) wrote the other two hosts and the scan
note normally, logged one warning for the locked host, and raised nothing.
`tests/test_note_writing.py` (12/12) and `tests/test_writer_output.py`
(13/13, zero golden diffs) both pass unchanged — this was error-handling
only, no writer output changed.

### Recently resolved (v0.17)

**NXC writer now preserves `## Access`** — the one-line gap left open by the v0.16
refactor (`sections.pop("## Access", None)`) is removed, so
`_write_nxc_host_enrichment` now preserves confirmed-access tables like the other
five writers. `tests/golden/nxc_merge.md` regenerated and reviewed (single section
added, nothing else changed); `tests/test_writer_output.py` still 13/13.

### Resolved in v0.14

Parallel LLM calls (AutoRecon/loot/misc), atomic vault writes, validator ports/IPs, RAG retrieval performance (numpy matrix), host-note `## Access` / `## NXC Enumeration` / `## Cross-Source Analysis` preservation, fence-aware `extract_body_section`.

### What works well

- **Multi-source ingestion** — Nmap, Nessus, Burp, AutoRecon (10 tool extractors), Loot, NXC, Misc (25+ signature detections). Most assessment sources covered.
- **LLM grounding** — CONFIRMED/INFERRED/ASSUMED tagging, two-pass fact-extraction (Nessus, AutoRecon), per-prompt anti-hallucination rules, source truth validation, operator notes feedback loop.
- **Obsidian as the UI** — host notes, canvases, watch loop, CSS checkbox snippets. Pentesters can live in one tool.
- **Operator notes feedback loop** — `## Operator Notes` feeds back into every subsequent LLM prompt, making analysis smarter as you add context.
- **`/deepdive` cross-source synthesis** — correlates all sources per host; finds chains that only emerge when viewing everything together. Standout feature.
- **Incremental state** — `.maipper_state.json` skips unchanged files; `--reanalyze` forces a full redo.
- **PlexTrac integration** — auto-draft findings from Nessus/Burp, dedup by plugin/issue, accumulate affected_assets, export CSV matching PlexTrac v3.2.

### Known gaps (pentest workflow perspective)

**Critical — missing workflow coverage:**

1. **Post-exploitation tracking** — `status: exploited` exists but no structured place for access gained (user, privilege, method, sessions, lateral movement). The kill chain is not tracked.
2. **BloodHound / AD path data** — AD assessments without BloodHound data miss critical attack paths. JSON exports would feed the Users Canvas and host prioritization directly.
3. **Finding descriptions need LLM drafting** — PlexTrac notes carry raw Nessus plugin text. Need `/draft-findings` to rewrite them as professional findings using host context.
4. **Evidence collection is freeform** — no structured `## Evidence` section in finding notes; no link from evidence to findings.

**Ingestion gaps (silently dropped input):**

5. **`scans/nikto/` is created but never parsed** — it is not in `_SCAN_EXTENSIONS` and is not covered by the autorecon/loot/misc walkers, so files dropped there are silently ignored. Either route it through the misc pipeline or stop creating the directory.
6. **`scans/nxc/` is not watched** — `_snapshot_scan_files` omits it, so dropping an NXC workspace in interactive mode never triggers reprocessing. Batch runs pick it up; the watch loop does not.

**Important — quality and scale:**

7. **`/analyze` ignores `--workers`** — `_process_analyze_requests` is a plain serial loop. It is the slowest interactive path and the one actually used during an engagement; the v0.14 parallelism went to the batch paths instead. Two-phase (parallel analyze → serial write) would fix it, same shape as the AutoRecon loop.
8. **`--workers` defaults to 1** — all parallelism ships off. Consider defaulting to 2-4.
9. **`_find_host_note_by_ip` is O(n²)** — reads and parses *every* host note on every call, once per host per scan (≈250k file reads at 500 hosts). Build the lookup once per run, as `_build_known_hosts_lookup` already does.
10. **Spinner output garbles under `--workers > 1`** — `_Spinner` writes `\r` to stderr unguarded from every worker thread; `_LLM_PRINT_LOCK` exists but does not cover it.
11. **Sequential LLM calls in the Nmap/Nessus/Burp scan-file loops** — still serial. Low priority; scan-file counts are usually small.
12. **Finding consolidation is inverted** — dedup by plugin_id is the right default but there is no way to split findings back out or manually group unrelated ones.
13. **Prompts are hardcoded** — no template system for engagement-specific context, custom output sections, or per-prompt temperature.
14. **`_extract_credentials` colon-split produces false positives** — the bare `user:pass` line scan turns any `Key: Value` line into a credential (`Server: Apache` → user `Server`). Needs a context guard or a confidence field.
15. **Investigate checkbox labels are rebuilt from the current scan's service name, desyncing them from their own deep dive results.** `_summarize_open_ports_merged` (mAIpper.py:3113) renders the label as `f"- [{cb}] Investigate: {svc_name} ({port_label})"`, where `svc_name` comes from the *new* scan. `checkbox_states` is keyed by `(protocol, port)`, so the `[x]`/`[/]` state survives a re-scan — but the label does not. A host first scanned as `smb` and later as `microsoft-ds` flips `Investigate: SMB (tcp/445)` to `Investigate: MICROSOFT-DS (tcp/445)`.

    Why it matters: `_write_deep_dive_result` titles its callout `Analysis: <topic>` using the label *at analysis time*, and `_scan_host_note_for_deep_dives` matches topics by exact string. After a rename the `[/]` checkbox and its `## Analysis` callout no longer share a name, and re-checking the box appends a **second** callout for the same port under the new name. Surfaced by the `nmap_merge` golden snapshot.

    Options: key the label off the port and keep the first-seen service name; or store the original topic in the line so renames stay traceable. Either way `tests/golden/` must be regenerated and the diff reviewed.

**RAG:**

16. **`_load_rag_matrix` caches every chunk's full text in RAM** — the `meta` list holds `text` for all chunks, but only the top-k are ever read. On a large index that is hundreds of MB of needless resident memory. Keep ids/vectors in memory and fetch text for the k hits by id.
17. **Pure-Python retrieval fallback is brittle** — `struct.unpack(f"{dim}e", blob)` raises on any dim mismatch, where the numpy path tolerates it via `frombuffer`.
18. **RAG index path is `Path.cwd()`** — running mAIpper from a different directory silently loses the index.

**Missing parsers (high-value):**

19. **CrackMapExec** — bulk spray / domain enumeration results.
20. **Responder logs** — LLMNR/NBT-NS hash captures.
21. **BloodHound JSON** — shortest paths to DA, kerberoastable accounts, AS-REP targets.
22. **Metasploit db export** — sessions, loot, modules run.

**Architecture / robustness:**

23. **19 silent `except Exception: pass` handlers** — several hide real failures (e.g. loot/misc read errors). Audit and log at debug minimum.
24. **Canvas full rebuild on every run** — slow for large assessments; blows away manual positioning (mitigated by stable node IDs).
25. **No scope tracking** — no in-scope/out-of-scope list, no "confirmed tested" vs "discovered untested" distinction.
26. **Interactive analysis requires an Obsidian round-trip** — want `/analyze <host> <topic>` direct from the prompt.
27. **Persistent chat history** — session chat is lost on exit.
28. **Multi-IP host merging** — `/merge` still only matches IP+hostname pairs on a single note, not the three-note case (IP-A.md + IP-B.md + hostname.md for one physical host). Note that `ips` now survives re-scans as of v0.15, which was the blocker. `_detect_and_merge_host_notes` (mAIpper.py:6394) currently does pairwise `(keep, delete)` merges one pair at a time; the three-note case needs either a transitive/union-find grouping pass (merge all notes sharing any signal into one group before picking a single keeper) or repeated `/merge` passes to fully converge — a single pass over a 3-note group only merges the first pair found for a given key, leaving the third note unmerged until the next run.
29. **Burp XML is parsed twice per file** — once for the root-tag check, once by `parse_burp_xml`.
30. **Single 15k-line file** — navigable via the architecture list above, but the six-writer body-assembly duplication was the concrete cost until the v0.16 section-dict serializer collapsed it.
31. **`/merge` is silent until manually invoked — Enter-refresh doesn't mention pending duplicate notes.** The Empty Enter flow already reports pending analyze/investigate checkboxes; it should also run (or dry-run) `_detect_and_merge_host_notes`-style detection and surface something like `2 host notes look like duplicates — run /merge` alongside the existing pending-items report, so operators don't have to think to run `/merge` after adding a hostname/IP cross-reference by hand.
32. **No dedicated "Analyze: Operator Notes" checkbox.** Today `## Operator Notes` (host notes and scan notes) is only ever injected as passive `[OPERATOR]` / `[OPERATOR SCAN NOTES]` context into *other* prompt builders (`build_operator_notes_lookup`, mAIpper.py:3006) — there's no way to ask the LLM to look at what you just wrote on its own terms. Two exceptions now exist: `Loot/Credentials.md` operator notes get a dedicated two-pass interpretation (`_interpret_credential_operator_notes`, mAIpper.py:7657: Python regex match → LLM fallback for ambiguous access language), and Misc/Injestor scan notes (v0.19) run a targeted credential re-extraction pass on `/analyze` when operator notes are present (see **Operator-guided credential re-extraction** above) — but that's still folded into the generic `Analyze: Misc` checkbox, not a dedicated one, and it only covers Misc's credential-extraction path. Nmap/Nessus/Burp/AutoRecon scan notes and host notes still only get the passive injection. A real `- [ ] Analyze: Operator Notes` checkbox, wired through the existing `/analyze` checkbox flow for every note type, that runs a focused pass over just that section — surfacing implied action items, flagging contradictions with scan data, or catching missed credentials/access the same way the Credentials.md and Misc passes do — is still the more general fix.

33. **`/merge` drops `## Access`, `## NXC Enumeration` and `## Critical Findings`.** `_merge_two_host_notes` rebuilds the kept note from a hard-coded `MERGE_SECTIONS` list that predates those three sections (and the `critical_flags` they back), so merging an IP note into a hostname note silently discards confirmed-access tables, NXC enumeration and confirmed NSE vulnerabilities from both. `## Creds` is handled separately (v0.19). Fix: drive the merge from `BODY_SECTION_ORDER` instead of its own list.

### Prioritized next steps

| Priority | Item | Why |
|---|---|---|
| 1 | Exploitation / access tracking (#1) | Kill chain is the core of a pentest report; completely missing. The section-dict serializer (v0.16) means this now touches one shared render function instead of six writers, and all six now preserve `## Access` correctly (v0.17) |
| 2 | Fix ingestion gaps: nikto + nxc watching (#5, #6) | Input is silently dropped today — worst kind of bug for an evidence tool |
| 3 | BloodHound parser + AD Canvas (#2, #21) | Required for internal assessments; pairs with Users Canvas |
| 4 | LLM-assisted finding drafting (`/draft-findings`) (#3) | Biggest reporting quality gap |
| 5 | Parallelize `/analyze` + raise `--workers` default (#7, #8) | Slowest interactive path; parallelism currently ships off |
| 6 | Evidence blocks in findings (#4) | Bridges note-taking and reporting |
| 7 | CrackMapExec + Responder parsers (#19, #20) | Daily-driver tools, high return |
| 8 | `_find_host_note_by_ip` lookup cache (#9) | O(n²) file I/O; bites on large engagements |
| 9 | Scope management (#25) | Required for client-facing deliverables |
| 10 | Surface pending merges on Enter-refresh (#31) | `/merge` only runs when the operator remembers to type it; cross-referencing a hostname/IP by hand today produces a mergeable pair that nothing flags |
| 11 | Transitive multi-note merge (#28) | Pairwise merge leaves 3-note duplicate groups (two IPs + a hostname note) only partially merged in one pass |
| 12 | `Analyze: Operator Notes` checkbox (#32) | Host/scan operator notes only ever feed *other* prompts passively; no way to ask the LLM to react to them directly, unlike Credentials.md notes which already get this |
