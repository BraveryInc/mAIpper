# Plan: agent-based scan analysis

Status: planned, not started. Written 2026-12-19 from a design conversation.

## Why

The local Ollama analysis has tended to be weak. The goal is to have an agent
(Claude) do the analysis step instead, while mAIpper keeps doing everything it
already does well.

## Approach

mAIpper stays a normal Python script. Day to day you run it the same way.

1. **Parsing stays in Python.** The parsers (`parse_nmap_xml`,
   `parse_nessus_xml`, `parse_burp_xml`, and the rest) keep turning raw scan
   output into clean, structured findings. No change here.
2. **The analysis call is swapped.** Where mAIpper calls the local model today
   (`ollama_chat`, fed by the `build_*_ollama_prompt` builders), it hands the
   structured findings to an agent instead. Two ways to do that:
   - **Claude Agent SDK for Python**: a function call inside `mAIpper.py`. The
     cleaner long-term option.
   - **Headless Claude Code**: shell out to `claude -p` with a custom slash
     command. Quick and dirty, good for proving the idea.
3. **The agent does the thinking.** It researches findings, looks up CVEs, and
   writes Obsidian notes.

### Pipeline vs agent

The current pipeline is one prompt, one answer. An agent loops: it spots an old
OpenSSH version, looks up the CVE, checks the vault for an existing note on it,
writes one if missing, and links it to the host. That loop is the point of the
change.

### Obsidian vault access

The vault is just a folder of markdown, so Claude Code can read and write it
directly. No Obsidian API or plugin is needed. Keep the vault under git so any
bad agent write can be rolled back.

The vault holds scan data, so its git repo must be separate and private. This
repo is public and already ignores `Obsidian/` and `scans/` in `.gitignore`;
keep it that way.

## Build path

1. Create test data (generic, per the example-data rule in `CLAUDE.md`).
2. Run the analysis once by hand in Claude Code inside the mAIpper folder,
   steering it as it goes.
3. Once it works, have Claude Code write the working steps down as either
   `CLAUDE.md` guidance or a custom slash command (working name
   `/agent-analyze`; mAIpper's interactive mode already has its own `/analyze`,
   so pick a name that won't be confused with it).
4. Trim that write-up to the path that actually worked. Cut the wrong turns.
5. Then wire mAIpper to call it, via the SDK or `claude -p`.

## Open questions to settle when building

- Whether the agent writes notes itself or returns text that mAIpper's existing
  writers (`_set_body_section`, the `create_*_vault` functions) put in place.
  The existing writers preserve `status` and `## Operator Notes`; an agent
  writing directly would need to respect the same rules.
- Whether to keep Ollama as a fallback (`--no-ollama` and the incremental state
  already exist to lean on).
- Whether `validate_ai_output` still runs on agent output.

## Constraints

- **Rules of engagement.** Sending client scan data to a cloud model has to be
  allowed by the engagement ROEs. Check before using this on real work.
- **Homelab first.** Claude can't be connected to work systems yet, so the
  homelab is the rehearsal space for this.
- **Untrusted scan content.** Banners, page titles and plugin output come from
  target hosts. An agent with file-write access makes prompt injection from that
  content more consequential than it is with a text-only local model, so keep
  the agent's write access limited to the vault.
