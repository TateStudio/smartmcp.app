---
title: ChronoGraph Vault & Memory Studio
description: Enable memory for a profile, save notes to ChronoGraph Vault, and explore related records with Lenses and Spatial Canvas.
section: Memory Studio
order: 9
---

# ChronoGraph Vault & Bi-Temporal Memory Studio

**ChronoGraph Vault** gives a SmartMCP profile optional, long-term project memory that carries decisions, conventions, and context cleanly across assistants and sessions—with built-in visibility controls, sensitivity tiers, and prompt-injection protection.

> **Off by default:** Every new profile starts with memory disabled (`builtin_memory_enabled = false`). Turn it on per profile in one click from [Home](https://smartmcp.app/dashboard) or [Profiles](https://smartmcp.app/profiles).

## What to store (and what to leave out)

You do not need Vault memory just to connect apps to a profile. Turn it on when your team wants decisions and conventions to outlive a single chat.

- **Good fit:** release freeze rules, architecture choices, onboarding briefs, recurring team preferences, and links to approved records.
- **Never store:** API keys, passwords, OAuth tokens, or private customer data that belongs in an external system of record.

### Worked example: save, inspect, recall, and retire a rule

1. **Save a dated decision (`memory__remember`):** Store `"2026-12-23: Deployments for web-app freeze on Fridays after 15:00 UTC; hotfixes require release-lead approval"` with `topic_key: "ops/deploy-window"`, `visibility_scope: "workspace_shared"`, and `sensitivity: "internal"`. SmartMCP checks for leaked secrets before saving and returns one canonical episode ID.
2. **Inspect it:** Open [Memory](https://smartmcp.app/memory) (or call `memory__inspect_scope`) to verify the profile, visibility scope, sensitivity level, and version history.
3. **Recall it later (`memory__recall`):** Ask *"When is the web-app deploy freeze?"* — SmartMCP returns the note wrapped inside `<smartmcp_memory>` tags with its date and source metadata. Pass `explain: true` when you want a compact, clearance-safe explanation of *why* each item was returned (`whyRetrieved`, `source`, `lastConfirmedDate`, `status`, `visibility`, `sensitivity`, `evidenceCount`, `confidence`, and `hasContradiction`).
4. **Update or remove cleanly:** When the policy changes, supersede it non-destructively with `memory__invalidate` (keeping history) or delete it explicitly with `memory__forget` (or workspace-admin GDPR erasure via `POST /api/v1/memory` `action: "gdpr_erase"`).

## Living Markdown Notes

Notes saved through `memory__remember`, [Memory Studio](https://smartmcp.app/memory), or `smartmcp-bridge vault sync` share one clean Markdown format:

- **Frontmatter:** `title`, `type`, `aliases`, `tags`, `pinned`, `topic_key`, `wing`, `room`, `decay_tier` (`evergreen`, `standard`, `ephemeral`), and `saga`.
- **WikiLinks & callouts:** `[[Page|Alias]]`, `[[Note#Heading]]`, `![[Embed]]`, and structured callouts such as `> [!decision]-`.
- **Living updates:** Reusing the same `topic_key` (for example `architecture/auth-model`) updates the note in place while saving a version snapshot you can restore later.

## The 23 Memory Tools & Resources

Once enabled on a profile, SmartMCP exposes **23 typed `memory__*` tools** grouped into four everyday jobs:

| Group | Key Tools | What they do |
| :--- | :--- | :--- |
| **Capture & Recall** | `memory__remember`, `memory__recall`, `memory__reflect`, `memory__handoff`, `memory__forget`, `memory__invalidate`, `memory__inspect_scope` | Save notes, search by meaning + time window (`after`, `before`, `as_of`), synthesize answers across notes + briefs + directives, hand off work between assistants, or supersede/delete old facts. |
| **Briefs & Directives** | `memory__upsert_brief`, `memory__get_brief`, `memory__set_directive`, `memory__list_directives` | Maintain curated **Standing Briefs** (instant session-start summaries) and priority-ordered **Scoped Directives** for a profile or workspace. |
| **Entity Graph & Diagnostics** | `memory__upsert_entities`, `memory__link_entities`, `memory__search_graph`, `memory__get_episodes`, `memory__build_communities`, `memory__summarize_saga`, `memory__diagnose`, `memory__expand_source` | Track relationships between systems and people, inspect historical episodes, summarize multi-step sagas, and detect or heal stale links. |
| **Notes, Lenses & Canvas** | `memory__edit_section`, `memory__update_frontmatter`, `memory__base_query`, `memory__canvas_export` | Edit sections cleanly, run structured `.base` Lens views (`table`, `cards`, `list`, `kanban`), and export lossless `.canvas` visual maps. |

**Readable MCP Resources:** Clients that support MCP resources can read briefs and profiles directly without a tool call:
- `smartmcp://memory/brief/{slug}` (instant Standing Brief boot read)
- `smartmcp://memory/profile/{profileId}/summary`, `.../episodes`, `.../graph`
- `smartmcp://memory/note/{id_or_key}`, `smartmcp://memory/base/{view}`, `smartmcp://memory/canvas/{id}`, `smartmcp://memory/health.json`

Pass `expected_version` when updating briefs, directives, or notes via MCP — or send `X-SmartMCP-Require-CAS: 1` with `expectedVersion` across REST updates (`PATCH /api/v1/memory`, `upsert_brief`, `save_base`, `save_canvas`, and `PATCH /api/v1/governance/lenses`) — so concurrent edits never silently overwrite newer changes.

## Conflict-Safe Concurrent Editing, Explainable Recall & User Feedback

- **Optimistic CAS & side-by-side conflict diff:** When a teammate or assistant updates a note, Standing Brief, Lens, or Spatial Canvas while you are editing an older version, SmartMCP rejects the stale write with `409 version_conflict`, archives every prior revision (`memory_note_versions`, `memory_base_versions`, `profile_tool_lens_versions`), and returns the `latest` snapshot alongside actor attribution (`updatedByActorType`, `updatedByClient`) and four recovery actions (`compare`, `reload`, `merge`, `save_copy`). Standing Brief saves automatically preserve `<!--smartmcp:brief_meta:...-->` provenance comments, and conflicts against higher-sensitivity items stay MAC-opaque (`latest` omitted).
- **Opt-in explainable recall (`memory__recall(explain: true)`):** Kept `false` by default for compact wire payloads; pass `explain: true` to attach a MAC-filtered explanation to every recalled match showing `whyRetrieved` (`pinned`, `title_match`, `body_match`, `semantic_or_token_match`, `salience_ranking`, `high_confidence`, `corroborated`), `source`, `lastConfirmedDate`, `status` (`active`, `invalidated`, `superseded`), `visibility`, `sensitivity`, `evidenceCount`, `confidence`, and `hasContradiction`.
- **User-Controlled Memory Feedback & Correction (`/api/v1/memory/feedback`):** Directly from [Memory Studio](https://smartmcp.app/memory) or `POST /api/v1/memory/feedback`, rate any recalled note or relation as **`helpful`**, **`incorrect`**, **`outdated`**, or **`irrelevant`** — feedback updates live recall ranking and usefulness metrics (`GET /api/v1/memory/feedback`) immediately so accurate notes rise and stale or noisy notes step aside. You can also take one-step corrective actions via `actionMode`:
  - **`supersede_with_correction`**: Atomically creates a corrected version (honoring `expectedVersion` CAS checks, secret scrubbing, and Unicode smuggling protection), archives the prior revision, and supersedes the old entry so future recalls immediately return the updated truth.
  - **`make_private`**: Restricts the note to `actor_private` scope so personal context is immediately removed from shared profile or workspace recall while respecting clearance and actor isolation boundaries.
  - **`mark_outdated`**: Marks the entry outdated without deleting its historical audit trail.

## How Isolation, Safety & Erasure Work

- **Visibility scopes & sensitivity tiers:** Control whether a note stays private to one profile (`private_profile`), shared with specific profiles, private to a single actor (`actor_private`), or visible across the workspace (`workspace_shared`) across `public`, `internal`, `confidential`, and `restricted` clearance tiers.
- **Freshness & salience:** Frequently used notes stay prominent, `#pinned` notes never decay, and older notes automatically carry `[as of YYYY-MM-DD]` timestamps so your assistant never treats outdated info as current.
- **XML armor, smuggling defense & read-time quarantine:** Every recalled note, graph summary, brief, and memory resource is scrubbed for secrets and wrapped in `<smartmcp_memory>` XML tags. SmartMCP hard-blocks even a single hidden Unicode Tag-block smuggling character (`U+E0000..U+E007F`) while preserving legitimate compound emoji sequences, and any stored entry containing prompt-injection instructions is automatically quarantined on read until reviewed or removed with `memory__forget`.
- **Untrusted memory containment:** By default (`allowUntrustedMemory: false`), untrusted notes from other profiles or shared workspace scopes are blocked from leaking into a different profile's context.
- **Complete GDPR Article 17 erasure:** Workspace admins can wipe an entire profile's or workspace's memory (`POST /api/v1/memory`, `action: "gdpr_erase"`) across all memory tables and graph stores, with verified zero-row confirmation and signed erasure receipts.

## Memory Studio (`/memory`) & Local Vault Sync

- **Visual Explorer:** Open [Memory](https://smartmcp.app/memory) to browse your knowledge graph on a full-bleed interactive canvas alongside a clean Notes, Clusters, and Compose rail.
- **Bidirectional Local Sync:** Preview and sync Markdown notes, `.base` Lenses, and `.canvas` maps with a local folder using `smartmcp-bridge`:

```bash
smartmcp-bridge vault sync ~/SmartMCP-Vault/Engineering --profile "$SMARTMCP_PROFILE_ID" --dry-run
```

## Agent Muscle Memory (Self-Healing Tool Hints)

Profiles can also opt into **Agent Muscle Memory** (`muscleMemoryEnabled: true` in [Profiles](https://smartmcp.app/profiles); off by default):

- **Zero-secret learning:** When a tool call fails schema validation and succeeds on retry, SmartMCP looks only at the argument *key names and value types* (never values, secrets, or personal data) to draft a 1-line hint.
- **Human-approved sharing:** Reviewers promote or dismiss candidate hints in [Profiles](https://smartmcp.app/profiles) or via `/api/v1/muscle-memory`. Once promoted, every assistant on that profile automatically receives the hint on validation errors and tool discovery so the team stops repeating the same mistake.
