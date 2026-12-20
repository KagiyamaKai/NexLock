---
title: NEXLOCK Obsidian Vault
tags:
  - nexlock
  - meta
---

# NEXLOCK Documentation Vault (Obsidian)

This folder is an [Obsidian](https://obsidian.md/) vault: a linked, graph-friendly
version of the NEXLOCK documentation. It is meant to be opened directly in Obsidian.

## How to open

1. Install Obsidian (free) from <https://obsidian.md/>.
2. Choose **Open folder as vault**.
3. Select this `NEXLOCK/vault` folder.
4. Start at [[00 Home|Home]].

## Conventions

- Every note starts with YAML frontmatter (`title`, `tags`, optional `status`).
- Links use Obsidian wikilinks: `[[Note Name]]`, `[[Note Name#Heading]]`.
- Callouts are used for emphasis:
  - `> [!info]` background or context
  - `> [!tip]` practical advice
  - `> [!warning]` limitations and risks
  - `> [!success]` verified / implemented
  - `> [!question]` open questions
- Diagrams use Mermaid code blocks (enabled in Obsidian by default).
- Tags: `#nexlock`, `#architecture`, `#security`, `#cloud`, `#sync`, `#database`,
  `#frontend`, `#agent`, `#testing`, `#limitations`, `#meta`.

## Relationship to the Markdown docs

The `NEXLOCK/docs/` folder holds the formal specification documents
(`ARCHITECTURE.md`, `SECURITY.md`, `DATABASE.md`, `UI_UX.md`). This vault
summarises and cross-links the same information for browsing in Obsidian, and
adds implementation notes gathered while building the project. When the two
disagree, the `docs/` folder and the source code are authoritative.

> [!warning] Secrets
> Never store passwords, Neon connection strings, cloud token secrets, or SMTP
> app passwords in this vault or anywhere else in the repository.

## Map of content

See [[00 Home]] for the full index.
