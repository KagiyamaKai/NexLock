---
title: NEXLOCK Home
tags:
  - nexlock
  - moc
---

# NEXLOCK - Knowledge Base

**NEXLOCK** is a local-first Windows 11 desktop app that password-protects
selected applications. Built with Rust + Tauri 2 + React/TypeScript, local
SQLite, Argon2id, AES-256-GCM + DPAPI, TOTP (Google Authenticator), Windows
Hello, optional SMTP email, and optional Neon PostgreSQL cloud sync via a
separate Rust backend.

> [!abstract] Quick facts
> - **Offline-first**: all local security works without a network.
> - **User-mode protection agent** closes protected apps and shows a lock prompt.
> - **Optional cloud sync** via a durable local queue that never discards events.
> - **Honest scope**: not a boundary against administrators or malware; no webcam intruder capture in this build.

## Start here

- [[01 Product/Features|Features]] - what NEXLOCK does
- [[01 Product/Screens|Screens]] - all 13 screens
- [[01 Product/UI Design System|UI Design System]] - palette, typography, components
- [[02 Architecture/Architecture Overview|Architecture Overview]] - how the pieces fit
- [[03 Offline-First & Cloud/Offline-First Design|Offline-First Design]] - the core promise
- [[04 Security/Security Model|Security Model]] - assets, boundaries, rules
- [[06 Development/Getting Started|Getting Started]] - build and run

## Map of content

### 01 Product
- [[01 Product/Features|Features]]
- [[01 Product/Screens|Screens]]
- [[01 Product/UI Design System|UI Design System]]

### 02 Architecture
- [[02 Architecture/Architecture Overview|Architecture Overview]]
- [[02 Architecture/Runtime Processes|Runtime Processes]]
- [[02 Architecture/Core Library|Core Library]]
- [[02 Architecture/Protection Agent|Protection Agent]]
- [[02 Architecture/IPC Protocol|IPC Protocol]]
- [[02 Architecture/Tauri Shell|Tauri Shell]]
- [[02 Architecture/Frontend|Frontend]]

### 03 Offline-First & Cloud
- [[03 Offline-First & Cloud/Offline-First Design|Offline-First Design]]
- [[03 Offline-First & Cloud/Sync Queue|Sync Queue]]
- [[03 Offline-First & Cloud/Cloud Sync Client|Cloud Sync Client]]
- [[03 Offline-First & Cloud/Cloud Backend|Cloud Backend]]
- [[03 Offline-First & Cloud/Cloud API Reference|Cloud API Reference]]

### 04 Security
- [[04 Security/Security Model|Security Model]]
- [[04 Security/Authentication Matrix|Authentication Matrix]]
- [[04 Security/Cryptography|Cryptography]]
- [[04 Security/Threat Model & Limitations|Threat Model & Limitations]]
- [[04 Security/Secrets Handling|Secrets Handling]]

### 05 Data
- [[05 Data/Local Database|Local Database]]
- [[05 Data/Neon Schema|Neon Schema]]

### 06 Development
- [[06 Development/Getting Started|Getting Started]]
- [[06 Development/Build Notes|Build Notes]]
- [[06 Development/Testing|Testing]]
- [[06 Development/Development Progress|Development Progress]]
- [[06 Development/Known Issues|Known Issues]]
- [[06 Development/Glossary|Glossary]]

## Status at a glance

| Area | Status |
| --- | --- |
| Core library + SQLite migrations | Implemented, tests passing |
| Protection agent + IPC + lock prompt | Implemented, launches and serves pipe |
| Tauri shell (~95 commands) | Implemented, builds |
| React UI (13 screens) | Implemented, strict typecheck + build pass |
| Cloud backend (axum + sqlx) | Implemented, verified against Neon |
| Live desktop-to-cloud sync test | See [[06 Development/Testing]] |
| Intruder webcam capture | Not implemented (documented) |

Tags: #nexlock #moc
