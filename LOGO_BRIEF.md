# AgentShield — Project Summary & Logo Design Brief

## 1. Project Overview
- **Name:** AgentShield
- **Track:** INCURSION 2027 · Sector 01: Rogue Protocol · RP-2 (Agent Safety & Trust)
- **One-Line Summary:** A deterministic **AI safety checkpoint** that sits between an AI agent and its tools—treating every AI tool request as an untrusted proposal and checking permissions, data sensitivity, and session risk before anything executes.
- **Core Philosophy:** *"Permissions that shrink as risk grows."*

## 2. How It Works (The Story Behind the Brand)
1. **The Problem:** AI assistants read documents, emails, and web pages, then call real tools (like reading files or sending messages). Hidden instructions inside untrusted text (indirect prompt injection) can trick an AI into leaking confidential data.
2. **The Solution:** AgentShield places a deterministic **Policy Broker** in front of the tools:
   - Every session starts with narrow, task-only permissions.
   - As external/untrusted content enters the conversation, the session risk level rises monotonically (`T0 Clean` → `T1 External Text` → `T2 High Risk`) and never drops back down.
   - Confidential data rules and canary tripwires block unauthorized leaks *before* any tool runs, while normal safe work still completes.
   - Every allow/block decision is recorded in a tamper-evident audit log with a plain-English explanation.

## 3. Brand Personality & Tone
- **Feel:** Calm, trustworthy, transparent, protective, modern developer-security (clean and reassuring rather than dark/aggressive).
- **Audience:** Developers, security teams, and general users who want AI assistants they can safely trust with real tools.

## 4. Visual Metaphors for the Logo
1. **Shield + Checkpoint Gate:** A clean geometric shield crossed or divided by a crisp checkpoint line or verification tick—representing the Policy Broker sitting between the AI and its tools.
2. **Shrinking Concentric Shield:** Nested shield or ring layers tightening inward around a central core—visually representing *"permissions that shrink as risk grows."*
3. **Bounded AI Spark:** A minimal 4-point AI star/node safely enclosed inside a rounded geometric shield with a subtle checkmark.

## 5. Color Palette (Matches the AgentShield UI)
| Role | Color | Hex |
|---|---|---|
| **Primary Trust Blue** | Blue 600 | `#2563EB` |
| **Policy Indigo** | Indigo 600 | `#4F46E5` |
| **Safe / Verified Emerald** | Emerald 600 | `#059669` |
| **Daylight Sky Accent** | Sky 300 / Sky 50 | `#7DD3FC` / `#F0F9FF` |
| **Wordmark & Ink** | Slate 900 | `#0F172A` |
| **Blocked / Alert (Accent only)** | Rose 600 | `#E11D48` |

## 6. Usage Requirements
- Must remain crisp and recognizable at small sizes (e.g., `32×32` / `40×40` browser header icon and favicon) as well as on presentation slides and GitHub READMEs.
- Works cleanly on bright white (`#FFFFFF`) and soft sky/indigo (`#F0F9FF`) backgrounds.
