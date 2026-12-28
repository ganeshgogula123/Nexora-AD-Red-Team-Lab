# Nexora Architecture Overview

## Security-Separated Design

Nexora enforces a strict boundary between the **public-safe presentation layer** and the **deliberately vulnerable Active Directory lab**:

1. **Zone A — Application & Dashboard Stack (Docker / Static):**
   - `frontend/` served by `nginxinc/nginx-unprivileged:1.27-alpine` (UID `101`), read-only rootfs, `cap_drop: [ALL]`, `no-new-privileges:true`, bound exclusively to `127.0.0.1:8080`.
   - Zero mandatory backend framework (no Flask required). All 15 interactive modules consume verified static JSON, Markdown, and PDF files.
   - `backend/` provides an **on-demand** Python verifier (`--profile verify`) for schema validation, BFS reachability testing, and asset syncing.
2. **Zone B — Isolated Active Directory Lab (VirtualBox `nexora-isolated`):**
   - Internal-only VirtualBox network (`--nic1 intnet --intnet1 nexora-isolated --nic2 none`).
   - Zero route to host LAN, Docker bridge, or internet.
   - Clipboard and drag-and-drop disabled between host and lab VMs.
