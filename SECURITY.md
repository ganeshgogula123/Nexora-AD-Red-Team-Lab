# Security Policy — Nexora AD Red Team Simulation Lab

## Authorized Use & Lab Isolation Boundary

**Nexora Systems (`nexora.local`)** is a strictly defensive-education and authorized red-team simulation lab.

- **DO** run the Active Directory lab scripts **only** inside an isolated, internal-only virtual network (`nexora-isolated`, `--nic2 none`, no internet route, no bridged/host route).
- **DO NOT** execute offensive commands, enumeration tooling, or AD provisioning scripts against any production, corporate, educational, or third-party system you do not explicitly own and have written authorization to test.
- **DO NOT** connect the public-facing or Dockerized web dashboard container to the vulnerable Active Directory virtual network.

## Synthetic Lab-Only Credentials

All credentials referenced in `scripts/` and documentation are **synthetic lab-only placeholders** generated strictly for disposable local VirtualBox VMs (never real or reused passwords). Before running live VMs, rotate them using environment variables or interactive prompts (`-InteractivePasswords` / `-GenerateRandomPasswords`).

## What Must Never Be Committed

- Virtual machine images (`.vdi`, `.vmdk`, `.vhd`, `.vhdx`, `.ova`, `.ovf`, `.iso`)
- VM snapshots, saved states, or memory dumps (`.sav`, `.mem`, `.dmp`, `.raw`)
- Real or lab Kerberos tickets / hash captures (`.kirbi`, `.ccache`, `.hashes`, `.ntds`, `.dit`)
- `.env` files, API keys, TLS private keys (`.pem`, `.key`, `.pfx`), or SSH keys
- Personal data, host-specific user paths, or real SharpHound/BloodHound exports from non-lab domains

## Reporting a Vulnerability

If you discover a security flaw in the Nexora dashboard, Docker configuration, Python verification tools, or PowerShell scripts:

1. **Do not** open a public issue containing exploit details or credentials.
2. Contact the repository maintainer privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability**).
3. Include affected file(s), reproduction steps, and potential impact. We aim to acknowledge reports within **72 hours**.

## Container Security Controls

- Non-root Nginx (`nginxinc/nginx-unprivileged` / UID `101`)
- Read-only root filesystem with writable `tmpfs` strictly for `/tmp` & Nginx runtime dirs
- `cap_drop: [ALL]`, `no-new-privileges:true`, no privileged mode, no Docker socket mount
- Localhost-bound port (`127.0.0.1:8080:8080`) with strict HTTP security headers (CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`)
