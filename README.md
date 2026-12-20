# RSCO CLI (`rsco`)

Manage your entire RSCO Cloud organization, custom domains, instant subdomains, business mail, calendar events, booking links, and workplace tasks from your terminal over an end-to-end encrypted (`ECDH P-256` + `AES-256-GCM`) binary wire protocol.

## Install

```bash
cargo install --git https://github.com/rsco-repo/rsco-cli.git
```

## Quick Start

```bash
# Sign in interactively in browser or terminal
rsco auth login --web

# Run guided setup wizard (workspace, custom domain/subdomain, DNS, mailbox)
rsco init
```
