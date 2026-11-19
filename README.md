# dns-eyes

Verification, monitoring and a live portal for Infoblox-based anycast DNS
deployments spread over many data centers.

dns-eyes answers one question per data center: are its resolvers healthy and
reachable from where clients actually are? It logs in to Infoblox NIOS members
over SSH to check BGP, BFD, service status and upstream resolution, runs `dig`
from probe hosts in other regions against the anycast VIPs, rolls the results up
per check, role and DC, and keeps the history in a database behind a web portal.

## Features

- **Verification matrix.** `verify.yaml` defines DCs, roles (for example `ns`
  and `ens`), anycast VIPs and the checks each role runs. A run expands into
  DC × role × check × target and executes it with bounded concurrency.
- **Infoblox checks** over the NIOS CLI: `infoblox_status`, `infoblox_bgp`,
  `infoblox_bfd`, `infoblox_ping`, `infoblox_dns_recursion`,
  `infoblox_dns_upstream_ipv4`.
- **Probe checks** with `dig` from regional probe hosts:
  `probe_dig_resolver_tcp`, `probe_dig_hostname_bind` (which instance answers
  behind a VIP), `probe_dig_instance_fqdn`, `probe_dig_instance_dns_service`.
- **DC-less probing.** Point probes at any anycast VIP without defining a DC.
- **Infoblox Grid inventory (read-only).** Snapshots of members, zones, NS
  groups, hardware and licenses pulled from WAPI, with per-member static
  licenses read from the Grid Master over SSH.
- **Reports.** Every run is stored; runs can be listed, shown and diffed, and
  rendered as static HTML (GitHub Pages layout or store-based).
- **Portal.** FastAPI with Jinja2, Alpine.js and HTMX; no Node build. World
  map, per-DC dashboards, run history, verify and probe consoles, scheduled
  verification, check results, Grid pages, and admin pages for DCs, probes,
  check policy, encrypted secrets, users and roles, config files and backups.
- **Access control.** Per-module RBAC (`none` / `readonly` / `admin`), local
  accounts, and optional SAML SSO through
  [py-duo](https://github.com/liozzazhang/py-duo) with IdP group → role mapping.

## Requirements

- Python 3.11+
- `ssh`, plus `sshpass` for password authentication
- `dig` on the probe hosts (or locally, for probes declared as `localhost`)

## Install

```bash
pip install -e ".[dev]"            # CLI only
pip install -e ".[dev,server]"     # CLI + portal
pip install -e ".[dev,server,sso]" # + SAML SSO (needs libxmlsec1)
```

## Configuration

| File | Purpose | Template |
|------|---------|----------|
| `config/verify.yaml` | Verification matrix: DCs, roles, VIPs, checks, options | `config/verify.example.yaml` (annotated) |
| `config/ssh_profiles.yaml` | Probe hosts by region and DC, SSH users and credentials for probes and Infoblox | `config/ssh_profiles.example.yaml` |
| `dns-eyes.yaml` | Portal, store, auth, SSO, Infoblox WAPI, scheduler | `dns-eyes.example.yaml` |

`config/verify.yaml` in the repository is a small sample using documentation
addresses (RFC 5737). `ssh_profiles.yaml` and `dns-eyes.yaml` are gitignored.
`dns-eyes.yaml` is found by walking up from the working directory, or set
`DNS_EYES_CONFIG`.

### Instances (`compute.yaml`)

Per-DC instance lists (names, management IPs) come from `<dc_root>/<dc>/compute.yaml`.
Point `defaults.dc_root` in `verify.yaml` (or `--dc-root`) at a local checkout.
On a portal host without a checkout, configure **Admin → DC Sites →
compute.yaml source** instead: a GitHub repository, ref and directory, plus the
name of a portal secret holding a read-only token. The portal mirrors the YAML
files into versioned snapshots next to the database and keeps using the last
good snapshot if GitHub is unreachable.

### Secrets

Operational credentials (probe SSH, Infoblox WAPI, Grid Master SSH, the GitHub
token) live in **Admin → Secrets**, encrypted with AES-GCM using a master key
from `DNS_EYES_SECRETS_KEY` or `config/.secret/secrets.key`. Config blocks
reference them with `*_secret_ref`; environment variables and inline values are
fallbacks. JWT signing uses `DNS_EYES_SECRET_KEY`.

## CLI

```bash
# Verification
dns-eyes preflight --dc dfw14                      # SSH reachability of probes and Infoblox members
dns-eyes verify --dc dfw14                         # run every check configured for the DC
dns-eyes verify --dc dfw14 --store                 # ...and save the run to the store

# Probes
dns-eyes probe --dc dfw14                          # probe checks for one DC
dns-eyes probe --dc dfw14 -- dig @192.0.2.1 example.com +short
dns-eyes probe --anycast 192.0.2.53 --region lax,ord,iad
dns-eyes probe --anycast 192.0.2.53 --region all --queries "example.com +vc"

# Infoblox
dns-eyes infoblox --dc dfw14 -- show bgp summary
dns-eyes grid sync                                 # snapshot the Grid over WAPI
dns-eyes grid prune

# Store and reports
dns-eyes report list
dns-eyes report diff
dns-eyes report import-all docs/src
dns-eyes report generate --layout ghpages

# DC configuration in the store
dns-eyes dc import-all --config config/verify.yaml --dc-root ./dc
dns-eyes dc list
dns-eyes dc show dfw14 --json
dns-eyes dc disable dfw14

# Inspect configuration
dns-eyes matrix show
dns-eyes profiles probes

# Portal
dns-eyes serve --port 8080
```

## Portal

```bash
cp dns-eyes.example.yaml dns-eyes.yaml   # set portal.enabled, auth.*, infoblox.*
export DNS_EYES_SECRET_KEY=$(openssl rand -hex 32)
dns-eyes serve --port 8080
```

On first start the portal creates the admin account from `auth.admin_user` /
`auth.admin_default_password` (change it after logging in) and, if the store is
empty, seeds DCs, probes and check definitions from `verify.yaml` and
`ssh_profiles.yaml`. API docs are served at `/portal/api-docs`.

`DNS_EYES_LOG_LEVEL=debug` and `DNS_EYES_ACCESS_LOG=true` turn on request
timing and detailed sync diagnostics.

### Access control

Each request is checked against a module policy table in
`dns_eyes/api/rbac.py`; an `/api/*` prefix that is not registered there is
denied. A role maps modules to levels and lists the IdP groups that grant it; a
user gets the highest level per module across matching roles. Local accounts
with the legacy `admin` role bypass the table, which keeps a way in when the IdP
or the group mapping is broken.

### SAML SSO

Set `auth.sso.enabled`, `idp_metadata_url` and `domain`. Register on the IdP:

| Field | Value |
|-------|-------|
| SP entity ID | `<domain>/api/auth/saml/metadata` |
| ACS URL | `<domain>/api/auth/saml/acs` |
| Group attribute | listed in `auth.sso.group_attribute` (default `member_of`) |

If py-duo is not installed or the IdP metadata cannot be fetched, the portal
logs why and keeps local login working.

## Deploy

### Docker

```bash
docker build -t dns-eyes .
docker run -d -p 8080:8080 \
  -e DNS_EYES_SECRET_KEY=... \
  -v $PWD/dns-eyes.yaml:/app/dns-eyes.yaml:ro \
  -v $PWD/config/verify.yaml:/app/config/verify.yaml:ro \
  -v $PWD/config/ssh_profiles.yaml:/app/config/ssh_profiles.yaml:ro \
  -v $PWD/config/.secret:/app/config/.secret:ro \
  -v dns-eyes-data:/app/data \
  dns-eyes
```

### Ansible

`make deploy` reads the version from `dns_eyes/__init__.py`, tags the commit,
builds and pushes a `linux/amd64` image, runs the playbook in `deploy/ansible`
against `DEPLOY_HOST` and checks `/health`. If any step fails, the tag is
removed again.

```bash
make deploy REGISTRY=ghcr.io/you DEPLOY_HOST=192.0.2.10 DEPLOY_USER=deploy
make release                      # build and push only
make help
```

Runtime files for the host (`.env`, `config/ssh_profiles.yaml`,
`config/.secret/`) go in `deploy/secrets/`, which is gitignored and copied by
`make deploy-secrets`. `scripts/bootstrap_deploy_secrets.py` writes the `.env`
with fresh session keys; operational passwords belong in Admin → Secrets. `deploy/nginx/dns-eyes.conf.example` is a TLS reverse proxy
example.

## Development

```bash
pytest
ruff check dns_eyes tests && ruff format --check dns_eyes tests
```

## License

[Apache-2.0](LICENSE)
