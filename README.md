# dns-eyes

End-to-end monitoring for anycast DNS on Infoblox, across every data center,
in one portal.

For each data center, dns-eyes checks the Infoblox members themselves (BGP, BFD,
service status, recursion and upstream settings, over the NIOS CLI) and what
clients actually get: `dig` against every anycast VIP from probe hosts in other
regions, including which instance answers behind each VIP. Results roll up per
check, role and DC into a live health map with run history, latency per probe,
and a read-only inventory of the Infoblox Grid.

![Global Insights: DC health and probe latency on a world map](docs/images/insights.png)

## Quick start

```bash
git clone https://github.com/liozzazhang/dns-eyes && cd dns-eyes
pip install ".[server]"
dns-eyes serve
```

Open <http://localhost:8080> and log in as `admin` / `dns-eyes-admin` (change
the password after the first login). No configuration is needed to start: on
first start dns-eyes creates `./data/` (or `$DNS_EYES_DATA_DIR`) with the
database, generated encryption and session keys, a default check template and
editable `datacenters.yaml` and `ssh.yaml`.

Then, all from the portal:

1. **Admin → Secrets**: add SSH passwords or keys for probes and Infoblox
   members (stored encrypted).
2. **Probes**: register probe hosts (any Linux box with `dig`).
3. **Admin → Config**: list your data centers under `dcs:` in `datacenters.yaml`
   (anycast VIPs, Infoblox instances, check template; the file has an example),
   then import them under **Admin → DC Sites → Add DC**. After that, edit them
   in the portal.
4. **DC Jobs**: run a verification, or turn on a schedule per DC.
5. **Admin → Config**: optional settings in `dns-eyes.yaml`, such as the Grid
   WAPI URL, SSO and TLS.

Requirements: Python 3.11+, `ssh`, and `sshpass` for password logins.

## What it checks

| Check | Runs on | Verifies |
|-------|---------|----------|
| `infoblox_status`, `infoblox_bgp`, `infoblox_bfd` | each member, NIOS CLI | services up, BGP sessions established (IPv4 and IPv6), BFD peers up |
| `infoblox_ping` | each member | reachability of an upstream target |
| `infoblox_dns_recursion`, `infoblox_dns_upstream_ipv4` | each member | recursion enabled and upstream address family on recursive resolvers |
| `probe_dig_resolver_tcp` | every probe | each anycast VIP answers your queries over TCP |
| `probe_dig_hostname_bind` | every probe | `hostname.bind` behind a VIP: traffic spreads across instances (ECMP) |
| `probe_dig_instance_fqdn`, `probe_dig_instance_dns_service` | every probe | each instance's own name and DNS service |

Checks are grouped into templates per role (for example `ns` for recursive and
`ens` for authoritative members), with per-DC overrides.

![A failed run: one member's BGP session is down](docs/images/run-detail.png)

## Portal

| | |
|---|---|
| ![Overview](docs/images/overview.png) | ![Health checks](docs/images/health-checks.png) |
| **Overview**: every DC, its health and the latest runs | **Health checks**: results per DC, grouped by region |
| ![DC detail](docs/images/dc-detail.png) | ![Infoblox Grid](docs/images/grid.png) |
| **DC detail**: roles, VIPs, instances and check options | **Infoblox Grid**: members, licenses, hardware, NS groups, zones |

Also included: a probe console for ad-hoc `dig` against any VIP from chosen
regions, run history with retries, scheduled verification, database backups,
per-module RBAC with local accounts, and optional SAML SSO through
[py-duo](https://github.com/liozzazhang/py-duo) (`pip install ".[server,sso]"`).
API docs are at `/portal/api-docs`.

## Configuration

Everything is optional and editable under **Admin → Config**:

| File (in the data directory) | Holds | Reference |
|------|-------|-----------|
| `dns-eyes.yaml` | server settings: port and TLS, login and SSO, Infoblox WAPI | [`dns-eyes.example.yaml`](dns-eyes.example.yaml) |
| `datacenters.yaml` | data centers to import and the default check template | [`config/datacenters.example.yaml`](config/datacenters.example.yaml) |
| `ssh.yaml` | how to log in to probes, Infoblox members and the Grid Master | [`config/ssh.example.yaml`](config/ssh.example.yaml) |

The Infoblox section of `dns-eyes.yaml` applies on save; other sections apply
after a restart. `datacenters.yaml` is only an import source: once a DC is
imported, edit it under **Admin → DC Sites**. `ssh.yaml` is read on every run.
Credentials never go into these files: they reference **Admin → Secrets**
entries by name (`password_secret_ref`).

Data directories from older versions with `verify.yaml` and
`ssh_profiles.yaml` keep working; those files are used when the new names are
absent.

Instance lists can also come from per-DC `compute.yaml` files, either a local
`dc_root` or a GitHub repository mirrored by the portal (**Admin → DC Sites →
compute.yaml source**).

## Deploy

```bash
docker build -t dns-eyes .
docker run -d -p 8080:8080 -v dns-eyes-data:/app/data dns-eyes
```

Back up the data volume: it holds the database and the key that decrypts its
secrets. To keep the keys out of the volume, set `DNS_EYES_SECRETS_KEY`
(32-byte base64) and `DNS_EYES_SECRET_KEY` instead.

`make deploy` tags the version, builds and pushes a `linux/amd64` image, and
runs the Ansible playbook in `deploy/ansible` (Podman Quadlet or Docker Compose)
against `DEPLOY_HOST`, then checks `/health`. `deploy/nginx/` has a TLS reverse
proxy example.

## Development

```bash
pip install -e ".[dev,server]"
pytest
ruff check . && ruff format --check .
```

## License

[Apache-2.0](LICENSE)
