"""First-start preparation: the data directory, generated keys, editable YAML files.

``dns-eyes serve`` calls :func:`prepare_runtime` before the app starts, so a
fresh install needs no files: everything below is created once and then edited
from the portal (Admin → Config, Admin → Secrets).
"""

from __future__ import annotations

import base64
import logging
import os
import secrets
from pathlib import Path

from dns_eyes.config.loader import DnsEyesConfig
from dns_eyes.security.secret_box import default_key_file_for_config_dir

log = logging.getLogger(__name__)

SESSION_KEY_FILENAME = "session.key"

STARTER_DNS_EYES = """\
# dns-eyes.yaml — server settings. Every key is optional; defaults work.
#
# The "infoblox" section applies as soon as it is saved in Admin → Config;
# everything else takes effect after a restart.
# Credentials never go here: add them in Admin → Secrets under the names
# shown below.

portal:
  port: 8080
  health_check_interval: 30        # DC health poll (seconds)
  probe_health_interval: 1800      # SSH health check of probe hosts (seconds)
  # tls: {enabled: true, certfile: /path/cert.pem, keyfile: /path/key.pem}

auth:
  login_required: true             # false = read-only pages open without login
  admin_user: admin                # created on first start
  admin_default_password: dns-eyes-admin   # change it after the first login
  sso:                             # SAML via py-duo: pip install 'dns-eyes[sso]'
    enabled: false
    idp_metadata_url: ""
    domain: ""                     # public URL of this portal, e.g. https://dns-eyes.example.com

infoblox:                          # Grid pages (read-only inventory)
  wapi:
    base_url: ""                   # e.g. https://gm.example.com/wapi
    verify_tls: true
    # secrets: INFOBLOX_WAPI_USERNAME, INFOBLOX_WAPI_PASSWORD
  # Grid Master SSH (per-member licenses) is configured in ssh.yaml.
"""

STARTER_DATACENTERS = """\
# datacenters.yaml — data centers to import, and the default check template.
#
# This file is an import source. On first start the template below becomes
# the check definitions and the "default" check template in the portal, and
# DCs listed under "dcs" are imported; from then on DCs, anycast VIPs and
# checks are edited in the portal (Admin → DC Sites, Check Policy). Editing a
# DC here changes nothing until it is imported again (Add DC / Reseed).
# Full reference: config/datacenters.example.yaml in the dns-eyes repository.
defaults:
  probe_region: all          # which probes test a DC: all, a region, or DC prefixes
  probe_concurrency: 5
  output:
    directory: {reports_dir}
    formats: [html, yaml]

templates:
  default:
    roles:
      ns:                    # recursive resolvers
        features:
          - infoblox_status
          - infoblox_bgp
          - infoblox_bfd
          - infoblox_ping
          - infoblox_dns_recursion
          - infoblox_dns_upstream_ipv4
          - probe_dig_hostname_bind
          - probe_dig_resolver_tcp
          - probe_dig_instance_fqdn
          - probe_dig_instance_dns_service
        options:
          infoblox_ping:
            target: 8.8.8.8
            count: 3
          probe_dig_hostname_bind:
            hostname_bind_samples: 8
          probe_dig_resolver_tcp:
            resolver_queries:
              - example.com
              - SOA example.org
              - AAAA www.example.net
      ens:                   # authoritative / external
        features:
          - infoblox_status
          - infoblox_bgp
          - infoblox_bfd
          - probe_dig_hostname_bind
          - probe_dig_resolver_tcp
          - probe_dig_instance_fqdn
          - probe_dig_instance_dns_service
        options:
          probe_dig_hostname_bind:
            hostname_bind_samples: 8
            hostname_bind_min_distinct: 1
          probe_dig_resolver_tcp:
            resolver_queries:
              - SOA example.org

# To add DCs, replace "dcs: {{}}" with entries like the commented one, save,
# then import them under Admin → DC Sites → Add DC and edit them there.
dcs: {{}}
#  dfw1:
#    template: default
#    roles:
#      ns:
#        anycast: [192.0.2.53]
#        instance_overrides:
#          - {{instance_name: NS101, management_ip: 203.0.113.11}}
#          - {{instance_name: NS102, management_ip: 203.0.113.12}}
"""

STARTER_SSH = """\
# ssh.yaml — how dns-eyes logs in over SSH: probe hosts, Infoblox members and
# the Grid Master. Read on every run, so changes apply without a restart.
#
# Probe hosts are added in the portal (Probes). Store passwords and SSH keys
# in Admin → Secrets and reference them by name with password_secret_ref;
# a probe can also carry its own user and secret.
# Full reference: config/ssh.example.yaml in the dns-eyes repository.
probe:
  user: null                    # default SSH user for probes
  password_secret_ref: null     # e.g. PROBE_SSH_PASSWORD
  identity_file: null
  extra_ssh_options:
    - StrictHostKeyChecking=accept-new
  regions: {}

infoblox:
  default:                      # NIOS CLI over SSH to each member's management IP
    user: admin
    password_secret_ref: INFOBLOX_SSH_PASSWORD
    proxy_jump: null            # e.g. user@bastion.example.com
    extra_ssh_options:
      - StrictHostKeyChecking=accept-new
  # dfw14:                      # per-DC override, keyed by DC name
  #   proxy_jump: user@bastion-dfw.example.com

grid_master:                    # per-member licenses for the Grid pages (NIOS CLI)
  host: null                    # e.g. gm.example.com
  user: admin
  password_secret_ref: INFOBLOX_GM_SSH_PASSWORD
  proxy_jump: null
"""


def starter_content(name: str, cfg: DnsEyesConfig) -> str:
    """Template shown in Admin → Config for a file that does not exist yet."""
    if name == "dns-eyes.yaml":
        return STARTER_DNS_EYES
    if name == "datacenters.yaml":
        return STARTER_DATACENTERS.format(reports_dir=_reports_dir(cfg))
    if name == "ssh.yaml":
        return STARTER_SSH
    return ""


def _reports_dir(cfg: DnsEyesConfig) -> Path:
    return cfg.report.reports_dir or (Path(cfg.report.output_dir) / "src")


def secret_dir(cfg: DnsEyesConfig) -> Path:
    """``<dir of ssh.yaml>/.secret`` — where the generated keys live."""
    return default_key_file_for_config_dir(Path(cfg.verification.ssh_profiles).parent).parent


def session_key_file(cfg: DnsEyesConfig) -> Path:
    return secret_dir(cfg) / SESSION_KEY_FILENAME


def _write_private(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.parent.chmod(0o700)
    except OSError:
        pass
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(content)


def _write_starter(path: Path, content: str) -> None:
    if path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    log.info("Created %s — edit it in the portal under Admin → Config", path)


def prepare_runtime(cfg: DnsEyesConfig) -> None:
    """Create whatever a zero-config start needs and is not there yet."""
    Path(cfg.store.sqlite.path).parent.mkdir(parents=True, exist_ok=True)

    _write_starter(Path(cfg.verification.config), starter_content("datacenters.yaml", cfg))
    _write_starter(Path(cfg.verification.ssh_profiles), starter_content("ssh.yaml", cfg))

    master_key = default_key_file_for_config_dir(Path(cfg.verification.ssh_profiles).parent)
    if not os.environ.get("DNS_EYES_SECRETS_KEY", "").strip() and not master_key.exists():
        _write_private(master_key, base64.b64encode(secrets.token_bytes(32)).decode("ascii") + "\n")
        log.info("Generated the secrets master key at %s — back it up with the database", master_key)

    session_key = session_key_file(cfg)
    has_session_key = os.environ.get("DNS_EYES_SECRET_KEY", "").strip() or cfg.portal.secret_key
    if not has_session_key and not session_key.exists():
        _write_private(session_key, secrets.token_urlsafe(64) + "\n")
        log.info("Generated the session signing key at %s", session_key)
