"""DNS checks — resolver TCP, hostname.bind, instance FQDN, instance DNS service.

Available checks:
  - :mod:`.resolver_tcp` — TCP dig via anycast VIPs
  - :mod:`.hostname_bind` — ECMP node diversity sampling
  - :mod:`.instance_fqdn` — per-instance DNS identity
  - :mod:`.instance_dns_service` — per-instance resolver service
"""
