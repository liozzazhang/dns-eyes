"""Core orchestration — runner, preflight, step estimation.

Available modules:
  - :mod:`.runner` — execute verify plan (DC -> role -> feature)
  - :mod:`.preflight` — SSH reachability validation
  - :mod:`.step_estimate` — progress bar step counting
  - :mod:`.aggregator` — status roll-up (check -> role -> DC -> global)
"""
