"""One logger, stdlib only. No secrets are ever logged by OSPREY code."""
from __future__ import annotations
import logging
def get_logger(name: str = "osprey") -> logging.Logger:
    log = logging.getLogger(name)
    if not log.handlers:
        h = logging.StreamHandler()
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        log.addHandler(h)
        log.setLevel(logging.INFO)
    return log
