"""Defense Charter: the enrollment boundary.

OSPREY acts only on sites/hosts listed in a charter the owner signed.
Anything not enrolled is out of scope, full stop.
v0.3: URL parsing uses urllib (no hand-rolled split), from_file raises
CharterError with a clear message instead of KeyError/JSON crashes,
and missing docroots are warnings, not hard errors (the example charter
points at a path that does not exist on a dev box).
"""
from __future__ import annotations
import ipaddress, json, re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse
from .errors import CharterError

HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9-]+\.)+[a-z]{2,}$", re.I)

def _valid_host(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(HOST_RE.match(host))

@dataclass
class Charter:
    owner: str
    hosts: list[str] = field(default_factory=list)
    docroots: list[str] = field(default_factory=list)
    signed_by: str = ""
    def is_enrolled_host(self, host: str) -> bool:
        h = (host or "").lower().strip().rstrip(".")
        return h in [x.lower().strip().rstrip(".") for x in self.hosts]
    def is_enrolled_url(self, url: str) -> bool:
        try:
            parsed = urlparse(url or "")
        except ValueError:
            return False
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return False
        try:
            port = parsed.port
        except ValueError:
            return False
        if port is not None and not (1 <= port <= 65535):
            return False
        return self.is_enrolled_host(parsed.hostname)
    def is_enrolled_path(self, path: str) -> bool:
        try:
            p = str(Path(path).resolve())
        except (OSError, RuntimeError):
            return False
        for d in self.docroots:
            try:
                base = str(Path(d).resolve())
            except (OSError, RuntimeError):
                continue
            if p == base or p.startswith(base + "/"):
                return True
        return False
    @classmethod
    def from_file(cls, path: str | Path) -> "Charter":
        try:
            data = json.loads(Path(path).read_text())
        except FileNotFoundError:
            raise CharterError(f"charter file not found: {path}")
        except json.JSONDecodeError as e:
            raise CharterError(f"charter file is not valid JSON: {path}: {e}")
        if not isinstance(data, dict) or not data.get("owner"):
            raise CharterError(f"charter file must be a JSON object with an owner: {path}")
        return cls(owner=data["owner"], hosts=data.get("hosts") or [],
                   docroots=data.get("docroots") or [], signed_by=data.get("signed_by") or "")
    def validate(self) -> list[str]:
        errs = []
        if not self.owner: errs.append("owner is required")
        if not self.signed_by: errs.append("signed_by is required — an unsigned charter enrols nothing")
        if not self.hosts and not self.docroots: errs.append("charter enrols no hosts or docroots")
        for h in self.hosts:
            if not _valid_host(h): errs.append(f"invalid host: {h}")
        if len(set(x.lower() for x in self.hosts)) != len(self.hosts):
            errs.append("duplicate hosts in charter")
        return errs
    def warnings(self) -> list[str]:
        return [f"docroot does not exist (yet): {d}" for d in self.docroots if not Path(d).exists()]
