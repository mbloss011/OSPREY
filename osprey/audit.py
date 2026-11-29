"""Hash-chained audit ledger: every proposal, verdict and action, append-only.
Each line carries sha256(prev_hash + payload) so a tampered line breaks
the chain. v0.3: verify() returns False on corrupt/malformed lines instead
of raising, and append() validates the event is JSON-serialisable first.
"""
from __future__ import annotations
import hashlib, json
from pathlib import Path
from .errors import ValidationError

def _h(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()

class AuditLedger:
    def __init__(self, path: str | Path):
        self.path = Path(path); self.path.parent.mkdir(parents=True, exist_ok=True)
    def _last_hash(self) -> str:
        if not self.path.exists() or not self.path.stat().st_size:
            return "GENESIS"
        try:
            lines = [l for l in self.path.read_text().strip().splitlines() if l.strip()]
            return json.loads(lines[-1])["hash"]
        except (json.JSONDecodeError, KeyError, IndexError):
            raise ValidationError("audit ledger is corrupt; refusing to append to a broken chain")
    def append(self, event: dict) -> dict:
        if not isinstance(event, dict):
            raise ValidationError("audit event must be a dict")
        try:
            payload = json.dumps(event, sort_keys=True)
        except (TypeError, ValueError) as e:
            raise ValidationError(f"audit event is not JSON-serialisable: {e}")
        prev = self._last_hash()
        rec = {"prev": prev, "event": event, "hash": _h(prev + payload)}
        with self.path.open("a") as f: f.write(json.dumps(rec) + "\n")
        return rec
    def verify(self) -> bool:
        prev = "GENESIS"
        if not self.path.exists(): return True
        try:
            text = self.path.read_text()
        except OSError:
            return False
        for line in text.strip().splitlines():
            if not line.strip(): continue
            try:
                rec = json.loads(line)
                if rec["prev"] != prev: return False
                if rec["hash"] != _h(prev + json.dumps(rec["event"], sort_keys=True)): return False
            except (json.JSONDecodeError, KeyError, TypeError):
                return False
            prev = rec["hash"]
        return True
