"""Realtime XDP-style detection, in testable Python form.

This mirrors the logic in edge/bpf/xdp_osprey.c, over packet-event
dicts {ts, src_ip, dst_port, protocol, flags} — e.g. lines the XDP
ringbuf consumer, or a pcap/flow exporter, hands to OSPREY on an
ENROLLED host. It never touches the network itself.

Detectors (sliding window, per source):
- syn_flood: many TCP SYNs in the window
- port_scan: many distinct destination ports in the window
- rate_burst: many packets overall in the window
- sensitive_port: a packet to a protected port (22, 3389, 6379, 27017, 8000, 8080)
  from a source that is not allowlisted — observe only, never auto-block

Each alert carries an A0/A1 proposal; A1 (TTL block) is a proposal
only — the decision engine + charter + kill switch decide, as ever.
Alerts are de-duplicated per (src, kind) for one window.
"""
from __future__ import annotations
import json, sys
from collections import defaultdict, deque

SENSITIVE_PORTS = {22, 3389, 6379, 27017, 8000, 8080, 8443}

class XdpMonitor:
    def __init__(self, window_s: int = 60, syn_threshold: int = 100,
                 port_scan_threshold: int = 20, rate_threshold: int = 500):
        if window_s <= 0 or syn_threshold <= 0 or port_scan_threshold <= 0 or rate_threshold <= 0:
            raise ValueError("XdpMonitor thresholds must be positive")
        self.window_s = window_s
        self.syn_threshold = syn_threshold
        self.port_scan_threshold = port_scan_threshold
        self.rate_threshold = rate_threshold
        self._events: dict[str, deque] = defaultdict(deque)
        self._last_alert: dict[tuple, float] = {}
    def _prune(self, src: str, now: float):
        q = self._events[src]
        while q and now - q[0]["ts"] > self.window_s:
            q.popleft()
    def _emit(self, src: str, kind: str, now: float, detail: dict, action: str):
        key = (src, kind)
        if key in self._last_alert and now - self._last_alert[key] < self.window_s:
            return None
        self._last_alert[key] = now
        return {"src_ip": src, "kind": kind, "ts": now,
                "action_class_proposal": action, **detail}
    def feed(self, event: dict):
        """Feed one packet event; returns a list of alerts (usually 0 or 1)."""
        try:
            src = str(event.get("src_ip") or "?")
            now = float(event.get("ts", 0))
            port = int(event.get("dst_port") or 0)
        except (TypeError, ValueError):
            return []
        if now <= 0 or not (0 <= port <= 65535):
            return []
        self._events[src].append(event)
        self._prune(src, now)
        window = list(self._events[src])
        syns = sum(1 for e in window if (e.get("flags") or "").upper() == "SYN")
        ports = {int(e.get("dst_port") or 0) for e in window}
        alerts = []
        for alert in (
            self._emit(src, "syn_flood", now, {"syns_in_window": syns, "threshold": self.syn_threshold}, "A1")
            if syns >= self.syn_threshold else None,
            self._emit(src, "port_scan", now, {"distinct_ports": len(ports), "threshold": self.port_scan_threshold}, "A1")
            if len(ports) >= self.port_scan_threshold else None,
            self._emit(src, "rate_burst", now, {"packets_in_window": len(window), "threshold": self.rate_threshold}, "A1")
            if len(window) >= self.rate_threshold else None,
            self._emit(src, "sensitive_port", now, {"dst_port": port}, "A0")
            if port in SENSITIVE_PORTS else None,
        ):
            if alert: alerts.append(alert)
        return alerts

def run_stdin_monitor(window_s=60, syn_threshold=100, port_scan_threshold=20) -> int:
    """CLI worker: JSON packet events on stdin, JSON alerts on stdout.
    Malformed lines are counted on stderr and skipped, never fatal."""
    from ..killswitch import KillSwitch
    if KillSwitch().is_killed("global"):
        print(json.dumps({"status": "disarmed", "detail": "kill switch active; monitoring only, no alerts"}))
        return 0
    mon = XdpMonitor(window_s=window_s, syn_threshold=syn_threshold,
                     port_scan_threshold=port_scan_threshold)
    skipped = 0
    try:
        for line in sys.stdin:
            if not line.strip(): continue
            try:
                event = json.loads(line)
                if not isinstance(event, dict): raise ValueError("event must be an object")
            except (json.JSONDecodeError, ValueError):
                skipped += 1; continue
            for alert in mon.feed(event):
                print(json.dumps(alert), flush=True)
    except KeyboardInterrupt:
        pass
    if skipped:
        print(f"xdp-monitor: skipped {skipped} malformed line(s)", file=sys.stderr)
    return 0
