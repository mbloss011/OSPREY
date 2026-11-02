"""Incident-response playbook generator (defensive, enrolled hosts only).

Maps a finding type to contain / preserve / eradicate / recover steps
with the action class for each step. A4 steps are listed, never auto.
"""
from __future__ import annotations
PLAYBOOKS = {
    "webshell": [("A1", "TTL-block the source IP and rate-limit the upload path"),
                 ("A0", "Preserve the file + logs read-only; do not execute or delete it yet"),
                 ("A2", "Canary a WAF rule for the observed pattern, auto-rollback on"),
                 ("A3", "Restore affected files from a verified backup in a window, with rollback plan")],
    "password_spray": [("A1", "Rate-limit auth + temporary lockout for the spraying IPs"),
                       ("A2", "Require MFA for affected accounts; review successful logins from those IPs"),
                       ("A0", "Preserve auth logs for the spray window")],
    "data_exfiltration_suspect": [("A1", "Rate-limit / block the exfil destination if it is a new, narrow pattern"),
                                  ("A0", "Preserve outbound logs; scope what left, not just what was accessed"),
                                  ("A4", "Key rotation — two-person, never auto")],
    "fake_login_page": [("A0", "Screenshot + preserve the report; confirm it is not your enrolled host"),
                        ("A2", "File a takedown / abuse report with the host and registrar"),
                        ("A0", "Warn users through your own channels; never contact the impersonator")],
}
def playbook(finding: str):
    steps = PLAYBOOKS.get(finding, [("A0", "Triage first: confirm the finding is on an enrolled host"),
                                    ("A0", "Preserve evidence read-only before any change")])
    return {"finding": finding, "steps": [{"action_class": a, "step": s} for a, s in steps]}
