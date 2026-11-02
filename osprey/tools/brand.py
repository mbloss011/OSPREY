"""Brand-impersonation / fake-login-page check for YOUR OWN brand.

Given a page's host + HTML text (supplied by you, e.g. from a takedown
report or your own monitoring), flag: your brand name on a host that
is NOT one of your enrolled domains, plus a password/login form.
OSPREY never visits the suspect page itself and never retaliates —
the action is a takedown/report proposal.
"""
from __future__ import annotations
import re
def check_page(host: str, html: str, brand: str, enrolled_hosts):
    enrolled = host.lower() in [h.lower() for h in enrolled_hosts]
    has_brand = brand.lower() in html.lower()
    has_login = bool(re.search(r'type=["\']password["\']', html, re.I))
    return {"host": host, "enrolled_host": enrolled, "brand_mentioned": has_brand,
            "login_form": has_login,
            "impersonation_suspect": (has_brand and has_login and not enrolled),
            "action": "takedown/report proposal only" if (has_brand and has_login and not enrolled) else "no action"}
