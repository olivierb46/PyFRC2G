"""
Dashboard layout: the blocks the dashboard shows and their order. Each role starts with a layout that fits what it
does (an administrator sees everything, an operator what must be done, an auditor the findings and the zones, a
viewer the overall picture); a user can then choose their own blocks and order, kept for them alone.
"""

import json

WIDGETS = (
    ("steps", "Getting started", "The set-up list (administrators only, until done or hidden)."),
    ("action_items", "To do", "What waits for a decision, is late or is assigned to you."),
    ("targets", "Score targets", "The firewalls over the target score of their site or environment."),
    ("kpis", "Key figures", "Firewalls, rules, critical findings, average score."),
    ("environments", "By environment", "Figures per environment (production, test...)."),
    ("firewalls", "Firewalls", "One card per firewall with its score and trend."),
    ("charts", "Charts", "Score and critical findings by firewall."),
    ("runs", "Recent analyses", "The latest runs."),
    ("zone_map", "Zone map", "How the zones of all the firewalls talk to each other (slower: reads every analysis)."),
)
KEYS = tuple(k for k, _, _ in WIDGETS)
RENAMED = {"attention": "action_items", "zonemap": "zone_map"}  # Keys saved by earlier versions.
DEFAULTS = {
    "admin": tuple(k for k in KEYS if k != "zone_map"),
    "operator": ("action_items", "targets", "kpis", "firewalls", "runs"),
    "auditor": ("action_items", "targets", "kpis", "environments", "firewalls", "charts"),
    "viewer": ("kpis", "targets", "environments", "charts", "firewalls"),
}


def default(role):
    return list(DEFAULTS.get(role, KEYS))


def _meta_key(user_id):
    return f"dashboard_layout:{int(user_id)}"


def layout(db, user):
    """Ordered list of the block keys shown to this user."""
    try:
        saved = json.loads(db.get_meta(_meta_key(user["id"])) or "null")
    except ValueError:
        saved = None
    if isinstance(saved, list):
        keys = [RENAMED.get(k, k) for k in saved]
        keys = [k for k in keys if k in KEYS]
        if keys:
            return keys
    return default(user["role"])


def widgets(db, user):
    """Every block with whether it is shown and its position, for the customize form."""
    shown = layout(db, user)
    rest = [k for k in KEYS if k not in shown]
    order = {k: i for i, k in enumerate(shown + rest, 1)}
    return [{"key": k, "label": label, "help": text, "on": k in shown, "order": order[k]}
            for k, label, text in sorted(WIDGETS, key=lambda w: order[w[0]])]


def save(db, user_id, form):
    """Store the layout of the form (show_<key>, order_<key>)."""
    chosen = []
    for key in KEYS:
        if form.get(f"show_{key}"):
            try:
                position = int(form.get(f"order_{key}") or 99)
            except ValueError:
                position = 99
            chosen.append((position, KEYS.index(key), key))
    db.set_meta(_meta_key(user_id), json.dumps([k for _, _, k in sorted(chosen)]))
    return bool(chosen)


def reset(db, user_id):
    db.set_meta(_meta_key(user_id), "")
