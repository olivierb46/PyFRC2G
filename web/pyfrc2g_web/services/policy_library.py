"""
Library of ready-made compliance policies: YAML files of the folder policies/ (pack name, description, policies).
An administrator ticks the policies to add and where: the global policy, or the policy of a site or of a tag. The
policies are merged by id into the YAML text of the target (a policy with the same id is replaced), and apply from
the next analysis.
"""

import logging
import os

PACK_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "policies")


def packs(directory=None):
    """[{name, description, file, policies: [{id, description, severity, match, require?}]}] (invalid files skipped)."""
    import yaml
    from pyfrc2g.analysis.policy import PolicyError, parse_policy

    directory = directory or PACK_DIR
    found = []
    if not os.path.isdir(directory):
        return found
    for filename in sorted(os.listdir(directory)):
        if not filename.endswith((".yml", ".yaml")):
            continue
        try:
            with open(os.path.join(directory, filename), encoding="utf-8") as f:
                data = yaml.safe_load(f)
            policies = data["policies"]
            parse_policy(yaml.safe_dump({"policies": policies}))
            found.append({"name": str(data.get("pack") or filename), "description": str(data.get("description") or ""),
                          "file": filename, "policies": policies})
        except (OSError, KeyError, TypeError, ValueError, PolicyError, yaml.YAMLError) as e:
            logging.warning(f"web: policy pack {filename} skipped: {e}")
    return found


def all_policies(directory=None):
    return {p["id"]: p for pack in packs(directory) for p in pack["policies"]}


def merge(text, policies):
    """The YAML text `text` with the given policies added (same id: replaced). Raises ValueError if invalid."""
    import yaml
    from pyfrc2g.analysis.policy import PolicyError, parse_policy

    try:
        data = yaml.safe_load(text) if (text or "").strip() else {}
    except yaml.YAMLError as e:
        raise ValueError(f"the current policy is not valid YAML: {e}") from e
    current = list((data or {}).get("policies") or []) if isinstance(data, dict) else []
    wanted = {p["id"]: p for p in policies}
    merged = [wanted.pop(p.get("id"), p) for p in current] + list(wanted.values())
    result = yaml.safe_dump({"policies": merged}, sort_keys=False, allow_unicode=True, width=120)
    try:
        parse_policy(result)
    except PolicyError as e:
        raise ValueError(str(e)) from e
    return result


def present(text):
    """The ids of the policies already in a YAML text."""
    import yaml

    try:
        data = yaml.safe_load(text) if (text or "").strip() else {}
    except yaml.YAMLError:
        return set()
    return {str(p.get("id")) for p in (data or {}).get("policies") or [] if isinstance(p, dict)}
