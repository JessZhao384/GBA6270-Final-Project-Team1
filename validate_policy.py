#!/usr/bin/env python3
"""validate_policy.py (SKELETON: complete the TODO checks): check a policy file BEFORE it reaches the network.

Usage:  python3 validate_policy.py policies/policy.json
Exit code 0 = valid, 1 = invalid (the errors are printed). apply_policy.py calls validate() too,
so an invalid policy can never be applied.
"""
import ipaddress
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labcommon import SCHEMA_FILE, group_of_ip, host_of_ip, load_config, load_json  # noqa: E402


# ---------------------------------------------------------------- supplied (complete)
def check_schema(policy):
    """Structure check against policy_schema.json (field names, types, allowed values)."""
    schema = load_json(SCHEMA_FILE)
    try:
        import jsonschema
    except ImportError:
        return ["python3-jsonschema is not installed (sudo apt install python3-jsonschema)"]
    v = jsonschema.Draft7Validator(schema)
    errors = []
    for e in sorted(v.iter_errors(policy), key=lambda e: list(e.path)):
        where = "/".join(str(p) for p in e.path) or "(top level)"
        errors.append("schema: %s: %s" % (where, e.message))
    return errors


def endpoints(rule):
    """Return (source description, destination description) for messages."""
    return rule.get("src", rule.get("src_ip")), rule.get("dst", rule.get("dst_ip"))


# ---------------------------------------------------------------- team checks (TODO)
# Each check returns a list of error messages (an empty list means "no problem").
# Until you finish them, the validator accepts almost anything, so finish these first.

def check_groups(policy, config):
    """Every src/dst group name must be one of the five lab groups in config["groups"].
    Example error: "rule R4: unknown group 'robots' in src"."""
    errors = []
    for rule in policy["rules"]:
        for key in ("src", "dst"):
            if key in rule and rule[key] not in config["groups"]:
                errors.append(f"rule {rule['id']}: unknown group {rule[key]!r} in {key}")
    return errors


def check_addresses(policy, config):
    """src_ip/dst_ip must be valid IPv4 addresses of lab hosts.
    Hint: ipaddress.IPv4Address(text) raises ValueError for a bad address;
          host_of_ip(config, ip) returns None if no lab host has that address."""
    errors = []
    for rule in policy["rules"]:
        for key in ("src_ip", "dst_ip"):
            if key not in rule:
                continue

            ip = rule[key]
            try:
                ipaddress.IPv4Address(ip)
            except ValueError:
                errors.append(f"rule {rule['id']}: invalid IPv4 address {ip!r} in {key}")
                continue
            if host_of_ip(config, ip) is None:
                errors.append(f"rule {rule['id']}: unknown lab host {ip!r} in {key}")
    return errors
    
def check_ports(policy):
    """tcp and udp rules need dst_port from 1 to 65535; icmp and any rules must not have one."""
    errors = []
    for rule in policy["rules"]:
        protocol = rule["protocol"]
        if protocol in ("tcp", "udp"):
            port = rule.get("dst_port")
            if port is None or not 1 <= port <= 65535:
                errors.append(f"rule {rule['id']}: dst_port must be between 1 and 65535")
        elif "dst_port" in rule:
            errors.append(f"rule {rule['id']}: {protocol} must not have dst_port")
    return errors


def check_duplicate_ids(policy):
    """Two rules must never share an id (rollback and evidence depend on unique ids)."""
    errors = []
    seen_ids = set()
    for rule in policy ["rules"]:
        rule_id = rule ["id"]
        if rule_id in seen_ids:
            errors.append(f"rule {rule_id}: duplicate rule ID")
        seen_ids.add(rule_id)
    return errors


def check_qos_bulk(policy, config):
    """The supplied QOS-BULK rule must be present and exactly equal to config["qos_bulk_rule"].
    Hint: two Python dicts compare equal with == when they hold the same keys and values."""
    errors = []
    expected_rule = config["qos_bulk_rule"]
    if expected_rule not in policy["rules"]:
        errors.append("rule QOS-BULK: required rule is missing or modified")
    return errors


def covers(rule, side, group, config):
    """Supplied helper. True if the rule's source (side="src") or destination (side="dst")
    is the given group, either by group name or by a host address inside that group."""
    if side in rule:
        return rule[side] == group
    ip = rule.get(side + "_ip")
    if ip is None or host_of_ip(config, ip) is None:
        return False 
    return group_of_ip(config, ip) == group


def check_guest_to_management(policy, config):
    """SAFETY CHECK: no allow rule may let Guest reach Management.
    Also: default_inter_group_action "allow" is accepted only in policy-v0 (the connectivity check).
    Hint: use covers(rule, "src", "guest", config) and covers(rule, "dst", "management", config)."""
    errors = []
    
    if (policy["version"] != "policy-v0" and policy["default_inter_group_action"] == "allow"):
        errors.append("Only policy-v0 may allow inter-group traffic by default")
    for rule in policy["rules"]:
        if rule["action"] != "allow":
            continue
        if (covers(rule, "src", "guest", config) and covers(rule, "dst", "management", config)):
            errors.append(f"rule {rule['id']}: Guest must not reach Management")
    return errors


def check_conflicts(policy):
    """OPTIONAL extra check you may add and describe as a security control, for example:
    two rules that match the same traffic but have different actions."""
    errors = []
    seen = {}
    fields = ("src", "src_ip", "dst", "dst_ip", "protocol", "dst_port")

    for rule in policy["rules"]:
        match = tuple(rule.get(field) for field in fields)
        if match not in seen:
            seen[match] = rule
            continue

        previous = seen[match]
        if previous["action"] != rule["action"]:
            errors.append(f"rules {previous['id']} and {rule['id']}:"
         		  "same match conditions with conflicting actions"
	    )
    return errors


# ---------------------------------------------------------------- driver (supplied)
def validate(policy):
    config = load_config()
    errors = check_schema(policy)
    if errors:                       # structure is broken: the other checks would crash
        return errors
    errors += check_groups(policy, config)
    errors += check_addresses(policy, config)
    errors += check_ports(policy)
    errors += check_duplicate_ids(policy)
    errors += check_qos_bulk(policy, config)
    errors += check_guest_to_management(policy, config)
    errors += check_conflicts(policy)
    return errors


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python3 validate_policy.py <policy.json>")
    path = sys.argv[1]
    try:
        policy = load_json(path)
    except (OSError, ValueError) as e:
        print("INVALID: cannot read %s: %s" % (path, e))
        sys.exit(1)
    errors = validate(policy)
    if errors:
        print("INVALID: %s (%d problem%s)" % (path, len(errors), "" if len(errors) == 1 else "s"))
        for e in errors:
            print("  - " + e)
        sys.exit(1)
    print("VALID: %s (%s, %d rules)" % (path, policy["version"], len(policy["rules"])))


if __name__ == "__main__":
    main()
