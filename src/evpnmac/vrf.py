"""EVPN MAC-VRF admission: ingress, route fields, import policy, mobility, verdict."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid evpn mac vrf"
STAGES = ("ingress", "route", "policy", "mobility", "verdict")
ROUTE_TYPES = ("mac-ip", "mac-only", "imet")
ROUTE_KEYS = {"type", "mac", "ip", "rt", "label", "esi", "seq", "age", "path"}
MIN_VNI = 1
MAX_VNI = 0xFFFFFF
MAX_ROUTES = 8
MAX_RTS = 4
MAX_LABEL = 0xFFFFF
MAX_SEQ = 0x7FFFFFFF
MAX_AGE = 86400
MAX_PATH = 4
MAX_AS = 0xFFFFFFFF
ZERO_ESI = "0000000000"
ZERO_IP = "0.0.0.0"
HEX = "0123456789abcdef"


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _integer(value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(ERROR)
    return value


def _number(text, low, high, width):
    if not 1 <= len(text) <= width:
        raise ValueError(ERROR)
    if any(char not in "0123456789" for char in text):
        raise ValueError(ERROR)
    if len(text) > 1 and text[0] == "0":
        raise ValueError(ERROR)
    value = int(text)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _ipv4(value):
    text = _text(value, 15)
    parts = text.split(".")
    if len(parts) != 4:
        raise ValueError(ERROR)
    for part in parts:
        if not 1 <= len(part) <= 3:
            raise ValueError(ERROR)
        if any(char not in "0123456789" for char in part):
            raise ValueError(ERROR)
        if len(part) > 1 and part[0] == "0":
            raise ValueError(ERROR)
        if not 0 <= int(part) <= 255:
            raise ValueError(ERROR)
    return text


def route_target(value):
    """Validate one route target and return its admin and assigned halves."""
    text = _text(value, 16)
    parts = text.split(":")
    if len(parts) != 2:
        raise ValueError(ERROR)
    admin = _number(parts[0], 1, 65535, 5)
    assigned = _number(parts[1], 0, MAX_AS, 10)
    return (admin, assigned)


def route_distinguisher(value):
    """Validate one route distinguisher of the address and number form."""
    text = _text(value, 21)
    head, sep, tail = text.partition(":")
    if not sep:
        raise ValueError(ERROR)
    ip = _ipv4(head)
    if ip == ZERO_IP:
        raise ValueError(ERROR)
    number = _number(tail, 1, 65535, 5)
    return (ip, number)


def normalize_mac(value):
    """Validate a unicast mac and return its lowercase form."""
    text = _text(value, 17)
    parts = text.split(":")
    if len(parts) != 6:
        raise ValueError(ERROR)
    for part in parts:
        if len(part) != 2 or any(char not in HEX for char in part):
            raise ValueError(ERROR)
    if text == "00:00:00:00:00:00":
        raise ValueError(ERROR)
    if int(parts[0], 16) & 1:
        raise ValueError(ERROR)
    return text


def canonical_ingress(raw):
    """Serialize a submission into compact canonical bytes."""
    return json.dumps(raw, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode(
        "ascii"
    )


def ingress_digest(raw):
    """Return the lowercase digest of the canonical submission."""
    return hashlib.sha256(canonical_ingress(raw)).hexdigest()


def evpn_profile():
    """Report the vocabulary, the limits and the stage list."""
    return {
        "route_types": list(ROUTE_TYPES),
        "stages": list(STAGES),
        "min_vni": MIN_VNI,
        "max_vni": MAX_VNI,
        "max_routes": MAX_ROUTES,
        "max_rts": MAX_RTS,
        "max_label": MAX_LABEL,
        "max_seq": MAX_SEQ,
        "max_age": MAX_AGE,
        "max_path": MAX_PATH,
    }


def check_ingress(raw):
    """Check the envelope, the distinguisher and the import target list."""
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if set(raw) != {"vni", "rd", "import_rts", "routes", "flood"}:
        raise ValueError(ERROR)
    vni = _integer(raw["vni"])
    if not MIN_VNI <= vni <= MAX_VNI:
        raise ValueError(ERROR)
    route_distinguisher(raw["rd"])
    targets = raw["import_rts"]
    if not isinstance(targets, list):
        raise ValueError(ERROR)
    if not 1 <= len(targets) <= MAX_RTS:
        raise ValueError(ERROR)
    pairs = [route_target(item) for item in targets]
    if len(set(pairs)) != len(pairs):
        raise ValueError(ERROR)
    if pairs != sorted(pairs):
        raise ValueError(ERROR)
    if not isinstance(raw["flood"], bool):
        raise ValueError(ERROR)
    if not isinstance(raw["routes"], list):
        raise ValueError(ERROR)
    return {
        "state": "ingress",
        "stage": "ingress",
        "stages": list(STAGES[:1]),
        "source": raw,
        "vni": vni,
        "rd": raw["rd"],
        "targets": pairs,
        "flood": raw["flood"],
        "records": [],
    }


def check_routes(state):
    """Validate every route field and the type specific ip rule."""
    if state.get("state") != "ingress":
        return state
    raw = state["source"]["routes"]
    if not 1 <= len(raw) <= MAX_ROUTES:
        raise ValueError(ERROR)
    records = []
    for item in raw:
        if not isinstance(item, dict) or set(item) != ROUTE_KEYS:
            raise ValueError(ERROR)
        kind = _text(item["type"], 8)
        if kind not in ROUTE_TYPES:
            raise ValueError(ERROR)
        mac = normalize_mac(item["mac"])
        if kind == "mac-ip":
            ip = _ipv4(item["ip"])
            if ip == ZERO_IP:
                raise ValueError(ERROR)
        else:
            if item["ip"] != "":
                raise ValueError(ERROR)
            ip = ""
        rt = route_target(item["rt"])
        label = _integer(item["label"])
        if not 1 <= label <= MAX_LABEL:
            raise ValueError(ERROR)
        esi = _text(item["esi"], 10)
        if len(esi) != 10 or any(char not in HEX for char in esi):
            raise ValueError(ERROR)
        seq = _integer(item["seq"])
        if not 0 <= seq <= MAX_SEQ:
            raise ValueError(ERROR)
        if esi == ZERO_ESI:
            if seq != 0:
                raise ValueError(ERROR)
        elif seq == 0:
            raise ValueError(ERROR)
        age = _integer(item["age"])
        if not 0 <= age <= MAX_AGE:
            raise ValueError(ERROR)
        path = item["path"]
        if not isinstance(path, list) or len(path) > MAX_PATH:
            raise ValueError(ERROR)
        hops = [_integer(hop) for hop in path]
        for hop in hops:
            if not 1 <= hop <= MAX_AS:
                raise ValueError(ERROR)
        if hops != sorted(hops) or len(set(hops)) != len(hops):
            raise ValueError(ERROR)
        records.append(
            {
                "type": kind,
                "mac": mac,
                "ip": ip,
                "rt": rt,
                "label": label,
                "esi": esi,
                "seq": seq,
                "age": age,
                "path": hops,
            }
        )
    out = dict(state)
    out["records"] = records
    out["state"] = "routed"
    out["stage"] = "route"
    out["stages"] = list(STAGES[:2])
    return out


def check_policy(state):
    """Apply the import target filter and the flood and imet coupling."""
    if state.get("state") != "routed":
        return state
    allowed = set(state["targets"])
    for record in state["records"]:
        if record["rt"] not in allowed:
            raise ValueError(ERROR)
    imet = any(record["type"] == "imet" for record in state["records"])
    if imet != state["flood"]:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "selected"
    out["stage"] = "policy"
    out["stages"] = list(STAGES[:3])
    return out


def check_mobility(state):
    """Apply the triple uniqueness and the per mac sequence rules."""
    if state.get("state") != "selected":
        return state
    seen = set()
    seq_esis = {}
    for record in state["records"]:
        key = (record["type"], record["ip"], record["mac"])
        if key in seen:
            raise ValueError(ERROR)
        seen.add(key)
        esi_by_seq = seq_esis.setdefault(record["mac"], {})
        previous = esi_by_seq.get(record["seq"])
        if previous is not None and previous != record["esi"]:
            raise ValueError(ERROR)
        esi_by_seq[record["seq"]] = record["esi"]
    out = dict(state)
    out["state"] = "moved"
    out["stage"] = "mobility"
    out["stages"] = list(STAGES[:4])
    return out


def _reject(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[:index]),
        "vni": 0,
        "rd": "",
        "installed": 0,
        "stale": 0,
        "database": [],
        "digest": "",
    }


def run_evpn(raw):
    """Walk ingress, route, policy, mobility and verdict with rollback."""
    try:
        state = check_ingress(raw)
    except ValueError:
        return _reject("ingress", "malformed_ingress")
    try:
        state = check_routes(state)
    except ValueError:
        return _reject("route", "route_refused")
    try:
        state = check_policy(state)
    except ValueError:
        return _reject("policy", "policy_refused")
    try:
        state = check_mobility(state)
    except ValueError:
        return _reject("mobility", "mobility_refused")
    records = state["records"]
    stale = sum(1 for record in records if record["age"] == MAX_AGE)
    installed = sum(1 for record in records if record["age"] < MAX_AGE)
    view = sorted(records, key=lambda record: (record["ip"], record["mac"], record["type"]))
    return {
        "state": "published",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "vni": state["vni"],
        "rd": state["rd"],
        "installed": installed,
        "stale": stale,
        "database": [
            {
                "type": record["type"],
                "mac": record["mac"],
                "ip": record["ip"],
                "esi": record["esi"],
                "seq": record["seq"],
                "age": record["age"],
            }
            for record in view
        ],
        "digest": ingress_digest(raw),
    }