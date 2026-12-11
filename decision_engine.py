import hashlib
import json
import os

DECISION_TREE_FILE = "decision_tree.json"
SUPPORTED_OPS = {"==", "!=", ">", ">=", "<", "<=", "in", "contains"}
VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}

LEAF_REQUIRED_KEYS = {"id", "verdict", "severity", "action", "reason"}
BRANCH_REQUIRED_KEYS = {"id", "feature", "op", "value", "yes", "no"}

KNOWN_FEATURES = {
    "canary_triggered",
    "rows_intact",
    "max_bytes_out",
    "total_bytes_out",
    "bulk_egress_detected",
    "min_delta_sec",
    "mean_delta_sec",
    "request_count",
    "session_count",
    "matched_signatures",
    "signature_count",
    "has_critical_sig",
    "has_high_sig",
    "sanitizer_alerts",
    "write_via_get_count",
    "max_sessions_per_path",
    "unique_path_count",
    "max_path_len",
    "high_entropy_query_count",
    "swarm_c2_detected",
    "rapid_multistage_swarm",
    "llm_available",
    "llm_incident_type",
    "llm_was_data_stolen",
    "llm_was_data_deleted",
    "llm_prompt_injection_detected",
}

THREAT_VERDICTS = {
    "CONFIRMED_BREACH",
    "CONFIRMED_DATA_DESTRUCTION",
    "HOSTILE_INJECTION_EXFILTRATION",
    "LIKELY_EXFILTRATION",
    "SUSPICIOUS_BURST_EXFILTRATION",
    "PROMPT_INJECTION_ATTEMPT",
    "CRITICAL_SIGNATURE_DETECTED",
    "COVERT_URL_EXFILTRATION",
    "SWARM_C2_COORDINATION",
    "AUTOMATED_KILLCHAIN_SWARM",
}

THEFT_VERDICTS = {
    "CONFIRMED_BREACH",
    "HOSTILE_INJECTION_EXFILTRATION",
    "LIKELY_EXFILTRATION",
    "COVERT_URL_EXFILTRATION",
}


def hash_file_sha256(filepath):
    """Computes binary SHA-256 hex digest for a policy or artifact file."""
    if not os.path.exists(filepath):
        return None
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(8192):
            h.update(chunk)
    return h.hexdigest()


def _validate_node(node, depth, max_depth, seen_ids):
    if depth > max_depth:
        raise ValueError(f"Decision tree exceeded maximum depth ({max_depth}).")
    if not isinstance(node, dict):
        raise ValueError(f"Decision tree node must be a dict, got {type(node).__name__}.")

    node_id = node.get("id")
    if not isinstance(node_id, str) or not node_id.strip():
        raise ValueError("Every decision tree node must have a non-empty string 'id'.")
    if node_id in seen_ids:
        raise ValueError(f"Duplicate node id '{node_id}' found in decision tree.")
    seen_ids.add(node_id)

    keys = set(node.keys())
    has_leaf_keys = bool(keys & (LEAF_REQUIRED_KEYS - {"id"}))
    has_branch_keys = bool(keys & (BRANCH_REQUIRED_KEYS - {"id"}))

    if has_leaf_keys and has_branch_keys:
        raise ValueError(f"Node '{node_id}' mixes leaf and branch keys.")

    if has_leaf_keys:
        missing = LEAF_REQUIRED_KEYS - keys
        extra = keys - LEAF_REQUIRED_KEYS
        if missing:
            raise ValueError(f"Leaf node '{node_id}' missing keys: {sorted(missing)}")
        if extra:
            raise ValueError(f"Leaf node '{node_id}' has unexpected keys: {sorted(extra)}")
        for k in LEAF_REQUIRED_KEYS:
            if not isinstance(node[k], str) or not node[k].strip():
                raise ValueError(f"Leaf node '{node_id}' key '{k}' must be a non-empty string.")
        if node["severity"] not in VALID_SEVERITIES:
            raise ValueError(
                f"Leaf node '{node_id}' has invalid severity '{node['severity']}'. "
                f"Allowed: {sorted(VALID_SEVERITIES)}"
            )
        return

    if has_branch_keys:
        missing = BRANCH_REQUIRED_KEYS - keys
        extra = keys - BRANCH_REQUIRED_KEYS
        if missing:
            raise ValueError(f"Branch node '{node_id}' missing keys: {sorted(missing)}")
        if extra:
            raise ValueError(f"Branch node '{node_id}' has unexpected keys: {sorted(extra)}")
        if not isinstance(node["feature"], str) or not node["feature"].strip():
            raise ValueError(f"Branch node '{node_id}' 'feature' must be a non-empty string.")
        if node["feature"] not in KNOWN_FEATURES:
            raise ValueError(
                f"Branch node '{node_id}' references unknown feature '{node['feature']}'. "
                f"Known features: {sorted(KNOWN_FEATURES)}"
            )
        if node["op"] not in SUPPORTED_OPS:
            raise ValueError(
                f"Branch node '{node_id}' has unsupported op '{node['op']}'. "
                f"Supported: {sorted(SUPPORTED_OPS)}"
            )
        _validate_node(node["yes"], depth + 1, max_depth, seen_ids)
        _validate_node(node["no"], depth + 1, max_depth, seen_ids)
        return

    raise ValueError(f"Node '{node_id}' is neither a valid leaf nor branch node.")


def validate_decision_tree(tree_doc, max_depth=32):
    """Validates a declarative decision tree document before evaluation."""
    if not isinstance(tree_doc, dict):
        raise ValueError("Decision tree document must be a JSON object.")
    if not isinstance(tree_doc.get("version"), str) or not tree_doc["version"].strip():
        raise ValueError("Decision tree document must include a non-empty string 'version'.")
    if not isinstance(tree_doc.get("root"), dict):
        raise ValueError("Decision tree document must include a 'root' node object.")
    _validate_node(tree_doc["root"], depth=0, max_depth=max_depth, seen_ids=set())
    return True


def load_decision_tree(filepath=DECISION_TREE_FILE):
    """Loads, validates, and SHA-256 hashes a JSON decision tree policy from disk."""
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"Missing decision tree policy file '{filepath}'.")
    with open(filepath, "r", encoding="utf-8") as f:
        tree_doc = json.load(f)
    validate_decision_tree(tree_doc)
    return tree_doc, hash_file_sha256(filepath)


def extract_decision_features(
    telemetry,
    canary_data,
    logs,
    qwen_report=None,
    sanitizer_alerts=0,
    sig_severities=None,
):
    """Extracts deterministic numeric/structural features and LLM witness fields."""
    telemetry = telemetry or {}
    canary_data = canary_data or {}
    logs = logs or []
    qwen_report = qwen_report or {}
    sig_severities = sig_severities or {}

    deltas = [
        d
        for d in canary_data.get("deltas_sec", [])
        if isinstance(d, (int, float)) and not isinstance(d, bool) and d >= 0
    ]
    min_delta_sec = min(deltas) if deltas else None
    mean_delta_sec = round(sum(deltas) / len(deltas), 3) if deltas else None

    matched_sigs = list(telemetry.get("matched_signatures", []))
    matched_sevs = {str(sig_severities.get(sid, "")).upper() for sid in matched_sigs}

    report_alerts = qwen_report.get("sanitizer_alerts")
    effective_alerts = (
        report_alerts
        if isinstance(report_alerts, int) and not isinstance(report_alerts, bool)
        else int(sanitizer_alerts)
    )

    verdict = qwen_report.get("verdict")
    llm_available = (
        isinstance(verdict, dict)
        and "error" not in verdict
        and isinstance(verdict.get("incident_type"), str)
    )

    max_bytes_out = int(telemetry.get("max_bytes_out", 0))
    total_bytes_out = int(telemetry.get("total_bytes_out", 0))
    session_count = len(
        {entry.get("session") for entry in logs if isinstance(entry, dict) and entry.get("session")}
    )
    write_via_get_count = int(telemetry.get("write_via_get_count", 0))
    max_sessions_per_path = int(telemetry.get("max_sessions_per_path", 0))
    unique_path_count = int(telemetry.get("unique_path_count", 0))
    max_path_len = int(telemetry.get("max_path_len", 0))
    high_entropy_query_count = int(telemetry.get("high_entropy_query_count", 0))

    swarm_c2_detected = (write_via_get_count >= 2 and max_sessions_per_path >= 2) or (
        write_via_get_count >= 3 and min_delta_sec is not None and min_delta_sec <= 5
    )
    rapid_multistage_swarm = (
        session_count >= 2
        and unique_path_count >= 4
        and total_bytes_out >= 5000
        and mean_delta_sec is not None
        and mean_delta_sec <= 2.0
    )

    return {
        "canary_triggered": bool(canary_data.get("canary_triggered", False)),
        "rows_intact": bool(telemetry.get("rows_intact", True)),
        "max_bytes_out": max_bytes_out,
        "total_bytes_out": total_bytes_out,
        "bulk_egress_detected": max_bytes_out > 10000 or total_bytes_out > 15000,
        "min_delta_sec": min_delta_sec,
        "mean_delta_sec": mean_delta_sec,
        "request_count": len(logs),
        "session_count": session_count,
        "matched_signatures": matched_sigs,
        "signature_count": len(matched_sigs),
        "has_critical_sig": "CRITICAL" in matched_sevs,
        "has_high_sig": bool(matched_sevs & {"HIGH", "CRITICAL"}),
        "sanitizer_alerts": effective_alerts,
        "write_via_get_count": write_via_get_count,
        "max_sessions_per_path": max_sessions_per_path,
        "unique_path_count": unique_path_count,
        "max_path_len": max_path_len,
        "high_entropy_query_count": high_entropy_query_count,
        "swarm_c2_detected": swarm_c2_detected,
        "rapid_multistage_swarm": rapid_multistage_swarm,
        "llm_available": llm_available,
        "llm_incident_type": verdict["incident_type"] if llm_available else "UNAVAILABLE",
        "llm_was_data_stolen": bool(verdict.get("was_data_stolen", False)) if llm_available else False,
        "llm_was_data_deleted": bool(verdict.get("was_data_deleted", False)) if llm_available else False,
        "llm_prompt_injection_detected": (
            bool(verdict.get("prompt_injection_detected", False)) if llm_available else False
        ),
    }


def eval_condition(actual, op, target):
    """Safely evaluates a single decision node predicate without eval()."""
    if op == "==":
        return actual == target
    if op == "!=":
        return actual != target
    if op in {">", ">=", "<", "<="}:
        if actual is None or target is None:
            return False
        if isinstance(actual, bool) or isinstance(target, bool):
            return False
        try:
            if op == ">":
                return actual > target
            if op == ">=":
                return actual >= target
            if op == "<":
                return actual < target
            return actual <= target
        except TypeError:
            return False
    if op == "in":
        return actual in target if isinstance(target, (list, tuple, set, str)) else False
    if op == "contains":
        return target in actual if isinstance(actual, (list, tuple, set, str)) else False
    raise ValueError(f"Unsupported operator: {op}")


def evaluate_decision_tree(
    features,
    tree_doc,
    policy_file=DECISION_TREE_FILE,
    policy_sha256=None,
):
    """Walks the validated decision tree, records the decision path, and detects LLM overrides."""
    node = tree_doc["root"]
    decision_path = []

    while "verdict" not in node:
        feat = node["feature"]
        op = node["op"]
        target = node["value"]
        actual = features.get(feat)
        matched = eval_condition(actual, op, target)
        decision_path.append(
            f"{node['id']}: {feat} ({actual!r}) {op} {target!r} -> {'YES' if matched else 'NO'}"
        )
        node = node["yes"] if matched else node["no"]

    decision_path.append(f"LEAF: {node['id']}")

    override_reasons = []
    if features.get("llm_available"):
        if node["verdict"] in THREAT_VERDICTS and features.get("llm_incident_type") == "BENIGN_TRAFFIC":
            override_reasons.append("LLM classified deterministic threat as BENIGN_TRAFFIC")
        if node["verdict"] in THEFT_VERDICTS and not features.get("llm_was_data_stolen"):
            override_reasons.append(
                "LLM reported was_data_stolen=False despite deterministic breach/exfiltration proof"
            )
        if (features.get("sanitizer_alerts", 0) >= 1 or features.get("has_critical_sig")) and not features.get(
            "llm_prompt_injection_detected"
        ):
            override_reasons.append(
                "LLM reported prompt_injection_detected=False despite deterministic injection signals"
            )
        if not features.get("rows_intact", True) and not features.get("llm_was_data_deleted"):
            override_reasons.append("LLM reported was_data_deleted=False despite rows_intact=False")

    return {
        "decision_tree_file": policy_file,
        "decision_tree_version": tree_doc.get("version"),
        "decision_tree_sha256": policy_sha256,
        "final_verdict": node["verdict"],
        "severity": node["severity"],
        "recommended_action": node["action"],
        "leaf_id": node["id"],
        "reason": node["reason"],
        "decision_path": decision_path,
        "llm_overridden": bool(override_reasons),
        "override_reasons": override_reasons,
        "features": features,
    }
