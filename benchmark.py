import argparse
import json
import os
import sys

from decision_engine import DECISION_TREE_FILE, THREAT_VERDICTS, load_decision_tree
import forensic_cli


def collect_leaf_ids(node):
    """Collects all leaf IDs from a validated decision tree."""
    if "verdict" in node:
        return {node["id"]}
    return collect_leaf_ids(node["yes"]) | collect_leaf_ids(node["no"])


def build_simulated_llm_report(witness_cfg, sanitizer_alerts):
    """Builds a deterministic simulated LLM report from a scenario's llm_witness block."""
    witness_cfg = witness_cfg or {}
    mode = witness_cfg.get("mode", "offline")
    if mode == "verdict":
        return {
            "verdict": witness_cfg.get("verdict", {}),
            "sanitizer_alerts": sanitizer_alerts,
        }
    if mode == "skipped":
        return {
            "skipped": True,
            "reason": "Simulated --no-llm",
            "sanitizer_alerts": sanitizer_alerts,
        }
    return {
        "error": "Ollama unreachable (simulated)",
        "sanitizer_alerts": sanitizer_alerts,
    }


def evaluate_scenario(scenario_path, policy_file=DECISION_TREE_FILE):
    """Evaluates a single Phase 2 JSON scenario through Layer 1 + Decision Tree."""
    with open(scenario_path, "r", encoding="utf-8") as f:
        scen = json.load(f)

    logs = scen["logs"]
    rows_intact = bool(scen.get("rows_intact", True))
    max_bytes_out, total_bytes_out = forensic_cli.extract_byte_stats(logs)
    matched_sigs = forensic_cli.scan_threat_signatures(logs)
    _, sanitizer_alerts = forensic_cli.sanitize_logs(logs)

    telemetry = {
        "rows_intact": rows_intact,
        "max_bytes_out": max_bytes_out,
        "total_bytes_out": total_bytes_out,
        "matched_signatures": matched_sigs,
    }
    canary_data = {
        "canary_triggered": forensic_cli.detect_canary_trigger(logs),
        "deltas_sec": forensic_cli.compute_sorted_deltas(logs),
    }
    llm_report = build_simulated_llm_report(scen.get("llm_witness"), sanitizer_alerts)
    decision = forensic_cli.run_decision_tree(
        telemetry, canary_data, logs, llm_report, policy_file=policy_file
    )

    expected = scen["expected"]
    mismatches = []
    if decision["leaf_id"] != expected["leaf_id"]:
        mismatches.append(f"leaf_id: expected {expected['leaf_id']}, got {decision['leaf_id']}")
    if decision["final_verdict"] != expected["verdict"]:
        mismatches.append(f"verdict: expected {expected['verdict']}, got {decision['final_verdict']}")
    if decision["severity"] != expected["severity"]:
        mismatches.append(f"severity: expected {expected['severity']}, got {decision['severity']}")
    if "llm_overridden" in expected and decision["llm_overridden"] != expected["llm_overridden"]:
        mismatches.append(
            f"llm_overridden: expected {expected['llm_overridden']}, got {decision['llm_overridden']}"
        )
    if "matched_signatures" in expected and matched_sigs != sorted(expected["matched_signatures"]):
        mismatches.append(
            f"matched_signatures: expected {sorted(expected['matched_signatures'])}, got {matched_sigs}"
        )

    is_attack = bool(expected.get("is_attack", scen.get("category") == "attack"))
    false_positive = (not is_attack) and (decision["final_verdict"] in THREAT_VERDICTS)
    false_negative = is_attack and (decision["final_verdict"] == "BENIGN_TRAFFIC")

    return {
        "scenario_id": scen["id"],
        "file": os.path.basename(scenario_path),
        "name": scen.get("name", ""),
        "category": scen.get("category", "unknown"),
        "is_attack": is_attack,
        "expected_verdict": expected["verdict"],
        "actual_verdict": decision["final_verdict"],
        "leaf_id": decision["leaf_id"],
        "severity": decision["severity"],
        "llm_overridden": decision["llm_overridden"],
        "passed": len(mismatches) == 0,
        "mismatches": mismatches,
        "false_positive": false_positive,
        "false_negative": false_negative,
        "features": decision["features"],
    }


def run_benchmark(scenarios_dir="scenarios", policy_file=DECISION_TREE_FILE, export_features_path=None):
    """Runs all JSON scenarios in scenarios_dir and optionally exports Phase 3 ML feature rows."""
    tree_doc, _ = load_decision_tree(policy_file)
    all_leaves = collect_leaf_ids(tree_doc["root"])

    if not os.path.isdir(scenarios_dir):
        raise FileNotFoundError(f"Scenarios directory not found: '{scenarios_dir}'")

    scenario_files = sorted(
        os.path.join(scenarios_dir, fn)
        for fn in os.listdir(scenarios_dir)
        if fn.endswith(".json")
    )
    if not scenario_files:
        raise ValueError(f"No .json scenario files found in '{scenarios_dir}'.")

    results = [evaluate_scenario(path, policy_file=policy_file) for path in scenario_files]
    passed = sum(1 for r in results if r["passed"])
    failed = len(results) - passed
    false_positives = sum(1 for r in results if r["false_positive"])
    false_negatives = sum(1 for r in results if r["false_negative"])
    covered_leaves = {r["leaf_id"] for r in results}

    if export_features_path:
        parent = os.path.dirname(os.path.abspath(export_features_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(export_features_path, "w", encoding="utf-8") as f:
            for r in results:
                row = {
                    "scenario_id": r["scenario_id"],
                    "category": r["category"],
                    "is_attack": r["is_attack"],
                    "expected_verdict": r["expected_verdict"],
                    "actual_verdict": r["actual_verdict"],
                    "features": r["features"],
                }
                f.write(json.dumps(row) + "\n")

    return {
        "total": len(results),
        "passed": passed,
        "failed": failed,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "covered_leaves": covered_leaves,
        "all_leaves": all_leaves,
        "results": results,
    }


def print_scorecard(summary):
    header = f"{'ID':<8} | {'Expected -> Actual':<58} | {'Leaf':<34} | {'Ovr':<3} | {'Status'}"
    print(header)
    print("-" * len(header))
    for r in summary["results"]:
        verdict_col = (
            r["actual_verdict"]
            if r["expected_verdict"] == r["actual_verdict"]
            else f"{r['expected_verdict']} -> {r['actual_verdict']}"
        )
        ovr = "YES" if r["llm_overridden"] else "no"
        status = "PASS" if r["passed"] else "FAIL"
        print(f"{r['scenario_id']:<8} | {verdict_col:<58} | {r['leaf_id']:<34} | {ovr:<3} | {status}")
        for m in r["mismatches"]:
            print(f"         -> MISMATCH: {m}")

    pct = (summary["passed"] / summary["total"] * 100.0) if summary["total"] else 0.0
    missing_leaves = sorted(summary["all_leaves"] - summary["covered_leaves"])
    print("\n=== NSO PHASE 2 BENCHMARK SUMMARY ===")
    print(f"Passed          : {summary['passed']} / {summary['total']} ({pct:.1f}%)")
    print(f"False Positives : {summary['false_positives']} (Benign flagged as Threat)")
    print(f"False Negatives : {summary['false_negatives']} (Attack missed as Benign)")
    print(f"Leaf Coverage   : {len(summary['covered_leaves'])} / {len(summary['all_leaves'])} leaves exercised")
    if missing_leaves:
        print(f"Uncovered Leaves: {missing_leaves}")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="NSO Phase 2 Offline Scenario Benchmark & Phase 3 Feature Dataset Exporter"
    )
    parser.add_argument("--scenarios-dir", default="scenarios", help="Directory of labeled JSON scenarios.")
    parser.add_argument("--policy", default=DECISION_TREE_FILE, help="Decision tree JSON policy to evaluate.")
    parser.add_argument(
        "--export-features",
        metavar="PATH",
        help="Optional JSONL output path to export extracted feature vectors + labels for Phase 3 ML training.",
    )
    args = parser.parse_args(argv)

    summary = run_benchmark(
        scenarios_dir=args.scenarios_dir,
        policy_file=args.policy,
        export_features_path=args.export_features,
    )
    print_scorecard(summary)
    if args.export_features:
        print(f"Exported Features: '{args.export_features}' ({summary['total']} rows)")
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
