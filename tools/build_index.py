"""Verify preserved bundles and build a reproducible index of semantic passes."""

import json
import math
from pathlib import Path

from tools.evidence import bounded_bytes, verify


def run_order(bundle, relative):
    """Prefer recorded times and break ties without consulting checkout timestamps."""
    metadata = bundle / "run.json"
    if not metadata.exists():
        return (False, 0, relative)
    record = json.loads(bounded_bytes(metadata))
    started = record.get("started_unix") if isinstance(record, dict) else None
    if type(started) not in (int, float) or not 0 <= started < 253402300800 or not math.isfinite(started):
        raise ValueError("Invalid recorded start time")
    return (True, started, relative)


def build(root):
    complete = []
    partial = []
    passing = {}
    for path in sorted(root.rglob("observed.json"), key=lambda p: p.relative_to(root).as_posix()):
        bundle = path.parent
        relative = bundle.relative_to(root).as_posix()
        if not (bundle / "SHA256.json").exists():
            partial.append(relative)
            continue
        verify(bundle)
        row = json.loads(bounded_bytes(path))
        scenario = row["scenario_claim"]
        item = {
            "path": relative, "queue_id": row["queue_id"], "scenario": scenario,
            "ip": row["ip"], "spf": row["spf"], "dkim": row["dkim"],
            "dmarc": row["dmarc"], "disposition": row["disposition"],
            "expected_match": row["expected_match"],
        }
        complete.append(item)
        if row["expected_match"] is True:
            rank = run_order(bundle, relative)
            if scenario not in passing or rank > passing[scenario][0]:
                passing[scenario] = (rank, item)
    return {
        "completed_runs": complete,
        "latest_passing": {key: value[1] for key, value in sorted(passing.items())},
        "partial_observed_bundles": partial,
        "note": "Other early failures have no observed.json. They remain preserved and are not passes.",
    }


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1] / "evidence"
    (root / "INDEX.json").write_bytes(json.dumps(build(root), indent=2).encode("utf-8"))
