#!/usr/bin/env python3
"""
prereg.py — write a preregistration into the calibration-log repo.

    python prereg.py new plan.json [--data weights.json] [--repo PATH]
    python prereg.py new plan.json --supersedes 1 --reason "why it changed"
    python prereg.py check [--repo PATH]

`new` pulls the log, adds the number, the link to the previous file and the newest
reading, and writes the next preregistrations/NNNN.json. It doesn't commit or push:
read the file first. Once you push it, ots_anchor.py timestamps it on its next run.
Use a separate clone, not the checkout the anchoring jobs work in.

plan.json holds exactly: title, question, plan. --data stores a second JSON file
(frozen weights, for example) inside the same preregistration.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from grailb_chain import replay_chain
from grailb_prereg import (DIRNAME, GENESIS, PREREG_VERSION, check_preregs,
                           prereg_files, sha256_of)

PLACEHOLDER = "FILL IN"


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as e:
        sys.exit(f"can't read {path}: {e}")
    except ValueError as e:
        sys.exit(f"{path} is not valid JSON: {e}")


def load_log(repo: Path) -> list[dict]:
    path = repo / "calibration_log.jsonl"
    if not path.exists():
        sys.exit(f"{path} not found: --repo must point at the calibration-log checkout")
    records = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    records.sort(key=lambda r: r.get("chain_seq", 0))
    ok, errors = replay_chain(records)
    if not ok or not records:
        sys.exit("the log is empty or doesn't replay, so nothing can be tied to it:\n  " + "\n  ".join(errors[:5]))
    return records


def check_data(data, records: list[dict]) -> None:
    """Weights copied from the calibration page say which reading they were taken at."""
    if not isinstance(data, dict) or "cutoff_seq" not in data:
        return
    rec = next((r for r in records if r["chain_seq"] == data["cutoff_seq"]), None)
    if rec is None:
        sys.exit(f"the data was taken at reading {data['cutoff_seq']}, which isn't in this checkout yet")
    if data.get("chain_tip") not in (None, rec["chain_hash"]):
        sys.exit(f"the data's chain_tip isn't the log's hash at reading {data['cutoff_seq']}")


def cmd_new(args, repo: Path) -> int:
    # ots_anchor.py and retry_publish.py commit whatever is staged, and
    # retry_publish.py can `git reset --hard`, so a draft isn't safe beside them.
    if (repo / ".ots_anchor.lock").exists():
        sys.exit(f"{repo} is the checkout the anchoring jobs work in. Use a separate clone:\n"
                 f"  git clone git@github.com:grailb/calibration-log.git prereg-work\n"
                 f"  python prereg.py new … --repo prereg-work")
    if not args.no_pull:
        p = subprocess.run(["git", "pull", "--ff-only"], cwd=repo, capture_output=True, text=True)
        if p.returncode:
            sys.exit(f"git pull failed: {p.stderr.strip()}")
    records = load_log(repo)
    problems = check_preregs(repo, records)
    if problems:
        sys.exit("fix the existing preregistrations first:\n  " + "\n  ".join(problems))

    spec = load_json(args.plan)
    if not isinstance(spec, dict) or set(spec) != {"title", "question", "plan"} or not all(spec.values()):
        sys.exit("the plan file must hold exactly these, none empty: title, question, plan")
    data = load_json(args.data) if args.data else None
    if PLACEHOLDER in json.dumps([spec, data]):
        sys.exit(f"the plan still contains {PLACEHOLDER!r}")
    check_data(data, records)

    files = prereg_files(repo)
    number = len(files) + 1
    if (args.supersedes is None) != (args.reason is None):
        sys.exit("--supersedes and --reason go together")
    if args.supersedes is not None and not 1 <= args.supersedes < number:
        sys.exit(f"--supersedes must be between 1 and {number - 1}")

    tip = records[-1]
    doc = {
        "prereg_version": PREREG_VERSION,
        "number": number,
        "prev_sha256": sha256_of(files[-1]) if files else GENESIS,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "log_tip": {"chain_seq": tip["chain_seq"], "chain_hash": tip["chain_hash"]},
        "title": spec["title"], "question": spec["question"], "plan": spec["plan"],
        "data": data,
        "supersedes": args.supersedes, "supersedes_reason": args.reason,
    }
    out = repo / DIRNAME / f"{number:04d}.json"
    out.parent.mkdir(exist_ok=True)
    with open(out, "x", encoding="utf-8", newline="\n") as f:      # "x": never overwrite
        f.write(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    rel = out.relative_to(repo)
    print(f"Wrote {rel}, tied to reading {tip['chain_seq']}.\n"
          f"Read it now. To discard it, delete the file. Once it's pushed, never edit it.\n\n"
          f"  cd {repo}\n  git add {rel}\n  git commit -m \"prereg {number}: {spec['title']}\"\n  git pull --rebase && git push\n\n"
          f"ots_anchor.py will timestamp it on its next run.")
    return 0


def cmd_check(repo: Path) -> int:
    problems = check_preregs(repo, load_log(repo))
    for p in problems:
        print(f"FAIL  {p}")
    if not problems:
        print(f"{len(prereg_files(repo))} preregistration(s), all linked. Run verify.py to check the timestamps.")
    return 1 if problems else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    new = sub.add_parser("new", help="write the next preregistration")
    new.add_argument("plan", type=Path)
    new.add_argument("--data", type=Path, help="a JSON file to store inside it, such as frozen weights")
    new.add_argument("--supersedes", type=int, metavar="N")
    new.add_argument("--reason")
    new.add_argument("--no-pull", action="store_true", help="don't git pull first")
    chk = sub.add_parser("check", help="check the links between preregistrations")
    for p in (new, chk):
        p.add_argument("--repo", type=Path, default=Path("."), help="calibration-log checkout")
    args = ap.parse_args()
    repo = args.repo.resolve()
    return cmd_new(args, repo) if args.cmd == "new" else cmd_check(repo)


if __name__ == "__main__":
    sys.exit(main())