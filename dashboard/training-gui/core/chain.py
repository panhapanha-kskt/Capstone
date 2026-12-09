"""Runs several queued training runs one after another (one run folder per seed).

Started by jobs.start_seed_runs:  python -m core.chain <run_dir> <run_dir> ...
Each run folder holds job.json (its parameters) and a `queued` marker until its turn comes.
Every seed after the first reuses the first run's split (model/split_manifest.json), so the seeds
differ only in model randomness; that is what the Promote gate's "same split" check needs.
If a seed fails, the seeds still queued are not trained: the gate would have too few anyway."""
import json
import os
import subprocess
import sys
from pathlib import Path


def _finish(d: Path, code: int, note: str = "") -> None:
    if note:
        with open(d / "train.log", "ab") as log:
            log.write(f"[console] {note}\n".encode("utf-8"))
    (d / "queued").unlink(missing_ok=True)
    (d / "exitcode").write_text(str(code))


def main(dirs: list) -> int:
    first_split, failed = None, None
    for i, d in enumerate(dirs):
        if (d / "cancelled").exists():
            (d / "queued").unlink(missing_ok=True)
            continue
        job = json.loads((d / "job.json").read_text())
        params = dict(job.get("params") or {})
        if failed is not None:
            _finish(d, 1, f"Not trained: seed {failed} failed earlier in this group. Fix that run, then start again.")
            continue
        if i and first_split is not None and job.get("trainer", "pipeline") == "pipeline":
            params.update(new_split=False, split_manifest=str(first_split))
        env = {**os.environ, "RUN_DIR": str(d), "PARAMS_JSON": json.dumps(params)}
        (d / "queued").unlink(missing_ok=True)
        with open(d / "train.log", "ab") as log:
            if i:
                where = f"the split of seed {dirs[0].name}" if params.get("split_manifest") == str(first_split) else "its own split"
                log.write(f"[console] seed {params.get('seed')} ({i + 1} of {len(dirs)}), using {where}\n".encode("utf-8"))
                log.flush()
            rc = subprocess.call(os.environ["TRAIN_CMD"], shell=True, env=env, stdout=log, stderr=subprocess.STDOUT)
        (d / "exitcode").write_text(str(rc))
        if rc != 0:
            failed = params.get("seed")
        elif i == 0 and (d / "model" / "split_manifest.json").is_file():
            first_split = d / "model" / "split_manifest.json"
    return 0 if failed is None else 1


if __name__ == "__main__":
    sys.exit(main([Path(a) for a in sys.argv[1:]]))
