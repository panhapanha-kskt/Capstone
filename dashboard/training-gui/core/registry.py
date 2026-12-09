"""Model versions. Training never touches production; only promote() does.

Capstone mode (audit C2): Promote and Roll back go through the same door as the pipeline's
Part B — scripts/part_b.py runs the project gate (>= 3 seeds, beats current + rule baselines),
waits for no detection run, promotes with promote_model.sh (archives the old models/, never
moves models/archive/), smoke-tests and rolls back by itself if the smoke test fails.
"Confirm to override" can't skip that gate. Demo mode keeps the simple folder copy.
"""
import json, re, shlex, shutil, subprocess, time
from datetime import datetime, timezone
from . import settings as S
from . import jobs

KEYS = ["f1", "precision", "recall", "pr_auc", "accuracy", "fpr", "false_alarms"]
LABEL = {"f1": "F1", "precision": "Precision", "recall": "Recall", "pr_auc": "PR-AUC", "accuracy": "Accuracy",
         "fpr": "False positive rate", "false_alarms": "False alarms"}
WORSE_IF_LOWER = {"f1", "recall", "pr_auc"}
WORSE_IF_HIGHER = {"fpr", "false_alarms"}


def _load():
    if S.REGISTRY.exists():
        return json.loads(S.REGISTRY.read_text())
    return {"models": [], "production": None, "history": []}


LIVE_VERSION = "live"   # the model in <repo>/models, whoever promoted it (part_b.py, promote_model.sh, console)


def _live_model():
    """Capstone mode: the model in models/ as a registry entry, read from PROMOTED.json + evaluation_metrics.json.
    The registry only remembers console promotions; part_b.py / run_all.sh promote too, so models/ is the truth."""
    if S.MODE != "capstone" or not (S.PRODUCTION / "evaluation_metrics.json").is_file():
        return None
    try:
        from adapters.capstone_train import pick, METRIC_PATHS, EXTRA_PATHS, read_json
        ev = read_json(S.PRODUCTION / "evaluation_metrics.json")
        metrics = {k: pick(ev, v) for k, v in {**METRIC_PATHS, **EXTRA_PATHS}.items()}
        metrics = {k: v for k, v in metrics.items() if v is not None}
        prom = read_json(S.PRODUCTION / "PROMOTED.json") if (S.PRODUCTION / "PROMOTED.json").is_file() else {}
        prov = read_json(S.PRODUCTION / "training_provenance.json") \
            if (S.PRODUCTION / "training_provenance.json").is_file() else {}
        return {"version": LIVE_VERSION, "run_id": prom.get("source_run") or str(S.PRODUCTION),
                "created": prom.get("promoted_at") or "", "dataset": f"{len(prov.get('source_files', []))} files "
                "(models/training_provenance.json)", "train_path": "both", "params": {}, "metrics": metrics,
                "trainer": "pipeline", "live": True}
    except Exception:
        return None


def _save(reg):
    S.REGISTRY.write_text(json.dumps(reg, indent=2))


def sync():
    """Register every finished run that produced metrics.json as a new candidate version."""
    reg = _load()
    known = {m["run_id"] for m in reg["models"]}
    for j in reversed(jobs.list_jobs(500)):
        if j["status"] == "done" and j["has_metrics"] and j["run_id"] not in known:
            reg["models"].append({
                "version": f"v{len(reg['models']) + 1}", "run_id": j["run_id"],
                "created": j["started"], "dataset": j["dataset"], "train_path": j["train_path"],
                "params": j["params"], "metrics": jobs.get_metrics(j["run_id"]),
                "trainer": j.get("trainer", "pipeline"),
            })
    _save(reg)
    return reg


def list_models():
    reg = sync()
    out = [{**m, "is_production": m["version"] == reg["production"], "deployable": _deployable(m)}
           for m in reg["models"]]
    live = _live_model()
    if live and not any(m["is_production"] for m in out):
        out.insert(0, {**live, "is_production": True, "deployable": True})
    return out


def _deployable(m) -> bool:
    """Only train_models.sh runs produce the Path A/B model folder the live pipeline loads."""
    return m.get("trainer", "pipeline") == "pipeline"


def status() -> dict:
    """Which version is live, and which one Roll back would restore."""
    reg = sync()
    hist = [h["version"] for h in reg["history"]]
    prod = reg["production"]
    if prod is None:
        live = _live_model()
        if live:
            prod = f"{LIVE_VERSION} ({live['run_id']}, promoted {live['created'][:10] or 'by script'})"
    return {"production": prod, "previous": hist[-2] if len(hist) >= 2 else None, "history": hist}


def _get(reg, version):
    m = next((m for m in reg["models"] if m["version"] == version), None)
    if not m:
        raise KeyError(f"Unknown model version: {version}")
    return m


def compare(candidate: str) -> dict:
    reg = sync()
    cand = _get(reg, candidate)
    prod = _get(reg, reg["production"]) if reg["production"] else _live_model()
    rows, warnings = [], []
    for k in KEYS:
        c = cand["metrics"].get(k)
        p = prod["metrics"].get(k) if prod else None
        if c is None and p is None:
            continue
        d = None if c is None or p is None else round(c - p, 4)
        rows.append({"metric": k, "candidate": c, "production": p, "delta": d})
        if d is not None and k in WORSE_IF_LOWER and d < 0:
            warnings.append(f"{LABEL[k]} is lower than the production model.")
        if d is not None and k in WORSE_IF_HIGHER and d > 0:
            warnings.append(f"{LABEL[k]} is higher than the production model.")
    if prod and cand.get("trainer", "pipeline") != prod.get("trainer", "pipeline"):
        warnings.insert(0, "Not a like-for-like comparison: these models were trained on different kinds of data "
                           "(feature table vs raw DNS queries) and tested on different test sets.")
    return {"candidate": candidate, "production": reg["production"] or (prod and prod["version"]),
            "rows": rows, "warnings": warnings, "deployable": _deployable(cand)}


PART_B_CODES = {
    1: "the project gate failed (see the gate report); models/ is unchanged.",
    2: "promoted, but the smoke test failed, so the previous models were put back.",
    3: "detection is running or another promote is in progress (or an error); try again shortly.",
    4: "training data for the gate is missing.",
    5: "the shadow check failed: the candidate behaves differently from the live model on current traffic; models/ unchanged.",
}


# Not part of "trained the same way": the seed, and which split file a seed was pointed at. In a group of
# seeds the first run makes or names the split and the others reuse its split_manifest.json, so these differ
# between siblings by design. The gate itself checks that every seed used the same split (same sha256).
PER_SEED_PARAMS = ("seed", "random_state", "new_split", "split_manifest")


def _seedless(params):
    return {k: v for k, v in (params or {}).items() if k not in PER_SEED_PARAMS}


def _scoreable(x):
    """The gate needs the run's frozen test rows and split to compare it with the live model and the rules."""
    d = jobs._dir(x["run_id"]) / "model"
    return d.is_dir() and (d / "merged_features_labeled.json").is_file() and (d / "split_manifest.json").is_file()


def _siblings(reg, m):
    """Deployable runs trained the same way as m (same data, path, params apart from the seed): one run per
    seed (the newest), and only runs the gate can score. Two seed-42 runs are one seed, not two."""
    same = [x for x in reg["models"] if _deployable(x) and x["dataset"] == m["dataset"]
            and x.get("train_path") == m.get("train_path") and _seedless(x["params"]) == _seedless(m["params"])
            and _scoreable(x)]
    by_seed = {}
    for x in same:                                   # reg["models"] is oldest first: the newest run wins
        by_seed[(x["params"] or {}).get("seed", 42)] = x
    if m["version"] not in {x["version"] for x in by_seed.values()}:
        by_seed[(m["params"] or {}).get("seed", 42)] = m   # the clicked run is always in
    return list(by_seed.values())


def _shell():
    """(flavor, path converter) for running the project's bash scripts, WSL-aware on Windows."""
    try:
        from adapters.capstone_train import bash_flavor, to_shell_path
        flavor = bash_flavor()
        return lambda p: to_shell_path(p, flavor)
    except Exception:
        return str


def _run_project(script_cmd: str):
    """Run a command in the project root through bash. Returns (exit code, output)."""
    conv = _shell()
    cmd = f"cd {shlex.quote(conv(S.PROJECT_DIR))} && {script_cmd}"
    r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=3 * 3600)
    return r.returncode, (r.stdout + r.stderr)[-4000:]


def _run_part_b(name: str, model_dirs: list):
    conv = _shell()
    runs = " ".join(f"--run {shlex.quote(conv(d))}" for d in model_dirs)
    return _run_project(f"python3 scripts/part_b.py --name {shlex.quote(name)} --auto-promote {runs}")


# What a failed gate check means and what to do about it, in the console's words.
GATE_HELP = {
    "seeds": "Train the same dataset and settings with more seeds (step 2: Random seeds 42, 43, 44).",
    "same split": "The seeds were tested on different rows. Train them in one go so they share the first seed's split.",
    "recall floor": "A seed misses too many attacks. Check the labels and the attack rows in the training data.",
    "FPR within budget": "Too many false alarms on benign test rows for the budget in config/success_criteria.yaml. "
                         "A 0.1% budget can only be shown with about 3,000 benign test rows: add benign data and "
                         "make a fresh split, or raise the threshold.",
    "versus current model": "The gate could not score the live model on this run's test rows.",
    "recall vs current model": "The candidate catches fewer attacks than the live model on the same test rows.",
    "false alarms vs current model": "The candidate raises more false alarms than the live model on the same test rows.",
    "beats every rule baseline": "A simple rule scores at least as well as the model on this test set. If the rule is "
                                 "perfect (for example the record-type rule when every tunnel uses TXT/NULL), the data "
                                 "needs tunnels the rule misses and benign rows it flags.",
    "twin-free": "Recall drops on test rows that have no exact copy in the training rows.",
}


def _gate_report(name: str, since: float) -> str:
    """The failed checks of runs/<name>_gate.json (written by scripts/part_b.py), one per line with advice."""
    f = S.PROJECT_DIR / "runs" / f"{name}_gate.json"
    try:
        if f.stat().st_mtime < since - 2:       # an older report is about an earlier attempt
            return ""
        checks = json.loads(f.read_text(encoding="utf-8")).get("checks") or []
    except (OSError, json.JSONDecodeError, AttributeError):
        return ""
    lines = []
    for c in checks:
        if c.get("passed"):
            continue
        crit = str(c.get("criterion", ""))
        help_ = next((h for k, h in GATE_HELP.items() if crit.startswith(k)), "")
        lines.append(f"✕ {crit}: {str(c.get('detail', ''))[:300]}" + (f"\n   → {help_}" if help_ else ""))
    if not lines:
        return ""
    passed = sum(1 for c in checks if c.get("passed"))
    return (f"The gate passed {passed} of {len(checks)} checks. Failed:\n" + "\n".join(lines)
            + f"\nFull report: runs/{f.name}")


def _promote_capstone(reg, m):
    if not _scoreable(m):
        raise RuntimeError(f"{m['version']} can't go through the gate: its run folder has no merged_features_labeled.json "
                           "or split_manifest.json (it was trained before the console saved them), so the gate cannot "
                           "score it against the live model. Train it again to get a run the gate can judge.")
    group = _siblings(reg, m)
    dirs = [jobs._dir(x["run_id"]) / "model" for x in group]
    name, began = f"console_{m['version']}", time.time()
    code, out = _run_part_b(name, dirs)
    if code != 0:
        seeds = sorted((x["params"] or {}).get("seed", 42) for x in group)
        hint = (f" Only {len(group)} comparable run(s) (seed {', '.join(map(str, seeds))}); the gate needs >= 3 "
                "different seeds — in step 2 set Random seeds to 42, 43, 44 for the same dataset and settings, "
                "then Promote again.") if len(group) < 3 else ""
        report = _gate_report(name, began) if code == 1 else ""
        raise RuntimeError(PART_B_CODES.get(code, f"part_b exit {code}.") + hint
                           + "\n" + (report or "\n".join(out.strip().splitlines()[-8:])))
    # part_b picks the median-seed run; record that one as production.
    hit = re.search(r"promoted (\S+)", out)
    chosen = next((x for x in group if hit and x["run_id"] in hit.group(1)), m)
    return chosen


def _deploy(m):
    src = jobs._dir(m["run_id"]) / "model"
    if not src.exists():
        raise FileNotFoundError(f"Run {m['run_id']} has no model/ folder to deploy.")
    tmp = S.PRODUCTION.with_name(S.PRODUCTION.name + ".new")
    shutil.rmtree(tmp, ignore_errors=True)
    shutil.copytree(src, tmp)
    if S.PRODUCTION.exists():   # keep the old folder instead of deleting it
        (S.HOME / "backups").mkdir(exist_ok=True)
        shutil.move(str(S.PRODUCTION), str(S.HOME / "backups" / datetime.now().strftime("%Y%m%d-%H%M%S")))
    tmp.rename(S.PRODUCTION)


def promote(version: str, force: bool = False) -> dict:
    reg = sync()
    m = _get(reg, version)
    if reg["production"] == version:
        raise RuntimeError(f"{version} is already in production.")
    if not _deployable(m):
        raise RuntimeError(f"{version} was trained by the feature-table trainer on pre-aggregated features. The live "
                           "detection pipeline loads Path A/B models, so it can't be promoted. Its model files are in "
                           f"the run folder runs/{m['run_id']}/model.")
    if S.MODE == "capstone":
        m = _promote_capstone(reg, m)   # gate + lock + smoke test; force can't skip it
        version = m["version"]
    else:
        warnings = compare(version)["warnings"]
        if warnings and not force:
            raise RuntimeError("Not promoted: " + " ".join(warnings) + " Confirm to override.")
        _deploy(m)
    reg["history"].append({"version": version, "at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
    reg["production"] = version
    _save(reg)
    return {"production": version}


def rollback() -> dict:
    reg = sync()
    if len(reg["history"]) < 2:
        raise RuntimeError("No earlier production version to roll back to.")
    prev = _get(reg, reg["history"][-2]["version"])
    if S.MODE == "capstone":
        # Same door as Part B: restore the newest models/archive/ folder; nothing is deleted.
        code, out = _run_project("bash scripts/rollback_model.sh")
        if code != 0:
            raise RuntimeError("Roll back failed; models/ unchanged.\n" + out.strip()[-800:])
    else:
        _deploy(prev)
    reg["history"].pop()
    reg["production"] = prev["version"]
    _save(reg)
    return {"production": prev["version"]}
