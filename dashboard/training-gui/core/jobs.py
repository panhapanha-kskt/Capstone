"""Runs training as a background process. State lives in files, so the
FastAPI app and the Streamlit app can both read it and a page refresh loses nothing."""
import json, os, shutil, signal, subprocess, sys, time, uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from . import settings as S
from .data import dataset_path

_procs = {}  # run_id -> Popen, kept only so finished children get reaped


def _dir(run_id: str) -> Path:
    p = (S.RUNS / Path(run_id).name)
    if not p.exists():
        raise FileNotFoundError(f"Run not found: {run_id}")
    return p


def _alive(pid: int) -> bool:
    if os.name == "nt":   # os.kill(pid, 0) would terminate the process on Windows
        import ctypes
        k = ctypes.windll.kernel32
        h = k.OpenProcess(0x1000, False, pid)
        if not h:
            return False
        code = ctypes.c_ulong()
        k.GetExitCodeProcess(h, ctypes.byref(code))
        k.CloseHandle(h)
        return code.value == 259   # STILL_ACTIVE
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, PermissionError):
        return False


def _status(d: Path) -> str:
    if (d / "cancelled").exists():
        return "cancelled"
    if (d / "exitcode").exists():
        return "done" if (d / "exitcode").read_text().strip() == "0" else "failed"
    job = json.loads((d / "job.json").read_text())
    proc = _procs.get(d.name)
    if proc is not None:
        proc.poll()
    if not _alive(job["pid"]):
        return "failed"
    return "queued" if (d / "queued").exists() else "running"   # queued: a later seed of a running group


def get_job(run_id: str) -> dict:
    d = _dir(run_id)
    job = json.loads((d / "job.json").read_text())
    job["status"] = _status(d)
    job["has_metrics"] = (d / "metrics.json").exists()
    for marker in ("cancelled", "exitcode"):      # written when the run stops; its time is the finish time
        if (d / marker).exists():
            job["finished"] = datetime.fromtimestamp((d / marker).stat().st_mtime, timezone.utc).isoformat(timespec="seconds")
            break
    return job


def list_jobs(limit: int = 30):
    ids = sorted((p.name for p in S.RUNS.iterdir() if (p / "job.json").exists()), reverse=True)
    return [get_job(i) for i in ids[:limit]]


BUSY = ("running", "queued")


def running_job():
    return next((j for j in list_jobs() if j["status"] in BUSY), None)


def _check_start(dataset: str, train_path: str, trainer: str) -> Path:
    if trainer not in ("pipeline", "feature_table"):
        raise ValueError("trainer must be pipeline or feature_table")
    if train_path not in (("features",) if trainer == "feature_table" else ("A", "B", "both")):
        raise ValueError("train_path must be A, B or both")
    if running_job():
        raise RuntimeError("Another training job is already running. Wait or cancel it.")
    return dataset_path(dataset)


def _env(d: Path, data_file: Path, dataset: str, train_path: str, params: dict, trainer: str) -> dict:
    return {
        **os.environ,
        "RUN_DIR": str(d), "DATASET_PATH": str(data_file), "DATASET_NAME": dataset, "PRODUCTION_DIR": str(S.PRODUCTION), "TRAIN_PATH": train_path,
        "PARAMS_JSON": json.dumps(params), "LABEL_COLUMN": S.LABEL_COL,
        "PYTHONPATH": f"{S.ROOT}{os.pathsep}{os.environ.get('PYTHONPATH', '')}",
        "PYTHONUNBUFFERED": "1",
        "TRAIN_CMD": S.FEATURE_TRAIN_COMMAND if trainer == "feature_table" else S.TRAIN_COMMAND,
    }


def _launch(module: str, args: list, env: dict, log, cleanup: list):
    """Start `python -m <module> <args>` detached; on failure remove the run folders in cleanup."""
    flags = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {"start_new_session": True}
    tried, err = [], None
    for py in dict.fromkeys(x for x in (sys.executable, shutil.which("python"), shutil.which("python3")) if x):
        tried.append(py)
        try:
            return subprocess.Popen([py, "-m", module, *args], cwd=S.PROJECT_DIR, env=env,
                                    stdout=log, stderr=subprocess.STDOUT, **flags)
        except OSError as e:
            err = e
    log.close()
    for d in cleanup:
        shutil.rmtree(d, ignore_errors=True)
    raise RuntimeError(f"Could not start the training process. Python tried: {tried}. "
                       f"Working folder: {S.PROJECT_DIR} (exists: {Path(S.PROJECT_DIR).exists()}). Error: {err}")


def _new_run_dir() -> Path:
    while True:
        d = S.RUNS / (datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:4])
        try:
            d.mkdir(parents=True)
            return d
        except FileExistsError:               # same second and same random suffix: try again
            continue


def start_job(dataset: str, train_path: str = "both", params: Optional[dict] = None,
              trainer: str = "pipeline") -> dict:
    data_file = _check_start(dataset, train_path, trainer)
    d = _new_run_dir()
    run_id = d.name
    params = params or {}
    log = open(d / "train.log", "wb")
    proc = _launch("core.runner", [str(d)], _env(d, data_file, dataset, train_path, params, trainer), log, [d])
    _procs[run_id] = proc
    job = {"run_id": run_id, "dataset": dataset, "train_path": train_path, "params": params, "trainer": trainer,
           "started": datetime.now(timezone.utc).isoformat(timespec="seconds"), "pid": proc.pid}
    (d / "job.json").write_text(json.dumps(job, indent=2))
    return get_job(run_id)


MAX_SEEDS = 10


def start_seed_runs(dataset: str, train_path: str, params: Optional[dict], trainer: str, seeds: list) -> dict:
    """One run per seed, trained one after another by core.chain. Returns the first run.

    The runs share a "group" (the first run's id). Seeds after the first reuse the first run's split,
    so the Promote gate can compare them (it needs >= 3 seeds on the same split)."""
    seeds = [int(s) for s in seeds]
    if len(set(seeds)) != len(seeds):
        raise ValueError("Each seed can be used once.")
    if not 2 <= len(seeds) <= MAX_SEEDS:
        raise ValueError(f"Give between 2 and {MAX_SEEDS} seeds, or train a single seed.")
    data_file = _check_start(dataset, train_path, trainer)
    params = params or {}
    dirs = [_new_run_dir() for _ in seeds]
    dirs.sort()                               # the run list sorts by id; keep seed order = id order
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    def write_jobs(pid):
        for d, seed in zip(dirs, seeds):
            job = {"run_id": d.name, "dataset": dataset, "train_path": train_path, "params": {**params, "seed": seed},
                   "trainer": trainer, "started": started, "pid": pid, "group": dirs[0].name, "group_seeds": seeds}
            (d / "job.json").write_text(json.dumps(job, indent=2))

    for d in dirs:
        (d / "queued").write_text(started)
        (d / "train.log").write_bytes(b"")
    write_jobs(os.getpid())                   # core.chain reads job.json as soon as it starts
    env = _env(dirs[0], data_file, dataset, train_path, {**params, "seed": seeds[0]}, trainer)
    log = open(dirs[0] / "train.log", "ab")   # anything core.chain itself prints lands in the first run's log
    proc = _launch("core.chain", [str(d) for d in dirs], env, log, dirs)
    for d in dirs:
        _procs[d.name] = proc
    write_jobs(proc.pid)
    return get_job(dirs[0].name)


def cancel_job(run_id: str) -> dict:
    """Stop a run. In a group of seeds this also cancels the seeds still queued behind it:
    they all share one process, and the gate needs the whole group anyway."""
    d = _dir(run_id)
    status = _status(d)
    if status not in BUSY:
        raise RuntimeError("This run is not running.")
    job = json.loads((d / "job.json").read_text())
    stamp = str(time.time())
    if status == "queued":                    # not started yet: core.chain skips it when its turn comes
        (d / "cancelled").write_text(stamp)
        return get_job(run_id)
    group = job.get("group")
    for other in (S.RUNS.iterdir() if group else []):
        if other == d or not (other / "queued").exists() or not (other / "job.json").exists():
            continue
        if json.loads((other / "job.json").read_text()).get("group") == group:
            (other / "cancelled").write_text(stamp)
    (d / "cancelled").write_text(stamp)
    pid = job["pid"]
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True)
    else:
        os.killpg(pid, signal.SIGTERM)
    return get_job(run_id)


def tail_log(run_id: str, lines: int = 200) -> str:
    f = _dir(run_id) / "train.log"
    # the log is UTF-8 (bash/Python output); Windows' default code page would garble it
    return "\n".join(f.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:]) if f.exists() else ""


def get_metrics(run_id: str):
    f = _dir(run_id) / "metrics.json"
    return json.loads(f.read_text()) if f.exists() else None
