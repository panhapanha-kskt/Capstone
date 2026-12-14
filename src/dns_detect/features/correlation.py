#!/usr/bin/env python3
"""
correlation.py — correlation heatmap of the features Path A really uses.

eda.py profiles the 8 raw per-query features before labeling. This runs on the LABELED data of a
trained model and uses the model's own feature list, outlier caps, bigram table and split, so the
heatmap shows exactly what the Random Forest sees. Only TRAIN rows are used: the test rows stay
unseen, as everywhere else in the project.

Read-only for models/: it never writes there and never changes a feature list.

  Spearman (main)  rank correlation: the features are skewed counts and ratios with long tails
  Pearson          linear correlation, for comparison
  benign / attack  the same matrix inside each class. Mixing two classes with different averages
                   creates correlation that exists in neither class
  groups           average-linkage clustering on 1 - |rho|, cut at 1 - threshold
  VIF              how well the other features together predict one feature (linear)
  --ablation       retrain the forest with one feature per group (3 seeds) and compare on the test rows

Usage:
  python -m dns_detect.features.correlation --input <run>/model/merged_features_labeled.json --ablation

Writes correlation.json, correlation.html (hover + table) and, if matplotlib is installed, PNGs.
"""

import argparse
import html
import json
import os
from pathlib import Path

import numpy as np
import pandas as pd

from dns_detect.utils.paths import MODELS_DIR, PROJECT_ROOT

DEFAULT_OUT = PROJECT_ROOT / "docs" / "Week9" / "feature_correlation"
ABLATION_SEEDS = (42, 43, 44)   # the project reports at least 3 seeds
THRESHOLD = 0.7          # common "strong" cut-off, reviewed by Dormann et al. 2013
VIEWS = ("all", "benign", "attack")
TITLES = {"all": "All training queries", "benign": "Benign queries only", "attack": "Attack queries only"}
# Diverging scale: red = negative, grey = no relation, blue = positive.
NEGATIVE, NEUTRAL, POSITIVE = "#c9302c", "#efefef", "#1b64be"


# ─────────────────────────────────────────────
# NUMBERS
# ─────────────────────────────────────────────

def correlation_matrix(frame: pd.DataFrame, method: str = "spearman") -> pd.DataFrame:
    """Correlation matrix; a feature that never changes has no correlation and is NaN everywhere."""
    if method not in ("spearman", "pearson"):
        raise ValueError(f"method must be spearman or pearson, got {method!r}")
    values = frame.rank() if method == "spearman" else frame
    corr = values.corr(method="pearson")        # Spearman = Pearson on the ranks (average on ties)
    constant = [c for c in frame.columns if frame[c].nunique() < 2]
    corr.loc[constant, :] = np.nan
    corr.loc[:, constant] = np.nan
    return corr


def strong_pairs(corr: pd.DataFrame, threshold: float = THRESHOLD) -> list:
    """[(feature, feature, r)] with |r| >= threshold, strongest first."""
    names = list(corr.columns)
    pairs = [(a, b, float(corr.loc[a, b])) for i, a in enumerate(names) for b in names[i + 1:]
             if pd.notna(corr.loc[a, b]) and abs(corr.loc[a, b]) >= threshold]
    return sorted(pairs, key=lambda p: -abs(p[2]))


def feature_groups(corr: pd.DataFrame, threshold: float = THRESHOLD) -> list:
    """Groups of features that carry similar information. Constant features are left out."""
    from scipy.cluster.hierarchy import fcluster, linkage
    from scipy.spatial.distance import squareform
    names = [c for c in corr.columns if pd.notna(corr.loc[c, c])]
    if len(names) < 2:
        return [[n] for n in names]
    dist = 1.0 - corr.loc[names, names].abs().to_numpy(copy=True)
    np.fill_diagonal(dist, 0.0)
    dist = np.clip((dist + dist.T) / 2.0, 0.0, None)
    ids = fcluster(linkage(squareform(dist, checks=False), "average"), 1.0 - threshold, "distance")
    groups = {}
    for name, gid in zip(names, ids):
        groups.setdefault(gid, []).append(name)
    return sorted(groups.values(), key=lambda g: (-len(g), names.index(g[0])))


def vif(frame: pd.DataFrame) -> dict:
    """Variance inflation factor per feature, None for a constant one."""
    live = [c for c in frame.columns if frame[c].nunique() > 1]
    X = frame[live].to_numpy(dtype=float)
    X = (X - X.mean(axis=0)) / X.std(axis=0)
    out = {c: None for c in frame.columns}
    for j, name in enumerate(live):
        others = np.delete(X, j, axis=1)
        if others.shape[1] == 0:
            out[name] = 1.0
            continue
        coef, *_ = np.linalg.lstsq(others, X[:, j], rcond=None)
        out[name] = float(1.0 / max(1e-12, (X[:, j] - others @ coef).var()))
    return out


def representatives(groups: list, label_corr: dict) -> list:
    """One feature per group: the one most related to the label (train rows only)."""
    return [max(g, key=lambda f: abs(label_corr.get(f) or 0.0)) for g in groups]


# ─────────────────────────────────────────────
# DATA: the same steps as path_a.run_training
# ─────────────────────────────────────────────

def load_model_view(input_path: str, models_dir: str):
    """(capped feature frame, y, train, val, test) as the saved Path A model sees them."""
    from dns_detect.features.aggregates import BigramModel
    from dns_detect.models.path_a import apply_clip, build_feature_frame, feature_matrix
    from dns_detect.models.splits import load_manifest_indices
    from dns_detect.parsing.dns_parser import load_as_dataframe
    models = Path(models_dir)
    meta = json.loads((models / "dns_threshold.json").read_text(encoding="utf-8"))
    features = list(meta["features"])
    df = load_as_dataframe(input_path)
    label = pd.to_numeric(df["label"], errors="coerce")
    df = df[label.notna()].reset_index(drop=True)
    y = label[label.notna()].astype(int).to_numpy()
    bigram = BigramModel.load(str(models / "bigram_table.json")) if "bigram_logprob" in features else None
    df = build_feature_frame(df, features, bigram)
    train, val, test, missing, _ = load_manifest_indices(str(models / "split_manifest.json"), df)
    if len(missing):
        print(f"[!] {len(missing)} row(s) are not in the model's split and are left out")
    if len(train) == 0:
        raise SystemExit("[error] no training rows: --input is not the data this model was trained on")
    X, _ = apply_clip(feature_matrix(df, features), meta.get("clip"))
    return pd.DataFrame(X, columns=features), y, train, val, test


def run_ablation(frame, y, train, val, test, keep, seed: int = 42, max_fpr: float = 0.001) -> dict:
    """Same forest, all features vs one per group. Threshold from validation, test scored once."""
    from sklearn.ensemble import RandomForestClassifier
    from dns_detect.models.thresholds import rate_interval, threshold_for_fpr
    out = {}
    for name, cols in (("all_features", list(frame.columns)), ("one_per_group", list(keep))):
        rf = RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=seed, n_jobs=-1)
        rf.fit(frame[cols].iloc[train], y[train])
        score = lambda idx: rf.predict_proba(frame[cols].iloc[idx])[:, 1]   # noqa: E731
        threshold = float(threshold_for_fpr(y[val], score(val), max_fpr))
        alarm = score(test) >= threshold
        benign, attack = y[test] == 0, y[test] == 1
        fp, tp = int(alarm[benign].sum()), int(alarm[attack].sum())
        out[name] = {
            "features": cols, "threshold": threshold,
            "recall": tp / max(1, int(attack.sum())), "caught": tp, "attack": int(attack.sum()),
            "fpr": fp / max(1, int(benign.sum())), "false_alarms": fp, "benign": int(benign.sum()),
            "fpr_ci95": [float(v) for v in rate_interval(fp, int(benign.sum()))],
            "importance": dict(zip(cols, (round(float(v), 4) for v in rf.feature_importances_))),
        }
    return out


def analyse(frame: pd.DataFrame, y: np.ndarray, threshold: float = THRESHOLD) -> dict:
    """Everything the report shows, from the training rows given."""
    masks = {"all": np.ones(len(y), dtype=bool), "benign": y == 0, "attack": y == 1}
    report = {"threshold": threshold, "features": list(frame.columns),
              "rows": {v: int(masks[v].sum()) for v in VIEWS}, "views": {}}
    for view in VIEWS:
        part = frame[masks[view]]
        report["views"][view] = {}
        for method in ("spearman", "pearson"):
            corr = correlation_matrix(part, method)
            report["views"][view][method] = {
                a: {b: (None if pd.isna(corr.loc[a, b]) else round(float(corr.loc[a, b]), 3))
                    for b in corr.columns} for a in corr.index}
            if method == "spearman":
                report["views"][view]["strong_pairs"] = [[a, b, round(r, 3)] for a, b, r
                                                         in strong_pairs(corr, threshold)]
                report["views"][view]["groups"] = feature_groups(corr, threshold)
                report["views"][view]["constant"] = [c for c in corr.columns if pd.isna(corr.loc[c, c])]
    with_label = correlation_matrix(frame.assign(_label=y))["_label"].drop("_label")
    report["label_correlation"] = {k: (None if pd.isna(v) else round(float(v), 3)) for k, v in with_label.items()}
    report["vif"] = {k: (None if v is None else round(v, 2)) for k, v in vif(frame).items()}
    return report


# ─────────────────────────────────────────────
# OUTPUT
# ─────────────────────────────────────────────

def _rgb(h):
    return tuple(int(h[i:i + 2], 16) for i in (1, 3, 5))


def cell_color(r) -> str:
    """Hex colour for a correlation in [-1, 1]."""
    if r is None or r != r:
        return "#ffffff"
    end, t = _rgb(POSITIVE if r >= 0 else NEGATIVE), min(1.0, abs(r))
    return "#%02x%02x%02x" % tuple(round(a + (b - a) * t) for a, b in zip(_rgb(NEUTRAL), end))


def text_color(r) -> str:
    return "#ffffff" if r is not None and abs(r) >= 0.6 else "#191919"


def _html_heatmap(report, view, method) -> str:
    names, m = report["features"], report["views"][view][method]
    rows = []
    for i, a in enumerate(names):
        cells = []
        for j, b in enumerate(names):
            if j > i:
                cells.append("<td></td>")
                continue
            r = m[a][b]
            shown = "n/a" if r is None else f"{r:.2f}"
            tip = f"{a} and {b}: " + ("no value, the feature never changes" if r is None else f"{r:.3f}")
            cells.append(f'<td class="c" style="background:{cell_color(r)};color:{text_color(r)}" '
                         f'title="{html.escape(tip)}">{shown}</td>')
        rows.append(f"<tr><th scope=row>{html.escape(a)}</th>{''.join(cells)}</tr>")
    head = "".join(f"<th scope=col><span>{html.escape(n)}</span></th>" for n in names)
    return f'<div class="wrap"><table class="hm"><tr><td></td>{head}</tr>{"".join(rows)}</table></div>'


def write_html(report, path):
    parts = []
    for view in VIEWS:
        v = report["views"][view]
        pairs = "".join(f"<tr><td>{html.escape(a)}</td><td>{html.escape(b)}</td><td class=n>{r:.2f}</td></tr>"
                        for a, b, r in v["strong_pairs"]) or "<tr><td colspan=3>none</td></tr>"
        parts.append(
            f"<section><h2>{TITLES[view]} ({report['rows'][view]:,} rows)</h2>{_html_heatmap(report, view, 'spearman')}"
            f"<details><summary>Pearson version</summary>{_html_heatmap(report, view, 'pearson')}</details>"
            f"<h3>Pairs at or above {report['threshold']}</h3><table class=list><tr><th>Feature</th><th>Feature</th>"
            f"<th>Spearman</th></tr>{pairs}</table></section>")
    vif_rows = "".join(
        f"<tr><td>{html.escape(f)}</td><td class=n>{'n/a' if report['vif'][f] is None else report['vif'][f]}</td>"
        f"<td class=n>{'n/a' if report['label_correlation'][f] is None else report['label_correlation'][f]}</td></tr>"
        for f in report["features"])
    Path(path).write_text(f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Feature correlation, Path A</title><style>
body{{font:15px/1.5 system-ui,sans-serif;color:#191919;background:#fff;max-width:1100px;margin:32px auto;padding:0 16px}}
h1{{font-size:24px}}h2{{font-size:18px;margin-top:40px}}h3{{font-size:15px}}.wrap{{overflow-x:auto}}
table{{border-collapse:separate;border-spacing:2px}}.hm{{font-size:12px}}.hm th{{font-weight:400;color:#666;text-align:right;white-space:nowrap}}
.hm th span{{writing-mode:vertical-rl;transform:rotate(180deg)}}.hm th[scope=col]{{vertical-align:bottom;text-align:left}}
.hm .c{{width:46px;height:30px;text-align:center;border-radius:3px}}.hm .c:hover{{outline:2px solid #191919}}
.list td,.list th{{padding:3px 14px 3px 0;text-align:left}}.list .n{{text-align:right;font-variant-numeric:tabular-nums}}
.key{{height:12px;width:260px;background:linear-gradient(90deg,{NEGATIVE},{NEUTRAL},{POSITIVE});border-radius:3px}}
.scale{{display:flex;justify-content:space-between;width:260px;font-size:12px;color:#666}}</style></head><body>
<h1>Feature correlation, Path A</h1><p>Spearman rank correlation of the model's features, training rows only.
Hover a cell for the exact value.</p><div class="key"></div><div class="scale"><span>-1</span><span>0</span><span>+1</span></div>
{''.join(parts)}<section><h2>Per feature</h2><table class=list><tr><th>Feature</th><th>VIF</th><th>Spearman with label</th></tr>
{vif_rows}</table></section></body></html>""", encoding="utf-8")


def write_pngs(report, out_dir) -> list:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from matplotlib.colors import LinearSegmentedColormap
    except ImportError:
        print("[!] matplotlib is not installed: no PNG written (correlation.html has the same heatmaps)")
        return []
    cmap = LinearSegmentedColormap.from_list("corr", [NEGATIVE, NEUTRAL, POSITIVE])
    cmap.set_bad("#ffffff")
    names, written = report["features"], []
    for view in VIEWS:
        m = report["views"][view]["spearman"]
        grid = np.array([[np.nan if m[a][b] is None or j > i else m[a][b] for j, b in enumerate(names)]
                         for i, a in enumerate(names)], dtype=float)
        fig, ax = plt.subplots(figsize=(11, 9.2), dpi=180)
        image = ax.pcolormesh(np.ma.masked_invalid(grid), cmap=cmap, vmin=-1, vmax=1, edgecolors="white", linewidth=2)
        ax.invert_yaxis()
        for i, a in enumerate(names):
            for j in range(i + 1):
                r = m[a][names[j]]
                ax.text(j + .5, i + .5, "n/a" if r is None else f"{r:.2f}", ha="center", va="center",
                        fontsize=8.5, color="#666666" if r is None else text_color(r))
        ticks = np.arange(len(names)) + .5
        ax.set_xticks(ticks, names, rotation=45, ha="right", fontsize=9.5)
        ax.set_yticks(ticks, names, fontsize=9.5)
        ax.tick_params(length=0)
        for spine in ax.spines.values():
            spine.set_visible(False)
        ax.set_title(f"{TITLES[view]}: feature correlation (Spearman, {report['rows'][view]:,} training rows)",
                     loc="left", fontsize=13, pad=14)
        bar = fig.colorbar(image, ax=ax, shrink=.6, ticks=[-1, -.5, 0, .5, 1])
        bar.outline.set_visible(False)
        fig.tight_layout()
        path = os.path.join(out_dir, f"heatmap_{view}.png")
        fig.savefig(path)
        plt.close(fig)
        written.append(path)
    return written


def main(argv=None):
    p = argparse.ArgumentParser(description="Correlation heatmap of the Path A model features.")
    p.add_argument("--input", "-i", required=True, help="merged_features_labeled.json the model was trained on")
    p.add_argument("--models-dir", default=str(MODELS_DIR), help="model folder to describe (read only)")
    p.add_argument("--output-dir", "-o", default=str(DEFAULT_OUT))
    p.add_argument("--threshold", type=float, default=THRESHOLD)
    p.add_argument("--ablation", action="store_true", help="also retrain with one feature per group and compare")
    args = p.parse_args(argv)
    if not 0 < args.threshold < 1:
        p.error("--threshold must be between 0 and 1")

    frame, y, train, val, test = load_model_view(args.input, args.models_dir)
    report = analyse(frame.iloc[train].reset_index(drop=True), y[train], args.threshold)
    report["input"], report["split"] = os.path.basename(args.input), "train rows only"
    if args.ablation:
        keep = representatives(report["views"]["all"]["groups"], report["label_correlation"])
        report["ablation"] = {str(s): run_ablation(frame, y, train, val, test, keep, seed=s) for s in ABLATION_SEEDS}

    os.makedirs(args.output_dir, exist_ok=True)
    with open(os.path.join(args.output_dir, "correlation.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    write_html(report, os.path.join(args.output_dir, "correlation.html"))
    write_pngs(report, args.output_dir)

    for view in VIEWS:
        v = report["views"][view]
        print(f"\n{TITLES[view]}: {report['rows'][view]:,} rows, {len(v['strong_pairs'])} strong pair(s), "
              f"never changes: {v['constant'] or 'none'}")
        for a, b, r in v["strong_pairs"]:
            print(f"   {a} ~ {b}: {r:.2f}")
        print("   groups:", [g for g in v["groups"] if len(g) > 1] or "none")
    for seed, runs in report.get("ablation", {}).items():
        for name, r in runs.items():
            print(f"seed {seed} {name}: {len(r['features'])} features, recall {r['caught']}/{r['attack']}, "
                  f"false alarms {r['false_alarms']}/{r['benign']} ({r['fpr']:.2%})")
    print(f"\nSaved in {args.output_dir}")


if __name__ == "__main__":
    main()
