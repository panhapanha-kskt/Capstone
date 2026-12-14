"""Correlation heatmap (src/dns_detect/features/correlation.py)."""
import numpy as np
import pandas as pd
import pytest

from dns_detect.features import correlation as C


def _frame(n=400, seed=0):
    rng = np.random.default_rng(seed)
    a = rng.normal(size=n)
    return pd.DataFrame({"a": a, "a_copy": a + rng.normal(scale=.05, size=n), "neg": -a,
                         "other": rng.normal(size=n), "flat": np.zeros(n)})


def test_matches_scipy_and_marks_constant_features_as_undefined():
    from scipy.stats import spearmanr
    f = _frame().round(1)      # rounding makes ties
    corr = C.correlation_matrix(f)
    assert corr.loc["a", "other"] == pytest.approx(spearmanr(f["a"], f["other"]).statistic)
    assert corr.loc["flat"].isna().all() and corr["flat"].isna().all()


def test_spearman_sees_a_curved_relation_fully():
    x = pd.Series(np.linspace(0, 10, 200))
    f = pd.DataFrame({"x": x, "exp": np.exp(x)})
    assert C.correlation_matrix(f).loc["x", "exp"] == pytest.approx(1.0)
    assert C.correlation_matrix(f, "pearson").loc["x", "exp"] < 0.8


def test_groups_pairs_and_representatives():
    corr = C.correlation_matrix(_frame())
    groups = C.feature_groups(corr)
    assert groups[0] == ["a", "a_copy", "neg"] and ["other"] in groups
    assert all("flat" not in g for g in groups)
    assert {frozenset(p[:2]) for p in C.strong_pairs(corr)} == {
        frozenset(p) for p in (("a", "a_copy"), ("a", "neg"), ("a_copy", "neg"))}
    assert C.representatives(groups, {"a": .2, "a_copy": -.9, "neg": .1, "other": 0}) == ["a_copy", "other"]


def test_vif_is_high_only_for_redundant_features():
    v = C.vif(_frame().drop(columns="neg"))
    assert v["a"] > 10 and v["other"] < 1.5 and v["flat"] is None


def test_mixing_classes_can_create_correlation():
    """Why the report has separate benign and attack heatmaps."""
    rng = np.random.default_rng(1)
    y = np.repeat([0, 1], 500)
    f = pd.DataFrame({"p": rng.normal(size=1000) + 6 * y, "q": rng.normal(size=1000) + 6 * y})
    r = C.analyse(f, y)["views"]
    assert r["all"]["spearman"]["p"]["q"] > .7
    assert abs(r["benign"]["spearman"]["p"]["q"]) < .2 and abs(r["attack"]["spearman"]["p"]["q"]) < .2


def test_html_is_written_and_names_are_escaped(tmp_path):
    f = _frame().rename(columns={"other": "<b>x"})
    C.write_html(C.analyse(f, np.arange(len(f)) % 2), tmp_path / "c.html")
    text = (tmp_path / "c.html").read_text(encoding="utf-8")
    assert "&lt;b&gt;x" in text and "<b>x" not in text and "n/a" in text
