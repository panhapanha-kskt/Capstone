# Feature correlation heatmap: results and defense answers

**Date:** 2026-12-13
**Code:** `src/dns_detect/features/correlation.py` (tests: `tests/test_feature_correlation.py`)
**Data:** the live Path A model's own training rows (320,623: 150,503 benign, 170,120 attack)
**Files:** [interactive page](feature_correlation/correlation.html) · [all](feature_correlation/heatmap_all.png) · [benign](feature_correlation/heatmap_benign.png) · [attack](feature_correlation/heatmap_attack.png) · [numbers](feature_correlation/correlation.json)

![Heatmap of all training rows](feature_correlation/heatmap_all.png)

## Say this in 30 seconds

> "This heatmap shows how strongly our 14 model features move together. Blue means they rise
> together, red means one rises while the other falls, and grey means no relation. We found three
> groups of similar features, mainly name length and shape, and subdomain activity over 5 minutes.
> To check if this overlap hurts us, we retrained the Random Forest with 7 features instead of 14.
> It still caught all 1,400 attacks, with about the same false alarms. So the overlap is real, but
> it does not hurt detection. It mainly affects how we read feature importance."

## How to read it

| Value | Meaning |
|---|---|
| +1 | always rise together |
| 0 | no increasing or decreasing relation |
| -1 | one rises, the other falls |
| n/a | the feature never changes, so correlation cannot be calculated |

Only half of the square is drawn, because A with B is the same as B with A.

## What we found

**Strongest pairs (all training rows, Spearman)**

| Pair | Value | Why it makes sense |
|---|---|---|
| `uniq_subdomains_5m` and `info_chars_per_min` | 0.97 | more new subdomains carry more characters |
| `query_length` and `longest_label` | 0.95 | a long label makes a long name |
| `query_length` and `unique_char_ratio` | -0.94 | a longer name must repeat characters |
| `longest_label` and `unique_char_ratio` | -0.93 | same reason |

**Groups at 0.7**

1. Name length and shape: `query_length`, `query_entropy`, `longest_label`, `unique_char_ratio`
2. Subdomain activity: `subdomain_count`, `uniq_subdomains_5m`, `info_chars_per_min`
3. Digits: `has_digits`, `digit_ratio`

The other four features that change are each in their own group: `uniq_ratio_5m`, `qpm_client_5m`,
`iat_std_5m`, `bigram_logprob`.

**Features most related to the label:** `uniq_subdomains_5m` (0.87), `info_chars_per_min` (0.86),
`uniq_ratio_5m` (0.85). These are behaviour over time, not the shape of a single name.

**Does the overlap hurt?** We kept one feature per group (the one most related to the label),
retrained, set the threshold on validation rows, then scored the test rows.

| Seed | 14 features: caught / false alarms | 7 features: caught / false alarms |
|---|---|---|
| 42 | 1,400 of 1,400 / 13 of 1,168 | 1,400 of 1,400 / 14 of 1,168 |
| 43 | 1,400 of 1,400 / 15 of 1,168 | 1,400 of 1,400 / 14 of 1,168 |
| 44 | 1,400 of 1,400 / 15 of 1,168 | 1,400 of 1,400 / 14 of 1,168 |

One false alarm more or less is noise on 1,168 benign rows. These are plain, uncalibrated forests
made for this comparison. The live model is calibrated and has 9 false alarms on the same rows.

## Questions they may ask

**Why a correlation heatmap?**
To see which features repeat the same information, find features that do nothing, and know how far
we can trust feature importance.

**Why Spearman and not Pearson?**
Pearson measures straight-line relations and is sensitive to extreme values. Our features are
counts and ratios with long tails. Spearman uses ranks, so it suits non-normal data and outliers [1].
The Pearson version is in the interactive page too.

**Why 0.7?**
It is a common rule of thumb. Dormann et al. reviewed collinearity methods and found it a reasonable
sign of where collinearity starts to distort models [2]. It is a guide, not a law. It can be changed
with `--threshold`.

**You have pairs above 0.9. Why not delete them?**
We tested it. Seven features gave the same recall and about the same false alarms. We kept 14
because removing them showed no gain, and our test set has only one attack tool, so it cannot
prove the other 7 are useless against other tools.

**Does correlation break a Random Forest?**
Not its predictions in our test. It does affect importance: similar features share the credit, so
each one can look weaker than it is [3]. In our forest `uniq_subdomains_5m` scores 0.35 and
`info_chars_per_min` 0.24. They correlate at 0.97, so we read them as one signal, not two.

**What about your Isolation Forest (Path B) and logistic regression fusion?**
The heatmap covers Path A features. Path B uses 11 of the same 14, so it has the same overlap, and
we did not run this test on it. The fusion uses four different inputs (the two model scores, a flag
for whether Path B has a score, and the rule hits). `scripts/eval_fusion.py` checks correlation and
VIF for the experimental V2 fusion inputs.

**Why separate benign and attack heatmaps?**
Two classes with different averages can create a correlation that exists in neither class. We checked:
the name-shape pairs stay strong inside each class, so that overlap is real. But
`uniq_subdomains_5m` and `qpm_client_5m` go from -0.27 in benign to 1.00 in attack. In a tunnel,
almost every query is a new subdomain. That is the behaviour we want to detect.

**What is the n/a row?**
`nxdomain_share_5m` is 0 in all 320,623 training rows, so the model learned nothing from it. NXDOMAIN
floods are covered by a separate detection rule that counts NXDOMAIN responses. To make the feature
useful we need training captures that include response codes.

**What is VIF?**
It measures how well all other features together predict one feature. Above 10 is often called high.
Ours are high for `uniq_subdomains_5m` (23.7), `query_length` (23.2), `longest_label` (20.2),
`qpm_client_5m` (13.2), `info_chars_per_min` (10.3) and `unique_char_ratio` (10.1). It is mainly a
concern for linear models.

**Does correlation mean one causes the other?**
No. It only shows that they move together.

**Did you use test data to make the heatmap?**
No, training rows only. The test rows were used only to score the comparison table.

## Be honest about these limits

- The test set has 1,168 benign rows and one attack tool (dnsexfiltrator). "Caught everything" is only
  proven for that tool in this test.
- The false alarm rate here is about 1.1 to 1.3%, above our 0.1% target.
- With 320,623 rows almost any small correlation is statistically significant, so look at its size.
- Spearman only sees relations that keep going in one direction. It can miss a U-shape.

## Run it again

```bash
PYTHONPATH=src python3 -m dns_detect.features.correlation --ablation \
  --input dashboard/training-gui/gui_data/runs/20261207-155536-b313/model/merged_features_labeled.json
```

It takes a few minutes. It only reads `models/`. The input must be the data the live model was
trained on, so change the path after promoting a new model. The PNG files need `matplotlib`.

## Sources

1. Schober, Boer, Schwarte (2018), *Correlation Coefficients: Appropriate Use and Interpretation*,
   Anesthesia & Analgesia. <https://pubmed.ncbi.nlm.nih.gov/29481436>
2. Dormann et al. (2013), *Collinearity: a review of methods to deal with it and a simulation study
   evaluating their performance*, Ecography 36(1), 27-46. <https://eprints.soton.ac.uk/350382>
3. scikit-learn, *Permutation Importance with Multicollinear or Correlated Features*. The grouping
   method follows this example.
   <https://scikit-learn.org/stable/auto_examples/inspection/plot_permutation_importance_multicollinear.html>
