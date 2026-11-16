# HackerSec real-world evaluation (2026-11-15T11:12:00)

Status: **complete** — 2506/2506 samples evaluated (100.0%), 0 LLM failures, 0 errors. Pipeline: `v11-gate-enrich-board`.

## Dev / test split

Repo-disjoint, per dataset. Thresholds and fusion are fitted on dev; test is the primary result.

| Dataset | Dev pairs (repos) | Test pairs (repos) | Clean pairs |
|---|---|---|---|
| cvefixes | 100 (52) | 400 (133) | 154 |
| reposvul | 101 (44) | 402 (156) | 218 |
| vudenc | 50 (27) | 200 (103) | 90 |

- Dev functions evaluated: 502
- Board threshold on mean P(vulnerable) across Judge votes: **0.800** (max mcc on dev)
- Fusion: trained on 134 flagged dev functions (5-fold CV C=0.15, max mcc), threshold 0.576, dev CV F1 0.234, dev CV MCC 0.206
- LLM-only threshold on P(vulnerable): **0.200** (max mcc on dev)
- LLM-only + context threshold on P(vulnerable): **0.900** (max mcc on dev)
- Soft LLM Screen: every function the context baseline flags as VULNERABLE goes to the Board (no score threshold)

Each pair contributes one vulnerable and one fixed function, so flagging every function scores F1 0.667, accuracy 0.5 and MCC 0 (the trivial reference row). MCC, accuracy and the pairwise columns show whether a system actually separates vulnerable from fixed code.

## Test split (primary)

### cvefixes — 800 functions, 400 pairs

**Does it separate vulnerable from fixed code?** J = TPR − FPR, which on these pairs equals P-C − P-R (0 = no signal). Sign test: are correct pairs more common than reversed ones? Score AUC: share of pairs where the vulnerable version gets the higher score. p values are Holm-corrected across systems; CIs resample whole repositories.

| System | J [95% CI] | ΔJ vs SAST [95% CI] | Pair sign test p | Score AUC on pairs | Score sign test p | McNemar p vs SAST | LR+ | 5% / 1% prevalence: precision |
|---|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | +0.000 [0.000, 0.000] | [-0.104, -0.041] | 1.000 | — | — | 0.261 | 1.00 | 0.050 / 0.010 |
| Static gate (Semgrep + Bandit + CodeQL) | +0.072 [0.041, 0.104] | — | 1.4e-05 | 0.536 | 8.7e-06 | — | 1.39 | 0.068 / 0.014 |
| Semgrep alone | +0.040 [0.019, 0.065] | [-0.061, -0.003] | 0.002 | — | — | 1.000 | 1.64 | 0.080 / 0.016 |
| Bandit alone | +0.045 [0.018, 0.076] | [-0.049, -0.011] | 0.005 | — | — | 0.882 | 1.28 | 0.063 / 0.013 |
| AST sink scanner alone (enrichment, not part of the gate) | -0.010 [-0.033, 0.012] | [-0.124, -0.045] | 0.523 | — | — | 0.790 | 0.98 | 0.049 / 0.010 |
| CodeQL alone | +0.040 [0.017, 0.071] | [-0.067, 0.000] | 0.00037 | — | — | 1.000 | 3.00 | 0.136 / 0.029 |
| SAST board: Judge vote | +0.058 [0.019, 0.097] | [-0.050, 0.024] | 0.005 | 0.541 | 0.001 | 1.000 | 1.43 | 0.070 / 0.014 |
| SAST board + evidence override (ablation) | +0.058 [0.021, 0.102] | [-0.056, 0.029] | 0.007 | — | — | 1.000 | 1.22 | 0.060 / 0.012 |
| SAST board: vote score, dev-tuned threshold | +0.037 [-0.003, 0.080] | [-0.082, 0.013] | 0.098 | 0.546 | 0.006 | 1.000 | 1.23 | 0.061 / 0.012 |
| SAST board + fusion (ablation, trained on dev) | +0.060 [0.023, 0.106] | [-0.055, 0.036] | 0.007 | 0.565 | 0.00011 | 1.000 | 1.83 | 0.088 / 0.018 |
| LLM only, whole function, no SAST | +0.052 [0.015, 0.091] | [-0.064, 0.026] | 0.007 | 0.524 | 0.417 | 1.000 | 1.25 | 0.062 / 0.012 |
| LLM only, dev-tuned threshold | +0.052 [0.015, 0.091] | [-0.064, 0.026] | 0.007 | 0.524 | 0.417 | 1.000 | 1.25 | 0.062 / 0.012 |
| LLM only + same-file context, no SAST | +0.060 [0.026, 0.099] | [-0.058, 0.035] | 0.002 | 0.516 | 0.574 | 1.000 | 1.31 | 0.065 / 0.013 |
| LLM only + context, dev-tuned threshold | +0.055 [0.014, 0.098] | [-0.067, 0.031] | 0.007 | 0.516 | 0.574 | 1.000 | 1.34 | 0.066 / 0.013 |

**End-to-end** (every function; SAST-board recall cannot exceed Semgrep + Bandit)

| System | Precision | Recall | FPR | Accuracy | MCC [95% CI] | ΔMCC vs SAST [95% CI] | F1 [95% CI] | McNemar p (accuracy, uncorrected) |
|---|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | 0.500 | 1.000 | 1.000 | 0.500 | 0.000 [0.000, 0.000] | [-0.124, -0.050] | 0.667 [0.667, 0.667] | 0.261 |
| Static gate (Semgrep + Bandit + CodeQL) | 0.581 | 0.260 | 0.188 | 0.536 | 0.087 [0.050, 0.124] | — | 0.359 [0.305, 0.408] | — |
| Semgrep alone | 0.621 | 0.102 | 0.062 | 0.520 | 0.073 [0.036, 0.116] | [-0.057, 0.030] | 0.176 [0.124, 0.240] | 0.259 |
| Bandit alone | 0.562 | 0.205 | 0.160 | 0.522 | 0.058 [0.023, 0.097] | [-0.054, -0.009] | 0.300 [0.238, 0.356] | 0.080 |
| AST sink scanner alone (enrichment, not part of the gate) | 0.495 | 0.500 | 0.510 | 0.495 | -0.010 [-0.033, 0.012] | [-0.145, -0.055] | 0.497 [0.464, 0.533] | 0.066 |
| CodeQL alone | 0.750 | 0.060 | 0.020 | 0.520 | 0.102 [0.052, 0.159] | [-0.039, 0.070] | 0.111 [0.064, 0.173] | 0.322 |
| SAST board: Judge vote | 0.589 | 0.190 | 0.133 | 0.529 | 0.078 [0.028, 0.128] | [-0.057, 0.041] | 0.287 [0.227, 0.352] | 0.590 |
| SAST board + evidence override (ablation) | 0.550 | 0.318 | 0.260 | 0.529 | 0.063 [0.025, 0.113] | [-0.074, 0.027] | 0.403 [0.348, 0.452] | 0.624 |
| SAST board: vote score, dev-tuned threshold | 0.552 | 0.200 | 0.163 | 0.519 | 0.049 [-0.003, 0.101] | [-0.098, 0.024] | 0.294 [0.230, 0.358] | 0.275 |
| SAST board + fusion (ablation, trained on dev) | 0.646 | 0.133 | 0.072 | 0.530 | 0.099 [0.041, 0.167] | [-0.051, 0.078] | 0.220 [0.155, 0.294] | 0.725 |
| LLM only, whole function, no SAST | 0.555 | 0.265 | 0.212 | 0.526 | 0.062 [0.018, 0.106] | [-0.081, 0.030] | 0.359 [0.298, 0.418] | 0.602 |
| LLM only, dev-tuned threshold | 0.555 | 0.265 | 0.212 | 0.526 | 0.062 [0.018, 0.106] | [-0.081, 0.030] | 0.359 [0.298, 0.418] | 0.602 |
| LLM only + same-file context, no SAST | 0.567 | 0.253 | 0.193 | 0.530 | 0.072 [0.031, 0.118] | [-0.068, 0.041] | 0.349 [0.291, 0.411] | 0.761 |
| LLM only + context, dev-tuned threshold | 0.573 | 0.215 | 0.160 | 0.527 | 0.070 [0.019, 0.122] | [-0.081, 0.046] | 0.313 [0.249, 0.378] | 0.654 |

**SAST board: Judge vote vs the LLM baselines** (paired, same functions). Δ = board − baseline; CIs resample whole repositories. McNemar counts functions, or whole pairs, that one system gets right and the other does not; p values are Holm-corrected across the baselines.

| Baseline | ΔMCC [95% CI] | ΔJ [95% CI] | Functions: only board right / only baseline right | McNemar p | Pairs: only board correct / only baseline correct | Pair McNemar p |
|---|---|---|---|---|---|---|
| LLM only, whole function, no SAST | [-0.042, 0.075] | [-0.041, 0.053] | 67 / 65 | 1.000 | 22 / 19 | 1.000 |
| LLM only, dev-tuned threshold | [-0.042, 0.075] | [-0.041, 0.053] | 67 / 65 | 1.000 | 22 / 19 | 1.000 |
| LLM only + same-file context, no SAST | [-0.054, 0.065] | [-0.050, 0.043] | 59 / 60 | 1.000 | 22 / 21 | 1.000 |
| LLM only + context, dev-tuned threshold | [-0.058, 0.073] | [-0.046, 0.053] | 62 / 61 | 1.000 | 23 / 24 | 1.000 |

**Tokens per detection** (prompt + completion). The mean is over every function, so the SAST board costs nothing on functions static analysis did not flag. Tokens per true positive uses the dev-tuned threshold when that row exists.

| System | Functions sent to the LLM | Mean tokens / function | True positives | Tokens per true positive |
|---|---|---|---|---|
| Static Gate (no LLM) | 0 | 0.0 | 104 | 0 |
| Board (SAST ∪ Soft LLM Screen when enabled) | 265 | 2,348.5 | 80 | 23,485 |
| LLM only, whole function, no SAST | 800 | 973.3 | 106 | 7,346 |
| LLM only + same-file context, no SAST | 800 | 1,175.6 | 86 | 10,936 |


**On functions static analysis flagged** (179: 104 vulnerable, 75 fixed)

| System | Precision | Recall | FPR | MCC | F1 | FPs removed | TPs kept |
|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | 0.581 | 1.000 | 1.000 | 0.000 | 0.735 | 0.0% | 100.0% |
| Static gate (Semgrep + Bandit + CodeQL) | 0.581 | 1.000 | 1.000 | 0.000 | 0.735 | — | — |
| Semgrep alone | 0.621 | 0.394 | 0.333 | 0.062 | 0.482 | 66.7% | 39.4% |
| Bandit alone | 0.562 | 0.788 | 0.853 | -0.083 | 0.656 | 14.7% | 78.8% |
| AST sink scanner alone (enrichment, not part of the gate) | 0.593 | 0.798 | 0.760 | 0.045 | 0.680 | 24.0% | 79.8% |
| CodeQL alone | 0.750 | 0.231 | 0.107 | 0.160 | 0.353 | 89.3% | 23.1% |
| SAST board: Judge vote | 0.622 | 0.663 | 0.560 | 0.105 | 0.642 | 44.0% | 66.3% |
| SAST board + evidence override (ablation) | 0.588 | 0.865 | 0.840 | 0.035 | 0.700 | 16.0% | 86.5% |
| SAST board: vote score, dev-tuned threshold | 0.615 | 0.538 | 0.467 | 0.071 | 0.574 | 53.3% | 53.8% |
| SAST board + fusion (ablation, trained on dev) | 0.712 | 0.452 | 0.253 | 0.203 | 0.553 | 74.7% | 45.2% |
| LLM only, whole function, no SAST | 0.642 | 0.587 | 0.453 | 0.132 | 0.613 | 54.7% | 58.7% |
| LLM only, dev-tuned threshold | 0.642 | 0.587 | 0.453 | 0.132 | 0.613 | 54.7% | 58.7% |
| LLM only + same-file context, no SAST | 0.652 | 0.577 | 0.427 | 0.148 | 0.612 | 57.3% | 57.7% |
| LLM only + context, dev-tuned threshold | 0.693 | 0.500 | 0.307 | 0.193 | 0.581 | 69.3% | 50.0% |

**Pairwise** (vulnerable vs fixed version of the same function)

| System | Pairs | P-C correct [95% CI] | P-V both flagged | P-B both cleared | P-R reversed | Verdicts differ | Right way round when they differ |
|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | 400 | 0.000 [0.000, 0.000] | 1.000 | 0.000 | 0.000 | 0.000 | — |
| Static gate (Semgrep + Bandit + CodeQL) | 400 | 0.083 [0.053, 0.115] | 0.177 | 0.730 | 0.010 | 0.092 | 0.892 |
| Semgrep alone | 400 | 0.043 [0.020, 0.067] | 0.060 | 0.895 | 0.003 | 0.045 | 0.944 |
| Bandit alone | 400 | 0.055 [0.031, 0.083] | 0.150 | 0.785 | 0.010 | 0.065 | 0.846 |
| AST sink scanner alone (enrichment, not part of the gate) | 400 | 0.022 [0.009, 0.038] | 0.477 | 0.468 | 0.033 | 0.055 | 0.409 |
| CodeQL alone | 400 | 0.040 [0.017, 0.071] | 0.020 | 0.940 | 0.000 | 0.040 | 1.000 |
| SAST board: Judge vote | 400 | 0.083 [0.051, 0.117] | 0.107 | 0.785 | 0.025 | 0.107 | 0.767 |
| SAST board + evidence override (ablation) | 400 | 0.095 [0.063, 0.135] | 0.223 | 0.645 | 0.037 | 0.133 | 0.717 |
| SAST board: vote score, dev-tuned threshold | 400 | 0.083 [0.053, 0.118] | 0.117 | 0.755 | 0.045 | 0.128 | 0.647 |
| SAST board + fusion (ablation, trained on dev) | 400 | 0.095 [0.060, 0.138] | 0.037 | 0.833 | 0.035 | 0.130 | 0.731 |
| LLM only, whole function, no SAST | 400 | 0.075 [0.046, 0.108] | 0.190 | 0.713 | 0.022 | 0.098 | 0.769 |
| LLM only, dev-tuned threshold | 400 | 0.075 [0.046, 0.108] | 0.190 | 0.713 | 0.022 | 0.098 | 0.769 |
| LLM only + same-file context, no SAST | 400 | 0.080 [0.049, 0.118] | 0.172 | 0.728 | 0.020 | 0.100 | 0.800 |
| LLM only + context, dev-tuned threshold | 400 | 0.085 [0.056, 0.120] | 0.130 | 0.755 | 0.030 | 0.115 | 0.739 |

**VD-S** (miss rate at the best threshold within a false-positive budget; lower is better)

| System | FNR @ FPR ≤ 0.5% | FNR @ FPR ≤ 5% |
|---|---|---|
| Static gate (Semgrep + Bandit + CodeQL) | 1.000 | 1.000 |
| SAST board: Judge vote | 1.000 | 1.000 |
| SAST board: vote score, dev-tuned threshold | 1.000 | 0.983 |
| SAST board + fusion (ablation, trained on dev) | 0.975 | 0.905 |
| LLM only, whole function, no SAST | 1.000 | 0.988 |
| LLM only, dev-tuned threshold | 1.000 | 0.988 |
| LLM only + same-file context, no SAST | 1.000 | 0.990 |
| LLM only + context, dev-tuned threshold | 1.000 | 0.990 |

### reposvul — 804 functions, 402 pairs

**Does it separate vulnerable from fixed code?** J = TPR − FPR, which on these pairs equals P-C − P-R (0 = no signal). Sign test: are correct pairs more common than reversed ones? Score AUC: share of pairs where the vulnerable version gets the higher score. p values are Holm-corrected across systems; CIs resample whole repositories.

| System | J [95% CI] | ΔJ vs SAST [95% CI] | Pair sign test p | Score AUC on pairs | Score sign test p | McNemar p vs SAST | LR+ | 5% / 1% prevalence: precision |
|---|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | +0.000 [0.000, 0.000] | [-0.128, -0.053] | 1.000 | — | — | 0.150 | 1.00 | 0.050 / 0.010 |
| Static gate (Semgrep + Bandit + CodeQL) | +0.090 [0.053, 0.128] | — | 2e-07 | 0.545 | 1.4e-07 | — | 1.40 | 0.069 / 0.014 |
| Semgrep alone | +0.060 [0.030, 0.093] | [-0.064, 0.003] | 8e-06 | — | — | 1.000 | 1.89 | 0.090 / 0.019 |
| Bandit alone | +0.065 [0.035, 0.098] | [-0.044, -0.007] | 4.3e-05 | — | — | 1.000 | 1.41 | 0.069 / 0.014 |
| AST sink scanner alone (enrichment, not part of the gate) | +0.012 [-0.013, 0.036] | [-0.122, -0.038] | 0.332 | — | — | 1.000 | 1.02 | 0.051 / 0.010 |
| CodeQL alone | +0.052 [0.028, 0.081] | [-0.071, -0.002] | 8.6e-06 | — | — | 1.000 | 2.05 | 0.097 / 0.020 |
| SAST board: Judge vote | +0.114 [0.076, 0.155] | [-0.011, 0.060] | 1.5e-09 | 0.560 | 1.9e-06 | 1.000 | 1.74 | 0.084 / 0.017 |
| SAST board + evidence override (ablation) | +0.100 [0.052, 0.150] | [-0.041, 0.059] | 8e-06 | — | — | 1.000 | 1.34 | 0.066 / 0.013 |
| SAST board: vote score, dev-tuned threshold | +0.072 [0.028, 0.125] | [-0.063, 0.032] | 0.002 | 0.562 | 0.00014 | 1.000 | 1.37 | 0.067 / 0.014 |
| SAST board + fusion (ablation, trained on dev) | +0.092 [0.052, 0.135] | [-0.037, 0.042] | 9.9e-06 | 0.573 | 3.5e-05 | 1.000 | 2.19 | 0.103 / 0.022 |
| LLM only, whole function, no SAST | +0.057 [0.019, 0.093] | [-0.081, 0.009] | 0.002 | 0.515 | 1.000 | 1.000 | 1.23 | 0.061 / 0.012 |
| LLM only, dev-tuned threshold | +0.060 [0.022, 0.096] | [-0.081, 0.012] | 0.001 | 0.515 | 1.000 | 1.000 | 1.24 | 0.061 / 0.012 |
| LLM only + same-file context, no SAST | +0.062 [0.025, 0.102] | [-0.074, 0.016] | 0.002 | 0.512 | 1.000 | 1.000 | 1.25 | 0.062 / 0.013 |
| LLM only + context, dev-tuned threshold | +0.075 [0.036, 0.115] | [-0.059, 0.021] | 0.0006 | 0.512 | 1.000 | 1.000 | 1.38 | 0.068 / 0.014 |

**End-to-end** (every function; SAST-board recall cannot exceed Semgrep + Bandit)

| System | Precision | Recall | FPR | Accuracy | MCC [95% CI] | ΔMCC vs SAST [95% CI] | F1 [95% CI] | McNemar p (accuracy, uncorrected) |
|---|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | 0.500 | 1.000 | 1.000 | 0.500 | 0.000 [0.000, 0.000] | [-0.145, -0.061] | 0.667 [0.667, 0.667] | 0.150 |
| Static gate (Semgrep + Bandit + CodeQL) | 0.584 | 0.311 | 0.221 | 0.545 | 0.101 [0.061, 0.145] | — | 0.406 [0.354, 0.452] | — |
| Semgrep alone | 0.654 | 0.127 | 0.067 | 0.530 | 0.101 [0.054, 0.151] | [-0.047, 0.044] | 0.212 [0.160, 0.267] | 0.346 |
| Bandit alone | 0.584 | 0.224 | 0.159 | 0.532 | 0.082 [0.044, 0.122] | [-0.041, 0.001] | 0.324 [0.275, 0.369] | 0.245 |
| AST sink scanner alone (enrichment, not part of the gate) | 0.506 | 0.552 | 0.540 | 0.506 | 0.013 [-0.013, 0.036] | [-0.136, -0.046] | 0.528 [0.495, 0.555] | 0.090 |
| CodeQL alone | 0.672 | 0.102 | 0.050 | 0.526 | 0.099 [0.054, 0.144] | [-0.048, 0.046] | 0.177 [0.120, 0.240] | 0.258 |
| SAST board: Judge vote | 0.635 | 0.269 | 0.154 | 0.557 | 0.140 [0.094, 0.188] | [-0.004, 0.081] | 0.378 [0.324, 0.429] | 0.343 |
| SAST board + evidence override (ablation) | 0.574 | 0.388 | 0.289 | 0.550 | 0.105 [0.056, 0.160] | [-0.053, 0.058] | 0.463 [0.416, 0.507] | 0.781 |
| SAST board: vote score, dev-tuned threshold | 0.578 | 0.266 | 0.194 | 0.536 | 0.086 [0.033, 0.145] | [-0.069, 0.042] | 0.365 [0.309, 0.421] | 0.632 |
| SAST board + fusion (ablation, trained on dev) | 0.687 | 0.169 | 0.077 | 0.546 | 0.140 [0.080, 0.199] | [-0.017, 0.093] | 0.272 [0.204, 0.337] | 1.000 |
| LLM only, whole function, no SAST | 0.551 | 0.308 | 0.251 | 0.529 | 0.064 [0.021, 0.105] | [-0.095, 0.010] | 0.396 [0.340, 0.446] | 0.385 |
| LLM only, dev-tuned threshold | 0.553 | 0.311 | 0.251 | 0.530 | 0.066 [0.025, 0.107] | [-0.092, 0.013] | 0.398 [0.343, 0.449] | 0.427 |
| LLM only + same-file context, no SAST | 0.556 | 0.308 | 0.246 | 0.531 | 0.070 [0.028, 0.115] | [-0.088, 0.016] | 0.397 [0.342, 0.450] | 0.474 |
| LLM only + context, dev-tuned threshold | 0.579 | 0.274 | 0.199 | 0.537 | 0.088 [0.044, 0.133] | [-0.065, 0.030] | 0.372 [0.314, 0.427] | 0.721 |

**SAST board: Judge vote vs the LLM baselines** (paired, same functions). Δ = board − baseline; CIs resample whole repositories. McNemar counts functions, or whole pairs, that one system gets right and the other does not; p values are Holm-corrected across the baselines.

| Baseline | ΔMCC [95% CI] | ΔJ [95% CI] | Functions: only board right / only baseline right | McNemar p | Pairs: only board correct / only baseline correct | Pair McNemar p |
|---|---|---|---|---|---|---|
| LLM only, whole function, no SAST | [0.027, 0.131] | [0.014, 0.104] | 85 / 62 | 0.277 | 35 / 16 | 0.044 |
| LLM only, dev-tuned threshold | [0.024, 0.129] | [0.012, 0.104] | 85 / 63 | 0.277 | 35 / 17 | 0.053 |
| LLM only + same-file context, no SAST | [0.018, 0.124] | [0.008, 0.099] | 79 / 58 | 0.277 | 34 / 20 | 0.152 |
| LLM only + context, dev-tuned threshold | [-0.004, 0.111] | [-0.005, 0.088] | 77 / 61 | 0.277 | 31 / 24 | 0.419 |

**Tokens per detection** (prompt + completion). The mean is over every function, so the SAST board costs nothing on functions static analysis did not flag. Tokens per true positive uses the dev-tuned threshold when that row exists.

| System | Functions sent to the LLM | Mean tokens / function | True positives | Tokens per true positive |
|---|---|---|---|---|
| Static Gate (no LLM) | 0 | 0.0 | 125 | 0 |
| Board (SAST ∪ Soft LLM Screen when enabled) | 316 | 2,815.6 | 107 | 21,156 |
| LLM only, whole function, no SAST | 804 | 1,037.2 | 125 | 6,671 |
| LLM only + same-file context, no SAST | 804 | 1,246.4 | 110 | 9,110 |


**On functions static analysis flagged** (214: 125 vulnerable, 89 fixed)

| System | Precision | Recall | FPR | MCC | F1 | FPs removed | TPs kept |
|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | 0.584 | 1.000 | 1.000 | 0.000 | 0.738 | 0.0% | 100.0% |
| Static gate (Semgrep + Bandit + CodeQL) | 0.584 | 1.000 | 1.000 | 0.000 | 0.738 | — | — |
| Semgrep alone | 0.654 | 0.408 | 0.303 | 0.107 | 0.502 | 69.7% | 40.8% |
| Bandit alone | 0.584 | 0.720 | 0.719 | 0.001 | 0.645 | 28.1% | 72.0% |
| AST sink scanner alone (enrichment, not part of the gate) | 0.600 | 0.816 | 0.764 | 0.063 | 0.692 | 23.6% | 81.6% |
| CodeQL alone | 0.672 | 0.328 | 0.225 | 0.113 | 0.441 | 77.5% | 32.8% |
| SAST board: Judge vote | 0.653 | 0.768 | 0.573 | 0.207 | 0.706 | 42.7% | 76.8% |
| SAST board + evidence override (ablation) | 0.616 | 0.912 | 0.798 | 0.165 | 0.736 | 20.2% | 91.2% |
| SAST board: vote score, dev-tuned threshold | 0.653 | 0.632 | 0.472 | 0.159 | 0.642 | 52.8% | 63.2% |
| SAST board + fusion (ablation, trained on dev) | 0.707 | 0.464 | 0.270 | 0.197 | 0.560 | 73.0% | 46.4% |
| LLM only, whole function, no SAST | 0.645 | 0.640 | 0.494 | 0.145 | 0.643 | 50.6% | 64.0% |
| LLM only, dev-tuned threshold | 0.645 | 0.640 | 0.494 | 0.145 | 0.643 | 50.6% | 64.0% |
| LLM only + same-file context, no SAST | 0.653 | 0.632 | 0.472 | 0.159 | 0.642 | 52.8% | 63.2% |
| LLM only + context, dev-tuned threshold | 0.702 | 0.584 | 0.348 | 0.232 | 0.638 | 65.2% | 58.4% |

**Pairwise** (vulnerable vs fixed version of the same function)

| System | Pairs | P-C correct [95% CI] | P-V both flagged | P-B both cleared | P-R reversed | Verdicts differ | Right way round when they differ |
|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | 402 | 0.000 [0.000, 0.000] | 1.000 | 0.000 | 0.000 | 0.000 | — |
| Static gate (Semgrep + Bandit + CodeQL) | 402 | 0.100 [0.067, 0.138] | 0.211 | 0.679 | 0.010 | 0.110 | 0.909 |
| Semgrep alone | 402 | 0.062 [0.035, 0.096] | 0.065 | 0.871 | 0.003 | 0.065 | 0.962 |
| Bandit alone | 402 | 0.075 [0.047, 0.107] | 0.149 | 0.766 | 0.010 | 0.085 | 0.882 |
| AST sink scanner alone (enrichment, not part of the gate) | 402 | 0.027 [0.010, 0.048] | 0.525 | 0.433 | 0.015 | 0.042 | 0.647 |
| CodeQL alone | 402 | 0.052 [0.028, 0.081] | 0.050 | 0.898 | 0.000 | 0.052 | 1.000 |
| SAST board: Judge vote | 402 | 0.127 [0.093, 0.165] | 0.142 | 0.719 | 0.012 | 0.139 | 0.911 |
| SAST board + evidence override (ablation) | 402 | 0.132 [0.094, 0.174] | 0.256 | 0.580 | 0.032 | 0.164 | 0.803 |
| SAST board: vote score, dev-tuned threshold | 402 | 0.124 [0.088, 0.168] | 0.142 | 0.682 | 0.052 | 0.177 | 0.704 |
| SAST board + fusion (ablation, trained on dev) | 402 | 0.119 [0.084, 0.159] | 0.050 | 0.803 | 0.027 | 0.147 | 0.814 |
| LLM only, whole function, no SAST | 402 | 0.080 [0.050, 0.110] | 0.229 | 0.669 | 0.022 | 0.102 | 0.780 |
| LLM only, dev-tuned threshold | 402 | 0.082 [0.052, 0.113] | 0.229 | 0.667 | 0.022 | 0.104 | 0.786 |
| LLM only + same-file context, no SAST | 402 | 0.092 [0.062, 0.125] | 0.216 | 0.662 | 0.030 | 0.122 | 0.755 |
| LLM only + context, dev-tuned threshold | 402 | 0.110 [0.079, 0.143] | 0.164 | 0.692 | 0.035 | 0.144 | 0.759 |

**VD-S** (miss rate at the best threshold within a false-positive budget; lower is better)

| System | FNR @ FPR ≤ 0.5% | FNR @ FPR ≤ 5% |
|---|---|---|
| Static gate (Semgrep + Bandit + CodeQL) | 1.000 | 1.000 |
| SAST board: Judge vote | 1.000 | 1.000 |
| SAST board: vote score, dev-tuned threshold | 1.000 | 0.993 |
| SAST board + fusion (ablation, trained on dev) | 1.000 | 0.888 |
| LLM only, whole function, no SAST | 1.000 | 0.985 |
| LLM only, dev-tuned threshold | 1.000 | 0.985 |
| LLM only + same-file context, no SAST | 0.985 | 0.985 |
| LLM only + context, dev-tuned threshold | 0.985 | 0.985 |

### vudenc — 400 functions, 200 pairs

**Does it separate vulnerable from fixed code?** J = TPR − FPR, which on these pairs equals P-C − P-R (0 = no signal). Sign test: are correct pairs more common than reversed ones? Score AUC: share of pairs where the vulnerable version gets the higher score. p values are Holm-corrected across systems; CIs resample whole repositories.

| System | J [95% CI] | ΔJ vs SAST [95% CI] | Pair sign test p | Score AUC on pairs | Score sign test p | McNemar p vs SAST | LR+ | 5% / 1% prevalence: precision |
|---|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | +0.000 [0.000, 0.000] | [-0.131, -0.011] | 1.000 | — | — | 0.486 | 1.00 | 0.050 / 0.010 |
| Static gate (Semgrep + Bandit + CodeQL) | +0.065 [0.011, 0.131] | — | 0.012 | 0.532 | 0.012 | — | 1.29 | 0.064 / 0.013 |
| Semgrep alone | +0.025 [-0.010, 0.064] | [-0.107, 0.021] | 0.680 | — | — | 1.000 | 1.42 | 0.069 / 0.014 |
| Bandit alone | +0.060 [0.006, 0.126] | [-0.023, 0.011] | 0.017 | — | — | 1.000 | 1.32 | 0.065 / 0.013 |
| AST sink scanner alone (enrichment, not part of the gate) | +0.010 [-0.017, 0.041] | [-0.126, 0.006] | 1.000 | — | — | 1.000 | 1.02 | 0.051 / 0.010 |
| CodeQL alone | +0.010 [-0.006, 0.031] | [-0.117, 0.000] | 1.000 | — | — | 1.000 | 1.20 | 0.059 / 0.012 |
| SAST board: Judge vote | +0.115 [0.049, 0.189] | [0.005, 0.102] | 0.00012 | 0.588 | 6.3e-07 | 0.831 | 1.79 | 0.086 / 0.018 |
| SAST board + evidence override (ablation) | +0.130 [0.066, 0.204] | [0.024, 0.111] | 2.6e-05 | — | — | 0.864 | 1.50 | 0.073 / 0.015 |
| SAST board: vote score, dev-tuned threshold | +0.140 [0.073, 0.216] | [0.015, 0.140] | 3.8e-05 | 0.580 | 0.001 | 0.864 | 1.82 | 0.088 / 0.018 |
| SAST board + fusion (ablation, trained on dev) | +0.145 [0.078, 0.222] | [0.031, 0.140] | 3.9e-07 | 0.605 | 1.4e-05 | 0.529 | 2.45 | 0.114 / 0.024 |
| LLM only, whole function, no SAST | +0.095 [0.035, 0.164] | [-0.016, 0.078] | 0.006 | 0.540 | 0.088 | 1.000 | 1.33 | 0.066 / 0.013 |
| LLM only, dev-tuned threshold | +0.095 [0.035, 0.164] | [-0.016, 0.078] | 0.006 | 0.540 | 0.088 | 1.000 | 1.33 | 0.066 / 0.013 |
| LLM only + same-file context, no SAST | +0.115 [0.060, 0.181] | [0.011, 0.090] | 1.7e-05 | 0.552 | 0.022 | 1.000 | 1.45 | 0.071 / 0.014 |
| LLM only + context, dev-tuned threshold | +0.125 [0.067, 0.192] | [0.015, 0.105] | 5e-06 | 0.552 | 0.022 | 1.000 | 1.53 | 0.075 / 0.015 |

**End-to-end** (every function; SAST-board recall cannot exceed Semgrep + Bandit)

| System | Precision | Recall | FPR | Accuracy | MCC [95% CI] | ΔMCC vs SAST [95% CI] | F1 [95% CI] | McNemar p (accuracy, uncorrected) |
|---|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | 0.500 | 1.000 | 1.000 | 0.500 | 0.000 [0.000, 0.000] | [-0.145, -0.013] | 0.667 [0.667, 0.667] | 0.486 |
| Static gate (Semgrep + Bandit + CodeQL) | 0.563 | 0.290 | 0.225 | 0.532 | 0.074 [0.013, 0.145] | — | 0.383 [0.303, 0.462] | — |
| Semgrep alone | 0.586 | 0.085 | 0.060 | 0.512 | 0.048 [-0.020, 0.125] | [-0.117, 0.066] | 0.148 [0.077, 0.226] | 0.416 |
| Bandit alone | 0.568 | 0.250 | 0.190 | 0.530 | 0.072 [0.007, 0.147] | [-0.022, 0.018] | 0.347 [0.260, 0.429] | 1.000 |
| AST sink scanner alone (enrichment, not part of the gate) | 0.505 | 0.505 | 0.495 | 0.505 | 0.010 [-0.017, 0.042] | [-0.140, 0.004] | 0.505 [0.459, 0.550] | 0.367 |
| CodeQL alone | 0.545 | 0.060 | 0.050 | 0.505 | 0.022 [-0.019, 0.068] | [-0.129, 0.017] | 0.108 [0.039, 0.186] | 0.266 |
| SAST board: Judge vote | 0.642 | 0.260 | 0.145 | 0.557 | 0.143 [0.065, 0.226] | [0.015, 0.130] | 0.370 [0.280, 0.466] | 0.076 |
| SAST board + evidence override (ablation) | 0.600 | 0.390 | 0.260 | 0.565 | 0.139 [0.071, 0.214] | [0.018, 0.115] | 0.473 [0.404, 0.546] | 0.092 |
| SAST board: vote score, dev-tuned threshold | 0.646 | 0.310 | 0.170 | 0.570 | 0.164 [0.088, 0.247] | [0.017, 0.159] | 0.419 [0.334, 0.503] | 0.086 |
| SAST board + fusion (ablation, trained on dev) | 0.710 | 0.245 | 0.100 | 0.573 | 0.192 [0.112, 0.278] | [0.057, 0.181] | 0.364 [0.269, 0.460] | 0.044 |
| LLM only, whole function, no SAST | 0.571 | 0.380 | 0.285 | 0.547 | 0.101 [0.039, 0.173] | [-0.025, 0.078] | 0.457 [0.380, 0.529] | 0.556 |
| LLM only, dev-tuned threshold | 0.571 | 0.380 | 0.285 | 0.547 | 0.101 [0.039, 0.173] | [-0.025, 0.078] | 0.457 [0.380, 0.529] | 0.556 |
| LLM only + same-file context, no SAST | 0.592 | 0.370 | 0.255 | 0.557 | 0.124 [0.066, 0.192] | [0.007, 0.095] | 0.455 [0.383, 0.529] | 0.275 |
| LLM only + context, dev-tuned threshold | 0.605 | 0.360 | 0.235 | 0.562 | 0.137 [0.074, 0.206] | [0.013, 0.113] | 0.451 [0.378, 0.527] | 0.195 |

**SAST board: Judge vote vs the LLM baselines** (paired, same functions). Δ = board − baseline; CIs resample whole repositories. McNemar counts functions, or whole pairs, that one system gets right and the other does not; p values are Holm-corrected across the baselines.

| Baseline | ΔMCC [95% CI] | ΔJ [95% CI] | Functions: only board right / only baseline right | McNemar p | Pairs: only board correct / only baseline correct | Pair McNemar p |
|---|---|---|---|---|---|---|
| LLM only, whole function, no SAST | [-0.017, 0.111] | [-0.029, 0.078] | 34 / 30 | 1.000 | 11 / 10 | 1.000 |
| LLM only, dev-tuned threshold | [-0.017, 0.111] | [-0.029, 0.078] | 34 / 30 | 1.000 | 11 / 10 | 1.000 |
| LLM only + same-file context, no SAST | [-0.039, 0.086] | [-0.050, 0.061] | 32 / 32 | 1.000 | 13 / 11 | 1.000 |
| LLM only + context, dev-tuned threshold | [-0.054, 0.076] | [-0.061, 0.043] | 32 / 34 | 1.000 | 13 / 13 | 1.000 |

**Tokens per detection** (prompt + completion). The mean is over every function, so the SAST board costs nothing on functions static analysis did not flag. Tokens per true positive uses the dev-tuned threshold when that row exists.

| System | Functions sent to the LLM | Mean tokens / function | True positives | Tokens per true positive |
|---|---|---|---|---|
| Static Gate (no LLM) | 0 | 0.0 | 58 | 0 |
| Board (SAST ∪ Soft LLM Screen when enabled) | 148 | 2,492.8 | 62 | 16,083 |
| LLM only, whole function, no SAST | 400 | 858.9 | 76 | 4,521 |
| LLM only + same-file context, no SAST | 400 | 1,040.2 | 72 | 5,779 |


**On functions static analysis flagged** (103: 58 vulnerable, 45 fixed)

| System | Precision | Recall | FPR | MCC | F1 | FPs removed | TPs kept |
|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | 0.563 | 1.000 | 1.000 | 0.000 | 0.721 | 0.0% | 100.0% |
| Static gate (Semgrep + Bandit + CodeQL) | 0.563 | 1.000 | 1.000 | 0.000 | 0.721 | — | — |
| Semgrep alone | 0.586 | 0.293 | 0.267 | 0.029 | 0.391 | 73.3% | 29.3% |
| Bandit alone | 0.568 | 0.862 | 0.844 | 0.025 | 0.685 | 15.6% | 86.2% |
| AST sink scanner alone (enrichment, not part of the gate) | 0.567 | 0.879 | 0.867 | 0.019 | 0.689 | 13.3% | 87.9% |
| CodeQL alone | 0.545 | 0.207 | 0.222 | -0.018 | 0.300 | 77.8% | 20.7% |
| SAST board: Judge vote | 0.646 | 0.879 | 0.622 | 0.302 | 0.745 | 37.8% | 87.9% |
| SAST board + evidence override (ablation) | 0.604 | 0.948 | 0.800 | 0.229 | 0.738 | 20.0% | 94.8% |
| SAST board: vote score, dev-tuned threshold | 0.667 | 0.759 | 0.489 | 0.279 | 0.710 | 51.1% | 75.9% |
| SAST board + fusion (ablation, trained on dev) | 0.724 | 0.724 | 0.356 | 0.369 | 0.724 | 64.4% | 72.4% |
| LLM only, whole function, no SAST | 0.598 | 0.845 | 0.733 | 0.137 | 0.700 | 26.7% | 84.5% |
| LLM only, dev-tuned threshold | 0.598 | 0.845 | 0.733 | 0.137 | 0.700 | 26.7% | 84.5% |
| LLM only + same-file context, no SAST | 0.600 | 0.828 | 0.711 | 0.139 | 0.696 | 28.9% | 82.8% |
| LLM only + context, dev-tuned threshold | 0.627 | 0.810 | 0.622 | 0.210 | 0.707 | 37.8% | 81.0% |

**Pairwise** (vulnerable vs fixed version of the same function)

| System | Pairs | P-C correct [95% CI] | P-V both flagged | P-B both cleared | P-R reversed | Verdicts differ | Right way round when they differ |
|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | 200 | 0.000 [0.000, 0.000] | 1.000 | 0.000 | 0.000 | 0.000 | — |
| Static gate (Semgrep + Bandit + CodeQL) | 200 | 0.075 [0.025, 0.137] | 0.215 | 0.700 | 0.010 | 0.085 | 0.882 |
| Semgrep alone | 200 | 0.040 [0.015, 0.072] | 0.045 | 0.900 | 0.015 | 0.055 | 0.727 |
| Bandit alone | 200 | 0.070 [0.019, 0.133] | 0.180 | 0.740 | 0.010 | 0.080 | 0.875 |
| AST sink scanner alone (enrichment, not part of the gate) | 200 | 0.035 [0.010, 0.062] | 0.470 | 0.470 | 0.025 | 0.060 | 0.583 |
| CodeQL alone | 200 | 0.015 [0.000, 0.035] | 0.045 | 0.935 | 0.005 | 0.020 | 0.750 |
| SAST board: Judge vote | 200 | 0.130 [0.067, 0.204] | 0.130 | 0.725 | 0.015 | 0.145 | 0.897 |
| SAST board + evidence override (ablation) | 200 | 0.145 [0.083, 0.217] | 0.245 | 0.595 | 0.015 | 0.160 | 0.906 |
| SAST board: vote score, dev-tuned threshold | 200 | 0.165 [0.104, 0.237] | 0.145 | 0.665 | 0.025 | 0.190 | 0.868 |
| SAST board + fusion (ablation, trained on dev) | 200 | 0.150 [0.083, 0.227] | 0.095 | 0.750 | 0.005 | 0.155 | 0.968 |
| LLM only, whole function, no SAST | 200 | 0.125 [0.070, 0.189] | 0.255 | 0.590 | 0.030 | 0.155 | 0.806 |
| LLM only, dev-tuned threshold | 200 | 0.125 [0.070, 0.189] | 0.255 | 0.590 | 0.030 | 0.155 | 0.806 |
| LLM only + same-file context, no SAST | 200 | 0.120 [0.066, 0.184] | 0.250 | 0.625 | 0.005 | 0.125 | 0.960 |
| LLM only + context, dev-tuned threshold | 200 | 0.130 [0.073, 0.195] | 0.230 | 0.635 | 0.005 | 0.135 | 0.963 |

**VD-S** (miss rate at the best threshold within a false-positive budget; lower is better)

| System | FNR @ FPR ≤ 0.5% | FNR @ FPR ≤ 5% |
|---|---|---|
| Static gate (Semgrep + Bandit + CodeQL) | 1.000 | 1.000 |
| SAST board: Judge vote | 1.000 | 1.000 |
| SAST board: vote score, dev-tuned threshold | 1.000 | 0.995 |
| SAST board + fusion (ablation, trained on dev) | 0.995 | 0.830 |
| LLM only, whole function, no SAST | 1.000 | 0.980 |
| LLM only, dev-tuned threshold | 1.000 | 0.980 |
| LLM only + same-file context, no SAST | 1.000 | 0.980 |
| LLM only + context, dev-tuned threshold | 1.000 | 0.980 |

### combined — 2004 functions, 1002 pairs

**Does it separate vulnerable from fixed code?** J = TPR − FPR, which on these pairs equals P-C − P-R (0 = no signal). Sign test: are correct pairs more common than reversed ones? Score AUC: share of pairs where the vulnerable version gets the higher score. p values are Holm-corrected across systems; CIs resample whole repositories.

| System | J [95% CI] | ΔJ vs SAST [95% CI] | Pair sign test p | Score AUC on pairs | Score sign test p | McNemar p vs SAST | LR+ | 5% / 1% prevalence: precision |
|---|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | +0.000 [0.000, 0.000] | [-0.103, -0.055] | 1.000 | — | — | 0.047 | 1.00 | 0.050 / 0.010 |
| Static gate (Semgrep + Bandit + CodeQL) | +0.078 [0.055, 0.103] | — | 1.2e-15 | 0.539 | 8e-16 | — | 1.37 | 0.067 / 0.014 |
| Semgrep alone | +0.045 [0.028, 0.065] | [-0.056, -0.012] | 1.1e-09 | — | — | 0.673 | 1.70 | 0.082 / 0.017 |
| Bandit alone | +0.056 [0.035, 0.079] | [-0.034, -0.011] | 2.1e-10 | — | — | 0.471 | 1.34 | 0.066 / 0.013 |
| AST sink scanner alone (enrichment, not part of the gate) | +0.003 [-0.011, 0.018] | [-0.102, -0.048] | 0.780 | — | — | 0.077 | 1.01 | 0.050 / 0.010 |
| CodeQL alone | +0.039 [0.024, 0.056] | [-0.062, -0.019] | 2.3e-10 | — | — | 0.514 | 2.03 | 0.096 / 0.020 |
| SAST board: Judge vote | +0.092 [0.067, 0.119] | [-0.009, 0.037] | 3.5e-16 | 0.558 | 2.4e-15 | 1.000 | 1.64 | 0.079 / 0.016 |
| SAST board + evidence override (ablation) | +0.089 [0.061, 0.117] | [-0.016, 0.038] | 1.5e-12 | — | — | 1.000 | 1.33 | 0.065 / 0.013 |
| SAST board: vote score, dev-tuned threshold | +0.072 [0.043, 0.102] | [-0.035, 0.026] | 2.3e-08 | 0.559 | 3.6e-10 | 1.000 | 1.41 | 0.069 / 0.014 |
| SAST board + fusion (ablation, trained on dev) | +0.090 [0.062, 0.121] | [-0.013, 0.041] | 1e-13 | 0.576 | 2.9e-14 | 1.000 | 2.12 | 0.101 / 0.021 |
| LLM only, whole function, no SAST | +0.063 [0.040, 0.088] | [-0.043, 0.013] | 4.3e-09 | 0.523 | 0.034 | 1.000 | 1.26 | 0.062 / 0.013 |
| LLM only, dev-tuned threshold | +0.064 [0.042, 0.089] | [-0.042, 0.014] | 3.6e-09 | 0.523 | 0.034 | 1.000 | 1.26 | 0.062 / 0.013 |
| LLM only + same-file context, no SAST | +0.072 [0.047, 0.097] | [-0.034, 0.021] | 4.8e-11 | 0.522 | 0.034 | 1.000 | 1.32 | 0.065 / 0.013 |
| LLM only + context, dev-tuned threshold | +0.077 [0.052, 0.103] | [-0.029, 0.025] | 5.9e-11 | 0.522 | 0.034 | 1.000 | 1.40 | 0.069 / 0.014 |

**End-to-end** (every function; SAST-board recall cannot exceed Semgrep + Bandit)

| System | Precision | Recall | FPR | Accuracy | MCC [95% CI] | ΔMCC vs SAST [95% CI] | F1 [95% CI] | McNemar p (accuracy, uncorrected) |
|---|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | 0.500 | 1.000 | 1.000 | 0.500 | 0.000 [0.000, 0.000] | [-0.118, -0.063] | 0.667 [0.667, 0.667] | 0.047 |
| Static gate (Semgrep + Bandit + CodeQL) | 0.579 | 0.286 | 0.209 | 0.539 | 0.090 [0.063, 0.118] | — | 0.383 [0.352, 0.414] | — |
| Semgrep alone | 0.630 | 0.109 | 0.064 | 0.522 | 0.080 [0.051, 0.112] | [-0.041, 0.020] | 0.185 [0.149, 0.224] | 0.075 |
| Bandit alone | 0.572 | 0.222 | 0.166 | 0.528 | 0.071 [0.045, 0.101] | [-0.034, -0.007] | 0.319 [0.285, 0.353] | 0.043 |
| AST sink scanner alone (enrichment, not part of the gate) | 0.501 | 0.522 | 0.519 | 0.501 | 0.003 [-0.011, 0.018] | [-0.118, -0.056] | 0.511 [0.491, 0.530] | 0.006 |
| CodeQL alone | 0.670 | 0.077 | 0.038 | 0.519 | 0.084 [0.054, 0.116] | [-0.039, 0.022] | 0.138 [0.104, 0.176] | 0.051 |
| SAST board: Judge vote | 0.621 | 0.235 | 0.144 | 0.546 | 0.117 [0.089, 0.151] | [-0.001, 0.056] | 0.342 [0.306, 0.377] | 0.360 |
| SAST board + evidence override (ablation) | 0.570 | 0.360 | 0.272 | 0.544 | 0.096 [0.067, 0.125] | [-0.025, 0.036] | 0.442 [0.411, 0.470] | 0.544 |
| SAST board: vote score, dev-tuned threshold | 0.585 | 0.248 | 0.177 | 0.536 | 0.088 [0.052, 0.124] | [-0.037, 0.035] | 0.349 [0.311, 0.386] | 0.794 |
| SAST board + fusion (ablation, trained on dev) | 0.680 | 0.170 | 0.080 | 0.545 | 0.136 [0.097, 0.177] | [0.012, 0.085] | 0.272 [0.227, 0.317] | 0.547 |
| LLM only, whole function, no SAST | 0.557 | 0.305 | 0.242 | 0.531 | 0.070 [0.045, 0.099] | [-0.052, 0.014] | 0.395 [0.361, 0.426] | 0.506 |
| LLM only, dev-tuned threshold | 0.558 | 0.306 | 0.242 | 0.532 | 0.072 [0.047, 0.101] | [-0.051, 0.014] | 0.396 [0.362, 0.427] | 0.537 |
| LLM only + same-file context, no SAST | 0.568 | 0.298 | 0.227 | 0.536 | 0.082 [0.054, 0.110] | [-0.042, 0.024] | 0.391 [0.354, 0.425] | 0.811 |
| LLM only + context, dev-tuned threshold | 0.584 | 0.268 | 0.191 | 0.538 | 0.091 [0.063, 0.121] | [-0.033, 0.034] | 0.367 [0.329, 0.402] | 1.000 |

**SAST board: Judge vote vs the LLM baselines** (paired, same functions). Δ = board − baseline; CIs resample whole repositories. McNemar counts functions, or whole pairs, that one system gets right and the other does not; p values are Holm-corrected across the baselines.

| Baseline | ΔMCC [95% CI] | ΔJ [95% CI] | Functions: only board right / only baseline right | McNemar p | Pairs: only board correct / only baseline correct | Pair McNemar p |
|---|---|---|---|---|---|---|
| LLM only, whole function, no SAST | [0.014, 0.079] | [0.002, 0.056] | 186 / 157 | 0.522 | 68 / 45 | 0.152 |
| LLM only, dev-tuned threshold | [0.014, 0.078] | [0.002, 0.054] | 186 / 158 | 0.522 | 68 / 46 | 0.152 |
| LLM only + same-file context, no SAST | [0.002, 0.071] | [-0.007, 0.048] | 170 / 150 | 0.576 | 69 / 52 | 0.291 |
| LLM only + context, dev-tuned threshold | [-0.008, 0.061] | [-0.013, 0.043] | 171 / 156 | 0.576 | 67 / 61 | 0.659 |

**Tokens per detection** (prompt + completion). The mean is over every function, so the SAST board costs nothing on functions static analysis did not flag. Tokens per true positive uses the dev-tuned threshold when that row exists.

| System | Functions sent to the LLM | Mean tokens / function | True positives | Tokens per true positive |
|---|---|---|---|---|
| Static Gate (no LLM) | 0 | 0.0 | 287 | 0 |
| Board (SAST ∪ Soft LLM Screen when enabled) | 729 | 2,564.7 | 249 | 20,641 |
| LLM only, whole function, no SAST | 2004 | 976.1 | 307 | 6,372 |
| LLM only + same-file context, no SAST | 2004 | 1,177.0 | 268 | 8,801 |


**On functions static analysis flagged** (496: 287 vulnerable, 209 fixed)

| System | Precision | Recall | FPR | MCC | F1 | FPs removed | TPs kept |
|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | 0.579 | 1.000 | 1.000 | 0.000 | 0.733 | 0.0% | 100.0% |
| Static gate (Semgrep + Bandit + CodeQL) | 0.579 | 1.000 | 1.000 | 0.000 | 0.733 | — | — |
| Semgrep alone | 0.630 | 0.380 | 0.306 | 0.076 | 0.474 | 69.4% | 38.0% |
| Bandit alone | 0.572 | 0.773 | 0.794 | -0.025 | 0.658 | 20.6% | 77.3% |
| AST sink scanner alone (enrichment, not part of the gate) | 0.590 | 0.822 | 0.785 | 0.047 | 0.687 | 21.5% | 82.2% |
| CodeQL alone | 0.670 | 0.268 | 0.182 | 0.101 | 0.383 | 81.8% | 26.8% |
| SAST board: Judge vote | 0.641 | 0.753 | 0.579 | 0.184 | 0.692 | 42.1% | 75.3% |
| SAST board + evidence override (ablation) | 0.604 | 0.902 | 0.813 | 0.129 | 0.724 | 18.7% | 90.2% |
| SAST board: vote score, dev-tuned threshold | 0.644 | 0.624 | 0.474 | 0.149 | 0.634 | 52.6% | 62.4% |
| SAST board + fusion (ablation, trained on dev) | 0.714 | 0.512 | 0.282 | 0.230 | 0.596 | 71.8% | 51.2% |
| LLM only, whole function, no SAST | 0.631 | 0.662 | 0.531 | 0.132 | 0.646 | 46.9% | 66.2% |
| LLM only, dev-tuned threshold | 0.631 | 0.662 | 0.531 | 0.132 | 0.646 | 46.9% | 66.2% |
| LLM only + same-file context, no SAST | 0.638 | 0.652 | 0.507 | 0.145 | 0.645 | 49.3% | 65.2% |
| LLM only + context, dev-tuned threshold | 0.677 | 0.599 | 0.392 | 0.204 | 0.636 | 60.8% | 59.9% |

**Pairwise** (vulnerable vs fixed version of the same function)

| System | Pairs | P-C correct [95% CI] | P-V both flagged | P-B both cleared | P-R reversed | Verdicts differ | Right way round when they differ |
|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | 1002 | 0.000 [0.000, 0.000] | 1.000 | 0.000 | 0.000 | 0.000 | — |
| Static gate (Semgrep + Bandit + CodeQL) | 1002 | 0.088 [0.067, 0.110] | 0.199 | 0.704 | 0.010 | 0.098 | 0.898 |
| Semgrep alone | 1002 | 0.050 [0.033, 0.069] | 0.059 | 0.886 | 0.005 | 0.055 | 0.909 |
| Bandit alone | 1002 | 0.066 [0.047, 0.087] | 0.156 | 0.768 | 0.010 | 0.076 | 0.868 |
| AST sink scanner alone (enrichment, not part of the gate) | 1002 | 0.027 [0.016, 0.039] | 0.495 | 0.454 | 0.024 | 0.051 | 0.529 |
| CodeQL alone | 1002 | 0.040 [0.025, 0.057] | 0.037 | 0.922 | 0.001 | 0.041 | 0.976 |
| SAST board: Judge vote | 1002 | 0.110 [0.088, 0.133] | 0.126 | 0.747 | 0.018 | 0.128 | 0.859 |
| SAST board + evidence override (ablation) | 1002 | 0.120 [0.096, 0.144] | 0.240 | 0.609 | 0.031 | 0.151 | 0.795 |
| SAST board: vote score, dev-tuned threshold | 1002 | 0.116 [0.094, 0.141] | 0.133 | 0.708 | 0.044 | 0.160 | 0.725 |
| SAST board + fusion (ablation, trained on dev) | 1002 | 0.116 [0.091, 0.145] | 0.054 | 0.804 | 0.026 | 0.142 | 0.817 |
| LLM only, whole function, no SAST | 1002 | 0.087 [0.067, 0.109] | 0.219 | 0.671 | 0.024 | 0.111 | 0.784 |
| LLM only, dev-tuned threshold | 1002 | 0.088 [0.068, 0.111] | 0.219 | 0.670 | 0.024 | 0.112 | 0.786 |
| LLM only + same-file context, no SAST | 1002 | 0.093 [0.071, 0.114] | 0.206 | 0.681 | 0.021 | 0.114 | 0.816 |
| LLM only + context, dev-tuned threshold | 1002 | 0.104 [0.084, 0.125] | 0.164 | 0.706 | 0.027 | 0.131 | 0.794 |

**VD-S** (miss rate at the best threshold within a false-positive budget; lower is better)

| System | FNR @ FPR ≤ 0.5% | FNR @ FPR ≤ 5% |
|---|---|---|
| Static gate (Semgrep + Bandit + CodeQL) | 1.000 | 1.000 |
| SAST board: Judge vote | 1.000 | 1.000 |
| SAST board: vote score, dev-tuned threshold | 1.000 | 0.989 |
| SAST board + fusion (ablation, trained on dev) | 0.998 | 0.885 |
| LLM only, whole function, no SAST | 1.000 | 0.985 |
| LLM only, dev-tuned threshold | 1.000 | 0.985 |
| LLM only + same-file context, no SAST | 1.000 | 0.986 |
| LLM only + context, dev-tuned threshold | 1.000 | 0.986 |

### CWE families (test)

SAST-reachable families have a code pattern Semgrep/Bandit can match; logic families do not.

| Family | Functions | Vulnerable flagged by SAST | sast MCC / R | semgrep MCC / R | bandit MCC / R | board MCC / R | board_calibrated MCC / R | fusion MCC / R | llm_only_calibrated MCC / R | llm_context_calibrated MCC / R |
|---|---|---|---|---|---|---|---|---|---|---|
| **logic_semantic** | 916 | 16.6% | 0.024 / 0.166 | 0.018 / 0.037 | 0.017 / 0.129 | 0.034 / 0.100 | -0.030 / 0.087 | -0.011 / 0.042 | 0.031 / 0.122 | 0.015 / 0.096 |
| **sast_reachable** | 1088 | 38.8% | 0.138 / 0.388 | 0.115 / 0.169 | 0.108 / 0.300 | 0.171 / 0.349 | 0.159 / 0.384 | 0.214 / 0.278 | 0.103 / 0.461 | 0.141 / 0.412 |
| injection | 600 | 44.7% | 0.148 / 0.447 | 0.124 / 0.200 | 0.132 / 0.383 | 0.175 / 0.403 | 0.167 / 0.437 | 0.218 / 0.333 | 0.087 / 0.507 | 0.140 / 0.460 |
| access_control (logic) | 306 | 17.6% | 0.026 / 0.176 | 0.018 / 0.039 | 0.019 / 0.137 | -0.034 / 0.085 | -0.061 / 0.098 | 0.000 / 0.065 | 0.020 / 0.131 | -0.011 / 0.105 |
| path_traversal | 190 | 24.2% | 0.105 / 0.242 | 0.074 / 0.063 | 0.078 / 0.158 | 0.196 / 0.210 | 0.222 / 0.295 | 0.203 / 0.147 | 0.195 / 0.390 | 0.203 / 0.305 |
| info_exposure (logic) | 168 | 20.2% | 0.062 / 0.202 | 0.000 / 0.059 | 0.038 / 0.119 | 0.086 / 0.107 | 0.026 / 0.059 | -0.030 / 0.036 | 0.067 / 0.095 | 0.064 / 0.048 |
| ssrf_redirect | 152 | 30.3% | 0.074 / 0.303 | 0.072 / 0.184 | -0.022 / 0.092 | 0.126 / 0.276 | 0.075 / 0.289 | 0.150 / 0.197 | 0.083 / 0.382 | 0.157 / 0.382 |
| other (logic) | 142 | 12.7% | 0.022 / 0.127 | 0.049 / 0.028 | 0.023 / 0.113 | 0.085 / 0.042 | -0.070 / 0.028 | -0.049 / 0.014 | 0.023 / 0.113 | 0.000 / 0.070 |
| input_validation (logic) | 140 | 11.4% | 0.023 / 0.114 | 0.000 / 0.043 | 0.051 / 0.100 | 0.095 / 0.129 | 0.021 / 0.143 | 0.049 / 0.029 | 0.079 / 0.186 | 0.020 / 0.157 |
| resource_dos (logic) | 106 | 7.5% | 0.000 / 0.075 | 0.000 / 0.000 | -0.044 / 0.038 | 0.031 / 0.113 | -0.071 / 0.057 | 0.000 / 0.038 | -0.044 / 0.038 | 0.134 / 0.075 |
| crypto_secrets | 82 | 21.9% | 0.061 / 0.220 | 0.000 / 0.000 | 0.000 / 0.146 | -0.065 / 0.146 | 0.000 / 0.146 | 0.082 / 0.122 | 0.000 / 0.171 | 0.033 / 0.171 |
| deserialization | 36 | 94.4% | 0.543 / 0.944 | 0.447 / 0.667 | 0.405 / 0.833 | 0.684 / 0.944 | 0.520 / 0.889 | 0.733 / 0.778 | 0.298 / 0.944 | 0.248 / 0.833 |
| memory_numeric (logic) | 28 | 57.1% | -0.073 / 0.571 | 0.000 / 0.000 | -0.073 / 0.571 | 0.000 / 0.286 | 0.000 / 0.143 | 0.000 / 0.000 | 0.000 / 0.000 | 0.000 / 0.000 |
| xml | 28 | 35.7% | 0.247 / 0.357 | 0.000 / 0.000 | 0.247 / 0.357 | 0.247 / 0.357 | 0.073 / 0.429 | 0.204 / 0.214 | 0.144 / 0.643 | 0.000 / 0.429 |
| unknown (logic) | 26 | 23.1% | 0.000 / 0.231 | 0.200 / 0.077 | 0.000 / 0.231 | 0.120 / 0.154 | 0.000 / 0.231 | -0.120 / 0.077 | 0.000 / 0.385 | -0.081 / 0.308 |

### Pipeline telemetry (test)

- flagged_functions: 496
- findings: 1492
- findings_per_flagged_function: 3.01
- by_tool: {'ast_sink': 642, 'bandit': 473, 'codeql': 139, 'semgrep': 238}
- cpg_success_rate: 1.0
- cpg_taint_found_rate: 0.6796
- cpg_unfiltered_taint_rate: 0.6334
- cpg_sanitized_taint_rate: 0.1052
- rag_context_rate: 1.0
- semgrep_failed_rate: 0.0
- bandit_failed_rate: 0.0
- **function_board**: functions 729, mean_valid_votes 0.98, unanimous_rate 0.9794, split_vote_rate 0.0, no_valid_vote_rate 0.0206, majority_not_vulnerable_rate 0.4787, evidence_grounded_rate 0.2003, evidence_reasons {'conceded': 414, 'no_span_match': 169, 'span_match': 146}, evidence_in_context_rate 0.011, guard_grounded_rate 0.0, override_flip_rate 0.3471, code_truncated_rate 0.0535, context_overflow_rate 0.048, attacker_parse_failed_rate 0.0, defender_parse_failed_rate 0.0, mean_seconds_per_function 55.1, gate_origins {'llm_screen': 233, 'sast': 496}
- **repo_context**: functions 2004, available_rate 0.999, cross_file_callers_rate 0.2525, entry_point_rate 0.1018, flagged_cross_file_callers_rate 0.2258, flagged_entry_point_rate 0.1673, mean_context_chars 639.3
- **llm_baselines**: llm_only_parse_failed_rate 0.001, llm_only_vulnerable_rate 0.274, llm_context_parse_failed_rate 0.0, llm_context_vulnerable_rate 0.2625

## Test, clean subset (single-function fixes)

### clean — 676 functions, 338 pairs

**Does it separate vulnerable from fixed code?** J = TPR − FPR, which on these pairs equals P-C − P-R (0 = no signal). Sign test: are correct pairs more common than reversed ones? Score AUC: share of pairs where the vulnerable version gets the higher score. p values are Holm-corrected across systems; CIs resample whole repositories.

| System | J [95% CI] | ΔJ vs SAST [95% CI] | Pair sign test p | Score AUC on pairs | Score sign test p | McNemar p vs SAST | LR+ | 5% / 1% prevalence: precision |
|---|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | +0.000 [0.000, 0.000] | [-0.107, -0.038] | 1.000 | — | — | 0.297 | 1.00 | 0.050 / 0.010 |
| Static gate (Semgrep + Bandit + CodeQL) | +0.071 [0.038, 0.107] | — | 0.00058 | 0.535 | 0.00058 | — | 1.29 | 0.064 / 0.013 |
| Semgrep alone | +0.062 [0.038, 0.091] | [-0.044, 0.024] | 5.1e-05 | — | — | 1.000 | 2.00 | 0.095 / 0.020 |
| Bandit alone | +0.059 [0.029, 0.093] | [-0.027, 0.000] | 0.002 | — | — | 1.000 | 1.31 | 0.064 / 0.013 |
| AST sink scanner alone (enrichment, not part of the gate) | +0.003 [-0.021, 0.029] | [-0.110, -0.026] | 1.000 | — | — | 1.000 | 1.01 | 0.050 / 0.010 |
| CodeQL alone | +0.027 [0.009, 0.047] | [-0.074, -0.015] | 0.023 | — | — | 1.000 | 1.69 | 0.082 / 0.017 |
| SAST board: Judge vote | +0.098 [0.062, 0.136] | [-0.006, 0.062] | 3.2e-06 | 0.561 | 3.6e-06 | 1.000 | 1.72 | 0.083 / 0.017 |
| SAST board + evidence override (ablation) | +0.086 [0.046, 0.126] | [-0.025, 0.051] | 0.0002 | — | — | 1.000 | 1.32 | 0.065 / 0.013 |
| SAST board: vote score, dev-tuned threshold | +0.077 [0.037, 0.119] | [-0.037, 0.048] | 0.002 | 0.564 | 0.00052 | 1.000 | 1.51 | 0.074 / 0.015 |
| SAST board + fusion (ablation, trained on dev) | +0.095 [0.059, 0.141] | [-0.018, 0.068] | 1.8e-05 | 0.580 | 2.5e-05 | 1.000 | 2.33 | 0.109 / 0.023 |
| LLM only, whole function, no SAST | +0.068 [0.038, 0.101] | [-0.042, 0.039] | 0.0004 | 0.537 | 0.080 | 1.000 | 1.28 | 0.063 / 0.013 |
| LLM only, dev-tuned threshold | +0.071 [0.039, 0.104] | [-0.041, 0.045] | 0.00027 | 0.537 | 0.080 | 1.000 | 1.30 | 0.064 / 0.013 |
| LLM only + same-file context, no SAST | +0.089 [0.055, 0.125] | [-0.024, 0.061] | 7.2e-06 | 0.527 | 0.196 | 1.000 | 1.45 | 0.071 / 0.015 |
| LLM only + context, dev-tuned threshold | +0.092 [0.056, 0.132] | [-0.023, 0.067] | 8.6e-06 | 0.527 | 0.196 | 1.000 | 1.53 | 0.075 / 0.015 |

**End-to-end** (every function; SAST-board recall cannot exceed Semgrep + Bandit)

| System | Precision | Recall | FPR | Accuracy | MCC [95% CI] | ΔMCC vs SAST [95% CI] | F1 [95% CI] | McNemar p (accuracy, uncorrected) |
|---|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | 0.500 | 1.000 | 1.000 | 0.500 | 0.000 [0.000, 0.000] | [-0.120, -0.043] | 0.667 [0.667, 0.667] | 0.297 |
| Static gate (Semgrep + Bandit + CodeQL) | 0.563 | 0.317 | 0.246 | 0.535 | 0.079 [0.043, 0.120] | — | 0.405 [0.362, 0.446] | — |
| Semgrep alone | 0.667 | 0.124 | 0.062 | 0.531 | 0.107 [0.069, 0.153] | [-0.018, 0.071] | 0.209 [0.162, 0.258] | 0.859 |
| Bandit alone | 0.567 | 0.252 | 0.192 | 0.530 | 0.071 [0.035, 0.111] | [-0.025, 0.007] | 0.348 [0.299, 0.390] | 0.636 |
| AST sink scanner alone (enrichment, not part of the gate) | 0.501 | 0.530 | 0.527 | 0.501 | 0.003 [-0.021, 0.029] | [-0.120, -0.031] | 0.515 [0.483, 0.545] | 0.156 |
| CodeQL alone | 0.629 | 0.065 | 0.038 | 0.513 | 0.060 [0.021, 0.100] | [-0.058, 0.021] | 0.118 [0.076, 0.162] | 0.261 |
| SAST board: Judge vote | 0.632 | 0.234 | 0.136 | 0.549 | 0.126 [0.080, 0.174] | [0.008, 0.090] | 0.341 [0.288, 0.400] | 0.380 |
| SAST board + evidence override (ablation) | 0.568 | 0.358 | 0.272 | 0.543 | 0.092 [0.050, 0.137] | [-0.029, 0.051] | 0.439 [0.390, 0.485] | 0.675 |
| SAST board: vote score, dev-tuned threshold | 0.602 | 0.228 | 0.151 | 0.538 | 0.098 [0.047, 0.151] | [-0.034, 0.070] | 0.331 [0.279, 0.382] | 0.932 |
| SAST board + fusion (ablation, trained on dev) | 0.700 | 0.166 | 0.071 | 0.547 | 0.146 [0.092, 0.210] | [0.011, 0.128] | 0.268 [0.208, 0.330] | 0.543 |
| LLM only, whole function, no SAST | 0.562 | 0.308 | 0.240 | 0.534 | 0.076 [0.042, 0.112] | [-0.048, 0.043] | 0.398 [0.350, 0.442] | 1.000 |
| LLM only, dev-tuned threshold | 0.565 | 0.311 | 0.240 | 0.535 | 0.080 [0.043, 0.117] | [-0.045, 0.049] | 0.401 [0.353, 0.447] | 1.000 |
| LLM only + same-file context, no SAST | 0.593 | 0.284 | 0.195 | 0.544 | 0.104 [0.065, 0.144] | [-0.024, 0.075] | 0.384 [0.335, 0.434] | 0.698 |
| LLM only + context, dev-tuned threshold | 0.605 | 0.263 | 0.172 | 0.546 | 0.111 [0.069, 0.157] | [-0.022, 0.085] | 0.367 [0.315, 0.419] | 0.650 |

**SAST board: Judge vote vs the LLM baselines** (paired, same functions). Δ = board − baseline; CIs resample whole repositories. McNemar counts functions, or whole pairs, that one system gets right and the other does not; p values are Holm-corrected across the baselines.

| Baseline | ΔMCC [95% CI] | ΔJ [95% CI] | Functions: only board right / only baseline right | McNemar p | Pairs: only board correct / only baseline correct | Pair McNemar p |
|---|---|---|---|---|---|---|
| LLM only, whole function, no SAST | [0.003, 0.098] | [-0.006, 0.071] | 62 / 52 | 1.000 | 23 / 13 | 0.530 |
| LLM only, dev-tuned threshold | [0.000, 0.096] | [-0.011, 0.068] | 62 / 53 | 1.000 | 23 / 14 | 0.563 |
| LLM only + same-file context, no SAST | [-0.030, 0.074] | [-0.034, 0.050] | 59 / 56 | 1.000 | 24 / 20 | 1.000 |
| LLM only + context, dev-tuned threshold | [-0.041, 0.074] | [-0.036, 0.052] | 59 / 57 | 1.000 | 25 / 23 | 1.000 |

**Tokens per detection** (prompt + completion). The mean is over every function, so the SAST board costs nothing on functions static analysis did not flag. Tokens per true positive uses the dev-tuned threshold when that row exists.

| System | Functions sent to the LLM | Mean tokens / function | True positives | Tokens per true positive |
|---|---|---|---|---|
| Static Gate (no LLM) | 0 | 0.0 | 107 | 0 |
| Board (SAST ∪ Soft LLM Screen when enabled) | 259 | 2,684.7 | 77 | 23,570 |
| LLM only, whole function, no SAST | 676 | 1,009.0 | 105 | 6,496 |
| LLM only + same-file context, no SAST | 676 | 1,195.9 | 89 | 9,083 |


**On functions static analysis flagged** (190: 107 vulnerable, 83 fixed)

| System | Precision | Recall | FPR | MCC | F1 | FPs removed | TPs kept |
|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | 0.563 | 1.000 | 1.000 | 0.000 | 0.721 | 0.0% | 100.0% |
| Static gate (Semgrep + Bandit + CodeQL) | 0.563 | 1.000 | 1.000 | 0.000 | 0.721 | — | — |
| Semgrep alone | 0.667 | 0.393 | 0.253 | 0.147 | 0.494 | 74.7% | 39.2% |
| Bandit alone | 0.567 | 0.794 | 0.783 | 0.014 | 0.661 | 21.7% | 79.4% |
| AST sink scanner alone (enrichment, not part of the gate) | 0.575 | 0.822 | 0.783 | 0.049 | 0.677 | 21.7% | 82.2% |
| CodeQL alone | 0.629 | 0.206 | 0.157 | 0.063 | 0.310 | 84.3% | 20.6% |
| SAST board: Judge vote | 0.638 | 0.692 | 0.506 | 0.189 | 0.664 | 49.4% | 69.2% |
| SAST board + evidence override (ablation) | 0.590 | 0.860 | 0.771 | 0.115 | 0.700 | 22.9% | 86.0% |
| SAST board: vote score, dev-tuned threshold | 0.637 | 0.542 | 0.398 | 0.143 | 0.586 | 60.2% | 54.2% |
| SAST board + fusion (ablation, trained on dev) | 0.739 | 0.477 | 0.217 | 0.268 | 0.580 | 78.3% | 47.7% |
| LLM only, whole function, no SAST | 0.641 | 0.635 | 0.458 | 0.177 | 0.638 | 54.2% | 63.5% |
| LLM only, dev-tuned threshold | 0.641 | 0.635 | 0.458 | 0.177 | 0.638 | 54.2% | 63.5% |
| LLM only + same-file context, no SAST | 0.677 | 0.589 | 0.361 | 0.226 | 0.630 | 63.9% | 58.9% |
| LLM only + context, dev-tuned threshold | 0.728 | 0.551 | 0.265 | 0.287 | 0.628 | 73.5% | 55.1% |

**Pairwise** (vulnerable vs fixed version of the same function)

| System | Pairs | P-C correct [95% CI] | P-V both flagged | P-B both cleared | P-R reversed | Verdicts differ | Right way round when they differ |
|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | 338 | 0.000 [0.000, 0.000] | 1.000 | 0.000 | 0.000 | 0.000 | — |
| Static gate (Semgrep + Bandit + CodeQL) | 338 | 0.092 [0.064, 0.126] | 0.225 | 0.663 | 0.021 | 0.112 | 0.816 |
| Semgrep alone | 338 | 0.065 [0.042, 0.094] | 0.059 | 0.873 | 0.003 | 0.068 | 0.957 |
| Bandit alone | 338 | 0.077 [0.051, 0.107] | 0.175 | 0.731 | 0.018 | 0.095 | 0.812 |
| AST sink scanner alone (enrichment, not part of the gate) | 338 | 0.033 [0.015, 0.052] | 0.497 | 0.441 | 0.030 | 0.062 | 0.524 |
| CodeQL alone | 338 | 0.030 [0.012, 0.050] | 0.035 | 0.932 | 0.003 | 0.033 | 0.909 |
| SAST board: Judge vote | 338 | 0.112 [0.079, 0.149] | 0.121 | 0.751 | 0.015 | 0.127 | 0.884 |
| SAST board + evidence override (ablation) | 338 | 0.112 [0.080, 0.147] | 0.246 | 0.615 | 0.027 | 0.139 | 0.808 |
| SAST board: vote score, dev-tuned threshold | 338 | 0.115 [0.084, 0.151] | 0.112 | 0.734 | 0.038 | 0.154 | 0.750 |
| SAST board + fusion (ablation, trained on dev) | 338 | 0.115 [0.081, 0.157] | 0.050 | 0.814 | 0.021 | 0.136 | 0.848 |
| LLM only, whole function, no SAST | 338 | 0.083 [0.056, 0.116] | 0.225 | 0.677 | 0.015 | 0.098 | 0.849 |
| LLM only, dev-tuned threshold | 338 | 0.086 [0.058, 0.119] | 0.225 | 0.675 | 0.015 | 0.101 | 0.853 |
| LLM only + same-file context, no SAST | 338 | 0.101 [0.069, 0.134] | 0.183 | 0.704 | 0.012 | 0.112 | 0.895 |
| LLM only + context, dev-tuned threshold | 338 | 0.106 [0.073, 0.143] | 0.157 | 0.722 | 0.015 | 0.121 | 0.878 |

**VD-S** (miss rate at the best threshold within a false-positive budget; lower is better)

| System | FNR @ FPR ≤ 0.5% | FNR @ FPR ≤ 5% |
|---|---|---|
| Static gate (Semgrep + Bandit + CodeQL) | 1.000 | 1.000 |
| SAST board: Judge vote | 1.000 | 1.000 |
| SAST board: vote score, dev-tuned threshold | 1.000 | 0.991 |
| SAST board + fusion (ablation, trained on dev) | 0.994 | 0.890 |
| LLM only, whole function, no SAST | 1.000 | 0.991 |
| LLM only, dev-tuned threshold | 1.000 | 0.991 |
| LLM only + same-file context, no SAST | 1.000 | 0.991 |
| LLM only + context, dev-tuned threshold | 1.000 | 0.991 |

## Test, split by ReposVul's own static check

ReposVul's strict label requires Semgrep or RATS to flag the pre-fix file at the changed lines. SAST is favoured by construction where that check matched; the other stratum shows how each system does on fixes that pattern rules did not see.

### ReposVul static check matched — 158 functions, 79 pairs

**Does it separate vulnerable from fixed code?** J = TPR − FPR, which on these pairs equals P-C − P-R (0 = no signal). Sign test: are correct pairs more common than reversed ones? Score AUC: share of pairs where the vulnerable version gets the higher score. p values are Holm-corrected across systems; CIs resample whole repositories.

| System | J [95% CI] | ΔJ vs SAST [95% CI] | Pair sign test p | Score AUC on pairs | Score sign test p | McNemar p vs SAST | LR+ | 5% / 1% prevalence: precision |
|---|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | +0.000 [0.000, 0.000] | [-0.411, -0.182] | 1.000 | — | — | 0.009 | 1.00 | 0.050 / 0.010 |
| Static gate (Semgrep + Bandit + CodeQL) | +0.291 [0.182, 0.411] | — | 2.6e-06 | 0.646 | 1.7e-06 | — | 1.72 | 0.083 / 0.017 |
| Semgrep alone | +0.317 [0.193, 0.460] | [-0.070, 0.127] | 7.2e-07 | — | — | 1.000 | 2.47 | 0.115 / 0.024 |
| Bandit alone | +0.240 [0.129, 0.366] | [-0.106, -0.011] | 3.4e-05 | — | — | 1.000 | 1.76 | 0.085 / 0.018 |
| AST sink scanner alone (enrichment, not part of the gate) | +0.038 [-0.038, 0.122] | [-0.390, -0.110] | 0.453 | — | — | 0.182 | 1.05 | 0.052 / 0.011 |
| CodeQL alone | +0.139 [0.055, 0.232] | [-0.291, -0.028] | 0.004 | — | — | 1.000 | 3.20 | 0.144 / 0.031 |
| SAST board: Judge vote | +0.329 [0.221, 0.444] | [-0.060, 0.149] | 3.9e-07 | 0.696 | 6.3e-08 | 1.000 | 2.04 | 0.097 / 0.020 |
| SAST board + evidence override (ablation) | +0.253 [0.128, 0.368] | [-0.153, 0.070] | 8.8e-05 | — | — | 1.000 | 1.51 | 0.074 / 0.015 |
| SAST board: vote score, dev-tuned threshold | +0.279 [0.135, 0.413] | [-0.136, 0.125] | 0.00042 | 0.728 | 2.4e-06 | 1.000 | 1.81 | 0.087 / 0.018 |
| SAST board + fusion (ablation, trained on dev) | +0.317 [0.200, 0.434] | [-0.098, 0.145] | 4.2e-06 | 0.715 | 2.7e-05 | 1.000 | 2.92 | 0.133 / 0.029 |
| LLM only, whole function, no SAST | +0.165 [0.064, 0.274] | [-0.263, 0.000] | 0.004 | 0.601 | 0.010 | 1.000 | 1.33 | 0.066 / 0.013 |
| LLM only, dev-tuned threshold | +0.165 [0.064, 0.274] | [-0.263, 0.000] | 0.004 | 0.601 | 0.010 | 1.000 | 1.33 | 0.066 / 0.013 |
| LLM only + same-file context, no SAST | +0.177 [0.077, 0.289] | [-0.259, 0.027] | 0.003 | 0.627 | 0.003 | 1.000 | 1.41 | 0.069 / 0.014 |
| LLM only + context, dev-tuned threshold | +0.215 [0.111, 0.329] | [-0.205, 0.053] | 0.00046 | 0.627 | 0.003 | 1.000 | 1.71 | 0.083 / 0.017 |

### ReposVul static check did not match — 646 functions, 323 pairs

**Does it separate vulnerable from fixed code?** J = TPR − FPR, which on these pairs equals P-C − P-R (0 = no signal). Sign test: are correct pairs more common than reversed ones? Score AUC: share of pairs where the vulnerable version gets the higher score. p values are Holm-corrected across systems; CIs resample whole repositories.

| System | J [95% CI] | ΔJ vs SAST [95% CI] | Pair sign test p | Score AUC on pairs | Score sign test p | McNemar p vs SAST | LR+ | 5% / 1% prevalence: precision |
|---|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | +0.000 [0.000, 0.000] | [-0.074, -0.010] | 1.000 | — | — | 0.598 | 1.00 | 0.050 / 0.010 |
| Static gate (Semgrep + Bandit + CodeQL) | +0.040 [0.010, 0.074] | — | 0.072 | 0.520 | 0.058 | — | 1.23 | 0.061 / 0.012 |
| Semgrep alone | -0.003 [-0.011, 0.000] | [-0.079, -0.011] | 1.000 | — | — | 1.000 | 0.90 | 0.045 / 0.009 |
| Bandit alone | +0.022 [0.000, 0.050] | [-0.039, -0.000] | 0.474 | — | — | 1.000 | 1.18 | 0.058 / 0.012 |
| AST sink scanner alone (enrichment, not part of the gate) | +0.006 [-0.016, 0.028] | [-0.073, 0.003] | 1.000 | — | — | 1.000 | 1.01 | 0.051 / 0.010 |
| CodeQL alone | +0.031 [0.012, 0.052] | [-0.037, 0.016] | 0.023 | — | — | 1.000 | 1.67 | 0.081 / 0.017 |
| SAST board: Judge vote | +0.062 [0.026, 0.101] | [-0.011, 0.057] | 0.004 | 0.526 | 0.180 | 1.000 | 1.54 | 0.075 / 0.015 |
| SAST board + evidence override (ablation) | +0.062 [0.013, 0.109] | [-0.031, 0.072] | 0.040 | — | — | 1.000 | 1.26 | 0.062 / 0.013 |
| SAST board: vote score, dev-tuned threshold | +0.022 [-0.019, 0.062] | [-0.065, 0.026] | 1.000 | 0.522 | 0.827 | 1.000 | 1.14 | 0.057 / 0.011 |
| SAST board + fusion (ablation, trained on dev) | +0.037 [0.000, 0.076] | [-0.046, 0.039] | 0.451 | 0.539 | 0.156 | 1.000 | 1.67 | 0.081 / 0.017 |
| LLM only, whole function, no SAST | +0.031 [-0.007, 0.067] | [-0.056, 0.033] | 0.453 | 0.494 | 1.000 | 1.000 | 1.16 | 0.058 / 0.012 |
| LLM only, dev-tuned threshold | +0.034 [-0.003, 0.072] | [-0.053, 0.037] | 0.451 | 0.494 | 1.000 | 1.000 | 1.18 | 0.058 / 0.012 |
| LLM only + same-file context, no SAST | +0.034 [-0.006, 0.074] | [-0.053, 0.039] | 0.453 | 0.484 | 1.000 | 1.000 | 1.17 | 0.058 / 0.012 |
| LLM only + context, dev-tuned threshold | +0.040 [-0.003, 0.081] | [-0.048, 0.044] | 0.451 | 0.484 | 1.000 | 1.000 | 1.23 | 0.061 / 0.012 |

## Test, split by what the repository shows about callers

Pairs are grouped by the vulnerable version: callers of the function found in other files, a web-framework entry point with no such callers, or neither. This shows where cross-file context can matter.

### Callers found in other files — 504 functions, 252 pairs

**Does it separate vulnerable from fixed code?** J = TPR − FPR, which on these pairs equals P-C − P-R (0 = no signal). Sign test: are correct pairs more common than reversed ones? Score AUC: share of pairs where the vulnerable version gets the higher score. p values are Holm-corrected across systems; CIs resample whole repositories.

| System | J [95% CI] | ΔJ vs SAST [95% CI] | Pair sign test p | Score AUC on pairs | Score sign test p | McNemar p vs SAST | LR+ | 5% / 1% prevalence: precision |
|---|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | +0.000 [0.000, 0.000] | [-0.154, -0.059] | 1.000 | — | — | 0.207 | 1.00 | 0.050 / 0.010 |
| Static gate (Semgrep + Bandit + CodeQL) | +0.103 [0.059, 0.154] | — | 8.7e-06 | 0.552 | 6.9e-06 | — | 1.60 | 0.078 / 0.016 |
| Semgrep alone | +0.056 [0.023, 0.093] | [-0.099, -0.000] | 0.00098 | — | — | 1.000 | 2.56 | 0.119 / 0.025 |
| Bandit alone | +0.095 [0.051, 0.144] | [-0.020, 0.000] | 2.7e-05 | — | — | 1.000 | 1.69 | 0.082 / 0.017 |
| AST sink scanner alone (enrichment, not part of the gate) | +0.008 [-0.012, 0.028] | [-0.150, -0.047] | 0.688 | — | — | 1.000 | 1.01 | 0.051 / 0.010 |
| CodeQL alone | +0.024 [0.008, 0.044] | [-0.129, -0.037] | 0.063 | — | — | 0.535 | 1.75 | 0.084 / 0.017 |
| SAST board: Judge vote | +0.119 [0.067, 0.173] | [-0.029, 0.066] | 6.6e-06 | 0.568 | 0.0001 | 1.000 | 2.03 | 0.097 / 0.020 |
| SAST board + evidence override (ablation) | +0.143 [0.083, 0.205] | [-0.018, 0.097] | 2.5e-06 | — | — | 1.000 | 1.59 | 0.077 / 0.016 |
| SAST board: vote score, dev-tuned threshold | +0.103 [0.036, 0.168] | [-0.065, 0.064] | 0.002 | 0.566 | 0.004 | 1.000 | 1.60 | 0.078 / 0.016 |
| SAST board + fusion (ablation, trained on dev) | +0.123 [0.070, 0.178] | [-0.029, 0.074] | 1.6e-06 | 0.589 | 9.2e-05 | 1.000 | 3.07 | 0.139 / 0.030 |
| LLM only, whole function, no SAST | +0.071 [0.021, 0.124] | [-0.093, 0.028] | 0.020 | 0.544 | 0.098 | 1.000 | 1.29 | 0.064 / 0.013 |
| LLM only, dev-tuned threshold | +0.075 [0.023, 0.130] | [-0.091, 0.033] | 0.020 | 0.544 | 0.098 | 1.000 | 1.31 | 0.064 / 0.013 |
| LLM only + same-file context, no SAST | +0.068 [0.021, 0.121] | [-0.096, 0.022] | 0.020 | 0.518 | 0.793 | 1.000 | 1.28 | 0.063 / 0.013 |
| LLM only + context, dev-tuned threshold | +0.071 [0.020, 0.127] | [-0.086, 0.027] | 0.020 | 0.518 | 0.793 | 1.000 | 1.34 | 0.066 / 0.013 |

### Framework entry point, no cross-file callers — 182 functions, 91 pairs

**Does it separate vulnerable from fixed code?** J = TPR − FPR, which on these pairs equals P-C − P-R (0 = no signal). Sign test: are correct pairs more common than reversed ones? Score AUC: share of pairs where the vulnerable version gets the higher score. p values are Holm-corrected across systems; CIs resample whole repositories.

| System | J [95% CI] | ΔJ vs SAST [95% CI] | Pair sign test p | Score AUC on pairs | Score sign test p | McNemar p vs SAST | LR+ | 5% / 1% prevalence: precision |
|---|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | +0.000 [0.000, 0.000] | [-0.259, -0.075] | 1.000 | — | — | 0.188 | 1.00 | 0.050 / 0.010 |
| Static gate (Semgrep + Bandit + CodeQL) | +0.165 [0.075, 0.259] | — | 0.003 | 0.582 | 0.002 | — | 1.56 | 0.076 / 0.015 |
| Semgrep alone | +0.044 [0.000, 0.104] | [-0.202, -0.044] | 0.656 | — | — | 0.989 | 1.29 | 0.063 / 0.013 |
| Bandit alone | +0.000 [-0.044, 0.044] | [-0.253, -0.089] | 1.000 | — | — | 0.641 | 1.00 | 0.050 / 0.010 |
| AST sink scanner alone (enrichment, not part of the gate) | -0.011 [-0.072, 0.045] | [-0.287, -0.072] | 1.000 | — | — | 0.886 | 0.98 | 0.049 / 0.010 |
| CodeQL alone | +0.165 [0.083, 0.258] | [-0.058, 0.069] | 0.00079 | — | — | 1.000 | 1.83 | 0.088 / 0.018 |
| SAST board: Judge vote | +0.165 [0.062, 0.265] | [-0.099, 0.124] | 0.003 | 0.621 | 7.4e-05 | 1.000 | 1.94 | 0.092 / 0.019 |
| SAST board + evidence override (ablation) | +0.154 [0.036, 0.276] | [-0.140, 0.127] | 0.017 | — | — | 1.000 | 1.45 | 0.071 / 0.015 |
| SAST board: vote score, dev-tuned threshold | +0.154 [0.038, 0.276] | [-0.157, 0.128] | 0.016 | 0.599 | 0.032 | 1.000 | 1.64 | 0.079 / 0.016 |
| SAST board + fusion (ablation, trained on dev) | +0.154 [0.063, 0.247] | [-0.120, 0.102] | 0.016 | 0.670 | 7.4e-05 | 1.000 | 2.40 | 0.112 / 0.024 |
| LLM only, whole function, no SAST | +0.132 [0.055, 0.235] | [-0.146, 0.097] | 0.005 | 0.549 | 0.326 | 1.000 | 1.41 | 0.069 / 0.014 |
| LLM only, dev-tuned threshold | +0.132 [0.055, 0.235] | [-0.146, 0.097] | 0.005 | 0.549 | 0.326 | 1.000 | 1.41 | 0.069 / 0.014 |
| LLM only + same-file context, no SAST | +0.132 [0.044, 0.242] | [-0.151, 0.088] | 0.015 | 0.571 | 0.164 | 1.000 | 1.48 | 0.072 / 0.015 |
| LLM only + context, dev-tuned threshold | +0.143 [0.053, 0.253] | [-0.144, 0.098] | 0.016 | 0.571 | 0.164 | 1.000 | 1.65 | 0.080 / 0.016 |

### Neither — 1318 functions, 659 pairs

**Does it separate vulnerable from fixed code?** J = TPR − FPR, which on these pairs equals P-C − P-R (0 = no signal). Sign test: are correct pairs more common than reversed ones? Score AUC: share of pairs where the vulnerable version gets the higher score. p values are Holm-corrected across systems; CIs resample whole repositories.

| System | J [95% CI] | ΔJ vs SAST [95% CI] | Pair sign test p | Score AUC on pairs | Score sign test p | McNemar p vs SAST | LR+ | 5% / 1% prevalence: precision |
|---|---|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | +0.000 [0.000, 0.000] | [-0.082, -0.032] | 1.000 | — | — | 0.256 | 1.00 | 0.050 / 0.010 |
| Static gate (Semgrep + Bandit + CodeQL) | +0.056 [0.032, 0.082] | — | 1.3e-06 | 0.528 | 8.5e-07 | — | 1.27 | 0.062 / 0.013 |
| Semgrep alone | +0.041 [0.020, 0.063] | [-0.040, 0.007] | 2.4e-05 | — | — | 1.000 | 1.66 | 0.080 / 0.017 |
| Bandit alone | +0.049 [0.024, 0.075] | [-0.016, 0.000] | 8.5e-06 | — | — | 1.000 | 1.26 | 0.062 / 0.013 |
| AST sink scanner alone (enrichment, not part of the gate) | +0.003 [-0.015, 0.023] | [-0.085, -0.025] | 0.871 | — | — | 1.000 | 1.01 | 0.050 / 0.010 |
| CodeQL alone | +0.027 [0.013, 0.044] | [-0.057, -0.003] | 0.00014 | — | — | 1.000 | 2.50 | 0.116 / 0.025 |
| SAST board: Judge vote | +0.071 [0.041, 0.102] | [-0.009, 0.040] | 3e-07 | 0.545 | 4e-07 | 1.000 | 1.47 | 0.072 / 0.015 |
| SAST board + evidence override (ablation) | +0.059 [0.029, 0.090] | [-0.028, 0.033] | 7.8e-05 | — | — | 1.000 | 1.22 | 0.060 / 0.012 |
| SAST board: vote score, dev-tuned threshold | +0.049 [0.016, 0.083] | [-0.042, 0.026] | 0.002 | 0.552 | 9.8e-06 | 1.000 | 1.29 | 0.063 / 0.013 |
| SAST board + fusion (ablation, trained on dev) | +0.068 [0.038, 0.102] | [-0.019, 0.047] | 8.5e-06 | 0.558 | 3.1e-06 | 1.000 | 1.82 | 0.087 / 0.018 |
| LLM only, whole function, no SAST | +0.050 [0.024, 0.079] | [-0.036, 0.024] | 0.00014 | 0.512 | 0.543 | 1.000 | 1.22 | 0.060 / 0.012 |
| LLM only, dev-tuned threshold | +0.050 [0.024, 0.079] | [-0.036, 0.024] | 0.00014 | 0.512 | 0.543 | 1.000 | 1.22 | 0.060 / 0.012 |
| LLM only + same-file context, no SAST | +0.065 [0.038, 0.096] | [-0.020, 0.038] | 1.2e-06 | 0.517 | 0.510 | 1.000 | 1.30 | 0.064 / 0.013 |
| LLM only + context, dev-tuned threshold | +0.070 [0.043, 0.100] | [-0.018, 0.045] | 1.5e-06 | 0.517 | 0.510 | 1.000 | 1.39 | 0.068 / 0.014 |

## Dev split (used for calibration; not a held-out result)

| System | Precision | Recall | FPR | Accuracy | MCC | F1 |
|---|---|---|---|---|---|---|
| Flag every function (trivial reference) | 0.500 | 1.000 | 1.000 | 0.500 | 0.000 | 0.667 |
| Static gate (Semgrep + Bandit + CodeQL) | 0.598 | 0.195 | 0.132 | 0.532 | 0.086 | 0.294 |
| Semgrep alone | 0.611 | 0.088 | 0.056 | 0.516 | 0.062 | 0.153 |
| Bandit alone | 0.621 | 0.163 | 0.100 | 0.532 | 0.094 | 0.259 |
| AST sink scanner alone (enrichment, not part of the gate) | 0.485 | 0.530 | 0.562 | 0.484 | -0.032 | 0.507 |
| CodeQL alone | 0.556 | 0.040 | 0.032 | 0.504 | 0.021 | 0.074 |
| SAST board: Judge vote | 0.712 | 0.167 | 0.068 | 0.550 | 0.155 | 0.271 |
| SAST board + evidence override (ablation) | 0.661 | 0.295 | 0.151 | 0.572 | 0.172 | 0.408 |
| SAST board: vote score, dev-tuned threshold | 0.692 | 0.215 | 0.096 | 0.560 | 0.165 | 0.328 |
| SAST board + fusion (ablation, trained on dev) | 0.850 | 0.136 | 0.024 | 0.556 | 0.206 | 0.234 |
| LLM only, whole function, no SAST | 0.648 | 0.279 | 0.151 | 0.564 | 0.155 | 0.390 |
| LLM only, dev-tuned threshold | 0.651 | 0.283 | 0.151 | 0.566 | 0.159 | 0.394 |
| LLM only + same-file context, no SAST | 0.625 | 0.239 | 0.143 | 0.548 | 0.122 | 0.346 |
| LLM only + context, dev-tuned threshold | 0.635 | 0.215 | 0.123 | 0.546 | 0.122 | 0.321 |

## Caveats

- Labels follow the fix-commit convention (CVEfixes, PrimeVul): a function changed by a security-fix commit is vulnerable before the fix and fixed after it. Tangled commits (> REALWORLD_MAX_FUNCS_PER_COMMIT functions) are excluded; the clean subset further keeps only commits that changed a single function.
- The static gate is Semgrep, Bandit and CodeQL (v11 onward; earlier runs also counted the AST sink scanner). A function reaches the Board when the gate flags it or the Soft LLM Screen does; the AST scanner, Joern and RAG then enrich the findings for both. The sast_flagged view isolates what the board adds on the functions the static gate flagged.
- The LLM-only rows ask the same model once, with no static findings: the function alone, and the function plus the context the board sees. They are comparison baselines, not part of the shipped pipeline. They never see the dataset label or CWE. Context is same-file callers and callees, callers in other files of the repository at the same commit (resolved by name and imports, test files excluded), and the web-framework entry point when there is one.
- Token counts are Ollama's prompt_eval_count plus eval_count. Tokens per true positive divides the tokens spent on that system by the true positives of its dev-tuned threshold.
- Board thresholds and fusion models are fitted on the dev split only (maximising mcc); test repositories never appear in dev. Dev numbers are in-sample and are shown for reference.
- Test and dev are balanced by construction (one vulnerable and one fixed function per pair), so F1 rewards flagging everything: compare every row with the trivial reference, and read MCC, accuracy and the pairwise columns for discrimination. 'Right way round' is the share of pairs with differing verdicts where the vulnerable version is the flagged one; 0.5 means no signal.
- Confidence intervals resample whole repositories (1,000 draws), since pairs from one project are not independent. McNemar compares per-function correctness against SAST. Sign-test and McNemar p values in the signal tables are Holm-corrected across the systems compared.
- Precision at a given prevalence is TPR·π / (TPR·π + FPR·(1 − π)): what a user would see if that share of functions were vulnerable, instead of the 50% this test set has by construction.
- VUDENC commits are keyword-mined and noisier than CVE-linked CVEfixes commits; compare within, not across, datasets.
- ReposVul files are kept by its 'llm' label policy (llm = its LLM untangling check marks the file as vulnerability-fixing; strict = its LLM and static checks both do), and patches it marks as outdated are skipped. Its static check is Semgrep/RATS, so the 'static check matched' stratum favours SAST by construction, and its LLM check may favour fixes an LLM recognises.
