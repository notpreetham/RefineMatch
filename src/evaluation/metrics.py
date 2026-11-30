"""Detection metrics (no sklearn dependency)."""

from __future__ import annotations

from typing import Dict, List, Sequence

import numpy as np


def roc_auc(y: Sequence[int], s: Sequence[float]) -> float:
    y, s = np.asarray(y), np.asarray(s, dtype=float)
    pos, neg = s[y == 1], s[y == 0]
    if len(pos) == 0 or len(neg) == 0:
        return float("nan")
    # Mann-Whitney U with tie handling
    gt = (pos[:, None] > neg[None, :]).sum()
    eq = (pos[:, None] == neg[None, :]).sum()
    return float((gt + 0.5 * eq) / (len(pos) * len(neg)))


def average_precision(y: Sequence[int], s: Sequence[float]) -> float:
    y, s = np.asarray(y), np.asarray(s, dtype=float)
    order = np.argsort(-s, kind="mergesort")
    y = y[order]
    if y.sum() == 0:
        return float("nan")
    tp = np.cumsum(y)
    prec = tp / np.arange(1, len(y) + 1)
    return float((prec * y).sum() / y.sum())


def at_threshold(y: Sequence[int], s: Sequence[float], thr: float) -> Dict[str, float]:
    y, s = np.asarray(y), np.asarray(s, dtype=float)
    pred = s >= thr
    tp = int((pred & (y == 1)).sum())
    fp = int((pred & (y == 0)).sum())
    fn = int((~pred & (y == 1)).sum())
    tn = int((~pred & (y == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return dict(threshold=thr, precision=prec, recall=rec, f1=f1, fpr=fpr, tp=tp, fp=fp, fn=fn, tn=tn)


def threshold_for_fpr(benign_scores: Sequence[float], target_fpr: float = 0.05) -> float:
    """Smallest threshold whose FPR on calibration benign scores is <= target."""
    b = np.sort(np.asarray(benign_scores, dtype=float))
    if len(b) == 0:
        return 0.5
    k = int(np.ceil((1 - target_fpr) * len(b))) - 1
    k = min(max(k, 0), len(b) - 1)
    return float(np.nextafter(b[k], np.inf))


def summarize(y, s, thr) -> Dict[str, float]:
    d = at_threshold(y, s, thr)
    d.update(auc=roc_auc(y, s), ap=average_precision(y, s))
    return d


def ranking_metrics(pos: Sequence[float], neg: Sequence[float], n_neg_zero: int = 0) -> Dict[str, float]:
    """Tie-aware ROC-AUC and average precision for large, mostly-zero rankings.

    ``pos``/``neg`` are the scores of positive/negative items; ``n_neg_zero`` further negatives all
    score 0 (e.g. hosts active in a window that no detector mentioned). Items with equal scores are
    ranked as one group (no order-dependent tie breaking): AUC counts ties as 1/2, and AP is the
    step-wise sum over distinct thresholds, sum_k (R_k - R_{k-1}) * P_k."""
    pos = np.asarray(pos, dtype=float)
    neg = np.concatenate([np.asarray(neg, dtype=float), np.zeros(0)])
    n_pos, n_neg = len(pos), len(neg) + int(n_neg_zero)
    if n_pos == 0 or n_neg == 0:
        return {"auc": float("nan"), "ap": float("nan"), "positives": n_pos, "negatives": n_neg}
    scores = np.concatenate([pos, neg, [0.0]])
    wpos = np.concatenate([np.ones(n_pos), np.zeros(len(neg)), [0.0]])
    wneg = np.concatenate([np.zeros(n_pos), np.ones(len(neg)), [float(n_neg_zero)]])
    uniq, inv = np.unique(-scores, return_inverse=True)          # descending score groups
    tp_g = np.bincount(inv, weights=wpos, minlength=len(uniq))
    fp_g = np.bincount(inv, weights=wneg, minlength=len(uniq))
    tp, fp = np.cumsum(tp_g), np.cumsum(fp_g)
    prec = np.where(tp + fp > 0, tp / np.maximum(tp + fp, 1e-12), 1.0)
    ap = float(np.sum(tp_g / n_pos * prec))
    fp_before = fp - fp_g                                         # negatives strictly above each group
    auc = float(np.sum(tp_g * (n_neg - fp_before - 0.5 * fp_g)) / (n_pos * n_neg))
    return {"auc": auc, "ap": ap, "positives": n_pos, "negatives": n_neg}
