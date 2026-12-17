import csv
import random


def load_urls(path, n=None, seed=42):
    rows = list(csv.DictReader(open(path, encoding="utf-8")))
    for r in rows:
        r["label"] = int(r["label"])
    if n and n < len(rows):  # stratified sample
        rnd = random.Random(seed)
        pos = [r for r in rows if r["label"] == 1]
        neg = [r for r in rows if r["label"] == 0]
        rnd.shuffle(pos), rnd.shuffle(neg)
        rows = pos[: n // 2] + neg[: n - n // 2]
    return rows


def metrics(y_true, y_pred) -> dict:
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    div = lambda a, b: round(a / b, 3) if b else 0.0  # noqa: E731
    precision, recall = div(tp, tp + fp), div(tp, tp + fn)
    f1 = round(2 * precision * recall / (precision + recall), 3) if precision + recall else 0.0
    return {"n": len(y_true), "precision": precision, "recall": recall, "fpr": div(fp, fp + tn),
            "accuracy": div(tp + tn, len(y_true)), "f1": f1, "tp": tp, "fp": fp, "tn": tn, "fn": fn}


def md_row(name, m):
    return f"| {name} | {m['n']} | {m['precision']} | {m['recall']} | {m['fpr']} | {m['f1']} |"


MD_HEADER = "| System | n | Precision | Recall | FPR | F1 |\n|---|---|---|---|---|---|"
