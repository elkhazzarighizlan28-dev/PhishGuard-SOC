"""Évaluation du moteur de détection sur un jeu d'e-mails étiquetés.

Usage : python -m scripts.evaluate dataset
Structure attendue : dataset/phishing/*.eml et dataset/ham/*.eml
"""

import csv
import sys
from pathlib import Path

from src.detection_engine import analyze_email
from src.email_parser import parse_email

THRESHOLDS = [10, 20, 30, 40, 50, 70]


def collect(folder: Path, label: int) -> list[tuple[Path, int]]:
    return [(path, label) for path in sorted(folder.glob("*.eml"))]


def ratio(numerator: int, denominator: int) -> float:
    return 100 * numerator / denominator if denominator else 0.0


def main(root_arg: str) -> None:
    root = Path(root_arg)
    samples = collect(root / "phishing", 1) + collect(root / "ham", 0)

    if not samples:
        sys.exit("Aucun .eml trouvé dans dataset/phishing et dataset/ham.")

    rows = []
    errors = []

    for path, label in samples:
        try:
            result = analyze_email(parse_email(path))
        except Exception as exc:  # un e-mail illisible ne doit pas tout arrêter
            errors.append((path.name, f"{type(exc).__name__}: {exc}"))
            continue

        types = sorted({finding["type"] for finding in result["findings"]})
        rows.append(
            {
                "file": path.name,
                "label": "phishing" if label else "ham",
                "score": result["risk_score"],
                "level": result["risk_level"],
                "findings": ";".join(types),
            }
        )

    phishing = [row for row in rows if row["label"] == "phishing"]
    ham = [row for row in rows if row["label"] == "ham"]

    print(f"\nE-mails analysés : {len(rows)} "
          f"(phishing={len(phishing)}, ham={len(ham)}), erreurs={len(errors)}\n")
    print(f"{'Seuil':>6} {'Détection':>10} {'Faux pos.':>10} "
          f"{'Précision':>10} {'F1':>6}   TP   FN   FP   TN")

    for threshold in THRESHOLDS:
        tp = sum(1 for row in phishing if row["score"] >= threshold)
        fn = len(phishing) - tp
        fp = sum(1 for row in ham if row["score"] >= threshold)
        tn = len(ham) - fp

        recall = ratio(tp, tp + fn)
        fpr = ratio(fp, fp + tn)
        precision = ratio(tp, tp + fp)
        f1 = (
            2 * precision * recall / (precision + recall)
            if precision + recall
            else 0.0
        )

        print(f"{threshold:>6} {recall:>9.1f}% {fpr:>9.1f}% "
              f"{precision:>9.1f}% {f1:>6.1f} {tp:>4} {fn:>4} {fp:>4} {tn:>4}")

    Path("results").mkdir(exist_ok=True)
    with open("results/evaluation.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=["file", "label", "score", "level", "findings"]
        )
        writer.writeheader()
        writer.writerows(rows)

    if errors:
        with open("results/errors.txt", "w", encoding="utf-8") as handle:
            for name, message in errors:
                handle.write(f"{name}\t{message}\n")

    print("\nDétail par e-mail : results/evaluation.csv")
    if errors:
        print("Erreurs de parsing : results/errors.txt")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "dataset")
