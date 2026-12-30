"""
Batch accuracy evaluation for classify_dex.py against a labeled folder of
real samples -- now with per-file timing and the ability to compare
multiple candidate CLASS_LABELS orderings in a single run.

Reuses classify_dex.py's actual pipeline functions directly (extract_opcodes,
build_fivegrams, etc.) rather than reimplementing anything separately, so
this can never silently drift out of sync with what the live app actually
does. The model and scaler are loaded ONCE, up front, and reused across
every file.

Multiple orderings are compared CHEAPLY: the model only runs once per file
-- its raw probability vector doesn't change based on what you name each
index, so every candidate ordering is scored against that same result
rather than re-running baksmali/feature-extraction/predict per ordering.

Usage:
    python evaluate_classifier.py --data-dir D:\\AndroidApks --samples-per-class 50

    # Also compare against the README's documented order:
    python evaluate_classifier.py --data-dir D:\\AndroidApks --test-readme-order

    # Or any arbitrary custom order(s) (repeatable):
    python evaluate_classifier.py --data-dir D:\\AndroidApks \\
        --candidate-order "Banking,Riskware,Benign,SMS,Adware"

Expects:
    D:\\AndroidApks\\Benign\\*.apk
    D:\\AndroidApks\\Adware\\*.apk
    D:\\AndroidApks\\SMS\\*.apk
    D:\\AndroidApks\\Banking\\*.apk
    D:\\AndroidApks\\Riskware\\*.apk
(folder names must match the class names used in every ordering tested)
"""

import argparse
import csv
import os
import random
import time
import zipfile
from collections import defaultdict
from pathlib import Path

import numpy as np

# Reuse the real pipeline functions -- never reimplement feature extraction
# separately here, or this evaluation could pass while the live app is
# actually broken (or vice versa).
import classify_dex as cdx

README_ORDER = ["Banking", "Riskware", "Benign", "SMS", "Adware"]


def build_feature_vector(file_path: str, baksmali_jar: str, top1000_columns: list[str]):
    """
    Runs steps 0-4 of classify_dex.py's pipeline (everything up to, but not
    including, the model itself) for one file. Returns (vector, None) on
    success or (None, reason) on failure -- a single bad sample in a
    250-file batch shouldn't kill the whole run.
    """
    extracted_dex_path = None
    try:
        input_path = file_path
        if zipfile.is_zipfile(file_path):
            # Same content-based detection as classify_dex.py -- an APK
            # with its extension stripped or renamed is still functionally
            # a zip archive, so this doesn't depend on the filename at all.
            extracted_dex_path = cdx.extract_dex_from_apk(file_path)
            input_path = extracted_dex_path

        dump_text = cdx.run_baksmali_dump(input_path, baksmali_jar)
        opcodes = cdx.extract_opcodes(dump_text)
        if len(opcodes) < 5:
            return None, f"only {len(opcodes)} opcodes extracted"

        fivegrams = cdx.build_fivegrams(opcodes)
        freqs = cdx.fivegram_frequencies(fivegrams)
        feature_vector = cdx.reduce_to_top1000(freqs, top1000_columns)

        if not np.any(feature_vector):
            return None, "all-zero feature vector"

        return feature_vector, None
    except Exception as exc:
        return None, str(exc)
    finally:
        if extracted_dex_path:
            try:
                os.remove(extracted_dex_path)
            except OSError:
                pass


def parse_order(spec: str) -> list[str]:
    names = [s.strip() for s in spec.split(",")]
    if len(names) != 5:
        raise argparse.ArgumentTypeError(
            f"--candidate-order needs exactly 5 comma-separated names, got {len(names)}: {spec}"
        )
    return names


def main():
    parser = argparse.ArgumentParser(description="Evaluate classify_dex.py's accuracy against a labeled dataset.")
    parser.add_argument("--data-dir", default=r"D:\AndroidApks",
                         help="Folder containing one subfolder per class")
    parser.add_argument("--samples-per-class", type=int, default=50)
    parser.add_argument("--baksmali-jar", default=cdx.BAKSMALI_JAR)
    parser.add_argument("--top1000-columns", default=cdx.TOP1000_COLUMNS_FILE)
    parser.add_argument("--model", default=cdx.MODEL_BUNDLE_PATH)
    parser.add_argument("--scaler", default=cdx.SCALER_PATH)
    parser.add_argument("--seed", type=int, default=42, help="Random seed for reproducible sampling")
    parser.add_argument("--extensions", default=None,
                         help="Optional: comma-separated list of extensions to require "
                              "(e.g. '.apk,.dex'). By default, EVERY file in each class "
                              "folder is treated as a candidate -- APK-vs-dex is detected "
                              "by actual file content (zipfile.is_zipfile), not by "
                              "extension, since some samples have theirs stripped/renamed.")
    parser.add_argument("--output-csv", default=None,
                         help="Optional: write a per-file result log to this CSV, "
                              "one row per file with one predicted-label/correct pair "
                              "per ordering tested")
    parser.add_argument("--candidate-order", action="append", type=parse_order, default=[],
                         metavar="NAME1,NAME2,NAME3,NAME4,NAME5",
                         help="Additional label ordering to test alongside the current one "
                              "(repeatable -- pass multiple times to test several)")
    parser.add_argument("--test-readme-order", action="store_true",
                         help="Shorthand for --candidate-order 'Banking,Riskware,Benign,SMS,Adware'")
    args = parser.parse_args()

    # Always test the ordering classify_dex.py actually uses right now,
    # labeled "current" -- plus whatever else was asked for.
    orderings: dict[str, list[str]] = {"current": cdx.CLASS_LABELS}
    if args.test_readme_order:
        orderings["readme"] = README_ORDER
    for i, order in enumerate(args.candidate_order, 1):
        orderings[f"candidate{i}"] = order

    # The class SET (unordered) must be identical across every ordering
    # being tested, and matches folder names on disk -- verify up front
    # rather than discovering a silent mismatch mid-run.
    base_set = set(orderings["current"])
    for name, order in orderings.items():
        if set(order) != base_set:
            raise ValueError(f"Ordering '{name}' has a different set of class names than 'current': {order}")

    random.seed(args.seed)

    print(f"Loading model from {args.model} ...")
    model = cdx.load_model(args.model)
    scaler = cdx.joblib.load(args.scaler)
    top1000_columns = cdx.load_top1000_columns(args.top1000_columns)
    print("Model + scaler loaded.\n")
    print(f"Testing {len(orderings)} ordering(s): {', '.join(orderings.keys())}\n")

    # confusion[ordering_name][true_class][predicted_class] = count
    confusion = {name: {t: defaultdict(int) for t in base_set} for name in orderings}
    correct_counts = {name: 0 for name in orderings}
    total_evaluated = 0
    total_skipped = 0
    per_file_rows = []  # for --output-csv
    file_times: list[float] = []

    # A few OS-junk filenames to skip regardless of --extensions -- these
    # would otherwise get picked up as "candidates" and fail loudly (or
    # silently misclassify) since they're not samples at all.
    JUNK_NAMES = {".ds_store", "thumbs.db", "desktop.ini"}
    required_extensions = (
        {e.strip().lower() for e in args.extensions.split(",")} if args.extensions else None
    )

    run_start = time.time()

    for true_class in orderings["current"]:  # any ordering's class list works here, same set
        class_dir = Path(args.data_dir) / true_class
        if not class_dir.is_dir():
            print(f"WARNING: {class_dir} does not exist, skipping this class entirely.")
            continue

        candidates = [
            f for f in class_dir.iterdir()
            if f.is_file()
            and f.name.lower() not in JUNK_NAMES
            and (required_extensions is None or f.suffix.lower() in required_extensions)
        ]
        random.shuffle(candidates)
        sample = candidates[: args.samples_per_class]

        print(f"=== {true_class}: testing {len(sample)} of {len(candidates)} available files ===")

        for i, file_path in enumerate(sample, 1):
            file_start = time.time()
            feature_vector, skip_reason = build_feature_vector(str(file_path), args.baksmali_jar, top1000_columns)

            if feature_vector is None:
                elapsed = time.time() - file_start
                print(f"  [{i}/{len(sample)}] SKIP ({skip_reason}) [{elapsed:.1f}s]: {file_path.name}")
                total_skipped += 1
                row = [true_class, file_path.name, f"{elapsed:.2f}", "", f"SKIPPED: {skip_reason}"]
                row += ["", ""] * len(orderings)
                per_file_rows.append(row)
                continue

            x_row = feature_vector.reshape(1, -1)
            x_scaled = scaler.transform(x_row)
            x_input = x_scaled.reshape(-1, cdx.NUM_FEATURES, 1)
            probs = model.predict(x_input, verbose=0)[0]  # computed ONCE, reused for every ordering
            pred_idx = int(np.argmax(probs))
            confidence = float(probs[pred_idx])

            elapsed = time.time() - file_start
            file_times.append(elapsed)
            total_evaluated += 1

            row = [true_class, file_path.name, f"{elapsed:.2f}", f"{confidence:.4f}", "OK"]
            per_ordering_marks = []
            for name, order in orderings.items():
                pred_label = order[pred_idx]
                is_correct = pred_label == true_class
                confusion[name][true_class][pred_label] += 1
                correct_counts[name] += int(is_correct)
                row += [pred_label, "1" if is_correct else "0"]
                per_ordering_marks.append(f"{name}={pred_label}{'OK' if is_correct else 'X'}")
            per_file_rows.append(row)

            print(f"  [{i}/{len(sample)}] conf={confidence:.3f} [{elapsed:.1f}s]  "
                  f"{'  '.join(per_ordering_marks)}  {file_path.name}")

    total_elapsed = time.time() - run_start

    for name, order in orderings.items():
        print("\n" + "=" * 60)
        print(f"ORDERING: {name}  ->  {order}")
        print("=" * 60)
        print("CONFUSION MATRIX (rows = true class, cols = predicted)")
        print("".ljust(12) + "".join(c[:8].ljust(10) for c in order))
        for true_class in order:
            row = confusion[name].get(true_class, {})
            line = true_class.ljust(12) + "".join(str(row.get(c, 0)).ljust(10) for c in order)
            print(line)

        print("\nPER-CLASS ACCURACY")
        for true_class in order:
            row = confusion[name].get(true_class, {})
            class_total = sum(row.values())
            class_correct = row.get(true_class, 0)
            acc = (class_correct / class_total * 100) if class_total else 0.0
            print(f"  {true_class:<10s} {class_correct:>3d}/{class_total:<3d}  ({acc:5.1f}%)")

        overall_acc = (correct_counts[name] / total_evaluated * 100) if total_evaluated else 0.0
        print(f"\nOVERALL ACCURACY ({name}): {correct_counts[name]}/{total_evaluated} ({overall_acc:.1f}%)")

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    for name in orderings:
        acc = (correct_counts[name] / total_evaluated * 100) if total_evaluated else 0.0
        print(f"  {name:<12s} {acc:5.1f}% accuracy")
    print(f"\nEvaluated: {total_evaluated}   Skipped: {total_skipped}")
    print(f"Total elapsed: {total_elapsed:.1f}s")
    if file_times:
        print(f"Per-file timing -- avg: {sum(file_times)/len(file_times):.1f}s  "
              f"min: {min(file_times):.1f}s  max: {max(file_times):.1f}s")
    print("=" * 60)

    if args.output_csv:
        header = ["true_class", "filename", "elapsed_seconds", "confidence", "status"]
        for name in orderings:
            header += [f"{name}_predicted", f"{name}_correct"]
        with open(args.output_csv, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(header)
            writer.writerows(per_file_rows)
        print(f"\nPer-file results written to {args.output_csv}")


if __name__ == "__main__":
    main()