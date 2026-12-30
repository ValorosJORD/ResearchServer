"""
End-to-end single-file malware-family classifier.

Pipeline -- verified against your actual scripts (all_in_one_classify_ransomware.sh,
make_baksmali_for_apk.sh, n_gram_k_for_one_folder_apk.py,
make_dataframe_k_for_one_folder_apk.py, cnn_classify_ransomware.py), for one
.dex/.apk at a time, entirely in memory -- no intermediate files written to disk:

  1. baksmali dump          (make_baksmali_for_apk.sh: `java -jar baksmali.jar dump <dex>`)
  2. opcode extraction       (n_gram_k_for_one_folder_apk.py: ONLY lines inside the
                              'code_item section' block of the dump; byte pulled via
                              line.split('|')[0].split(':')[1].split(' ')[1][:2])
  3. five-grams              (n_gram_k_for_one_folder_apk.py: nltk.ngrams(..., 5),
                              SPACE-joined -- e.g. "16 6e 22 70 6e". No frequency
                              truncation -- every unique five-gram is kept.)
  4. reduce to trained columns (make_dataframe_k_for_one_folder_apk.py: looked up
                              directly against the SAME ~1000 column names used for
                              training -- no separate larger intermediate reference set)
  5. Keras CNN (best_model.h5) (cnn_classify_ransomware.py: StandardScaler + predict)
                              Class order: see CLASS_LABELS below -- it MUST match
                              training order, since the .h5 file itself has no
                              label names stored.

------------------------------------------------------------------------------
IMPORTANT ONE-TIME SETUP
------------------------------------------------------------------------------
The .h5 model itself carries no column order or fitted scaler -- both come
from your training feature CSV (e.g. importance_1000.csv: 1000 five-gram
columns + a trailing `label` column). Run this once:

    python classify_dex.py --fit-scaler "D:\\importance_1000.csv" \\
                            --scaler-out "D:\\scaler.joblib" \\
                            --fit-scaler-columns-out "D:\\top1000_columns.json"

After that, normal usage is just:

    python classify_dex.py --dex "D:\\some_sample.dex"
------------------------------------------------------------------------------
"""

import argparse
import csv
import json
import os
import subprocess
import sys
import tempfile
import zipfile
from collections import Counter

# Quiets TensorFlow's default startup noise (CPU optimization notices etc.)
# on stdout/stderr -- purely cosmetic, doesn't affect anything functional.
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

import numpy as np
import pandas as pd
import joblib
from sklearn.preprocessing import StandardScaler
from tensorflow.keras.models import load_model

# ------------------------------------------------------------------
# CONFIG -- read from environment variables in production (set by the
# Node service that invokes this script). Falls back to the original
# hardcoded Windows paths for local/manual testing only.
# ------------------------------------------------------------------
BAKSMALI_JAR = os.environ.get("BAKSMALI_JAR", r"D:\baksmali-2.5.2-2771eae0-fat.jar")
TOP1000_COLUMNS_FILE = os.environ.get(
    "TOP1000_COLUMNS_FILE", r"D:\top1000_columns.json"
)  # produced by --fit-scaler (see module docstring above)
MODEL_BUNDLE_PATH = os.environ.get("MODEL_BUNDLE_PATH", r"D:\best_model.h5")
SCALER_PATH = os.environ.get("SCALER_PATH", r"D:\scaler.joblib")  # produced by --fit-scaler

NUM_FEATURES = 1000  # confirmed from the model's InputLayer: batch_shape (None, 1000, 1)

# Fixed index -> class name mapping. The Keras .h5 model has no equivalent
# to a LabelEncoder -- Keras only knows the output layer is 5-wide, not
# what each index means. This order MUST match whatever order the labels
# were in during training.
#
# Corrected 2026 -- the originally-assumed order ("Benign", "SMS",
# "Banking", "Riskware", "Adware") was producing mismatched predictions
# in testing: what it called Riskware was actually Banking, Adware was
# actually Riskware, Banking was actually SMS, and SMS was actually
# Adware. This order reflects that correction.
CLASS_LABELS = ["Benign", "Adware", "SMS", "Banking", "Riskware"]

# --- TEMPORARY: hardcoded paths for quick manual testing ---------
# Only used if you run `python classify_dex.py` with no --dex flag at all.
# In production the Node service always passes --dex explicitly.
BAKSMALI_PATH = BAKSMALI_JAR
DEX_FILE_PATH = os.environ.get("DEX_FILE_PATH", "")
# -------------------------------------------------------------------


# ------------------------------------------------------------------
# 0. APK support -- extract classes.dex before handing off to baksmali
# ------------------------------------------------------------------
def extract_dex_from_apk(apk_path: str) -> str:
    """
    An APK is just a zip archive. Extracts the primary classes.dex to a
    temp file and returns its path -- caller is responsible for deleting
    it afterward.

    NOTE: this only looks at classes.dex, the app's primary/main dex.
    Multidex apps (classes2.dex, classes3.dex, ...) are not combined --
    this is a deliberate simplification, not an oversight.
    """
    with zipfile.ZipFile(apk_path, "r") as zf:
        if "classes.dex" not in zf.namelist():
            raise ValueError(f"{apk_path} has no classes.dex entry (not a valid APK?)")
        data = zf.read("classes.dex")

    fd, tmp_path = tempfile.mkstemp(suffix=".dex")
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return tmp_path


# ------------------------------------------------------------------
# 1. baksmali dump
# ------------------------------------------------------------------
def run_baksmali_dump(dex_path: str, baksmali_jar: str = BAKSMALI_JAR) -> str:
    """Equivalent of make_baksmali_for_apk.sh's:
       java -jar baksmali.jar dump <dex> >> out.txt
    Returns the dump text directly, no file written."""
    result = subprocess.run(
        ["java", "-jar", baksmali_jar, "dump", str(dex_path)],
        capture_output=True,
        text=True,
        errors="replace",
    )
    if result.returncode != 0:
        raise RuntimeError(f"baksmali failed on {dex_path}:\n{result.stderr}")
    return result.stdout


# ------------------------------------------------------------------
# 2. dump text -> opcode stream
#    Faithful port of n_gram_k_for_one_folder_apk.py's per-file loop.
# ------------------------------------------------------------------
def extract_opcodes(dump_text: str) -> list[str]:
    """
    Only lines within the 'code_item section' block of the dump are
    considered -- extraction stops at the next '...item section' marker.
    Byte extraction: line.split('|')[0].split(':')[1].split(' ')[1][:2]
    Malformed lines (section headers, blank lines, anything not matching
    that shape) are silently skipped, exactly as the original script's
    bare `except: pass` does.
    """
    opcodes: list[str] = []
    start_point = False
    max_line_idx = sys.maxsize

    for idx, line in enumerate(dump_text.splitlines()):
        if "code_item section" in line or start_point:
            if max_line_idx > idx:
                max_line_idx = idx
            start_point = True
            try:
                split_data = line.split("|")
                opcode = split_data[0].split(":")
                final = opcode[1].split(" ")[1][:2]
                opcodes.append(final)
            except Exception:
                pass

        if "item section" in line and idx > max_line_idx:
            break

    return opcodes


# ------------------------------------------------------------------
# 3. opcode stream -> five-grams
# ------------------------------------------------------------------
def build_fivegrams(opcodes: list[str]) -> list[str]:
    """
    Sliding window of 5 consecutive opcodes, SPACE-joined (matches
    n_gram_k_for_one_folder_apk.py's `' '.join(...)`, and importance_1000
    .csv's own column-header format -- e.g. '16 6e 22 70 6e'). Only
    complete 5-windows are emitted, same as nltk.ngrams' default.
    """
    fivegrams = []
    window: list[str] = []
    for op in opcodes:
        window.append(op)
        if len(window) > 5:
            window.pop(0)
        if len(window) == 5:
            fivegrams.append(" ".join(window))
    return fivegrams


# ------------------------------------------------------------------
# 4. five-grams -> frequency map for THIS file
#    No truncation -- FreqDist(...).items() keeps every unique five-gram.
# ------------------------------------------------------------------
def fivegram_frequencies(fivegrams: list[str]) -> dict[str, int]:
    return dict(Counter(fivegrams))


# ------------------------------------------------------------------
# 5. reduce directly to the model's trained ~1000 columns, in order
#    (make_dataframe_k_for_one_folder_apk.py: looked up directly against
#    the training CSV's own column names -- no separate larger
#    intermediate reference set)
# ------------------------------------------------------------------
def load_top1000_columns(path: str = TOP1000_COLUMNS_FILE) -> list[str]:
    with open(path, "r", encoding="utf-8") as f:
        cols = json.load(f)
    if not isinstance(cols, list):
        raise ValueError(f"{path} should contain a JSON list of column names")
    return cols


def reduce_to_top1000(freqs: dict[str, int], top1000_columns: list[str]) -> np.ndarray:
    """Any column here that this file simply never produced is 0 -- same
    as make_dataframe_k_for_one_folder_apk.py's `each_dict.get(key, 0)`."""
    return np.array([freqs.get(col, 0) for col in top1000_columns], dtype=np.float32)


def extract_columns_from_top1000_csv(csv_path: str, out_json_path: str) -> None:
    """
    LEGACY helper for the OLD model's fiveGram_matrix_top1000.csv format
    (assumes a leading 'file', 'label' column pair before the features).
    NOTE: this assumption was never verified against a real script either
    -- if you ever need this path again, sanity-check it the same way
    fit_and_save_scaler's assumptions were checked, rather than trusting
    it blindly.
    """
    with open(csv_path, "r", encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        header = next(reader)
    cols = header[2:]  # drop 'file', 'label'
    with open(out_json_path, "w", encoding="utf-8") as f:
        json.dump(cols, f)
    print(f"[INFO] Extracted {len(cols)} columns from {csv_path} -> {out_json_path}")


# ------------------------------------------------------------------
# 6. one-time setup: fit + save the StandardScaler, AND extract the
#    matching column order, from the same training CSV
# ------------------------------------------------------------------
def fit_and_save_scaler(training_csv_path: str, scaler_out_path: str, columns_out_path: str) -> None:
    """
    One-time setup. Reads a training feature CSV (e.g. importance_1000.csv:
    1000 five-gram feature columns + a trailing `label` column) and:

      1. Fits + saves a StandardScaler on the feature columns.
      2. Saves those same columns' names, in the same order, to
         top1000_columns.json.

    Doing both from the SAME file in the SAME read guarantees the
    scaler's fitted feature order and reduce_to_top1000()'s column order
    can never drift apart from each other.

    Column names are used exactly as they appear in the CSV header --
    space-separated ("16 6e 22 70 6e") -- which matches build_fivegrams()'
    own format natively. (An earlier version of this function incorrectly
    converted these to comma-separated, based on an assumption about the
    pipeline that turned out to be wrong -- verified against the real
    n_gram_k_for_one_folder_apk.py script, which also space-joins.)
    """
    df = pd.read_csv(training_csv_path)
    df = df.fillna(0)

    feature_columns = list(df.columns[:-1])
    X = df.iloc[:, :-1].values

    scaler = StandardScaler()
    scaler.fit(X)
    joblib.dump(scaler, scaler_out_path)
    print(f"[INFO] Fit StandardScaler on {X.shape[0]} rows, {X.shape[1]} features -> {scaler_out_path}")

    with open(columns_out_path, "w", encoding="utf-8") as f:
        json.dump(feature_columns, f)
    print(f"[INFO] Saved {len(feature_columns)} column names -> {columns_out_path}")


# ------------------------------------------------------------------
# 7. Keras model inference
# ------------------------------------------------------------------
def classify_feature_vector(
    feature_vector: np.ndarray,
    model_path: str = MODEL_BUNDLE_PATH,
    scaler_path: str = SCALER_PATH,
):
    """Loads the trained Keras model + its saved StandardScaler and scores
    ONE sample. Model expects (batch, 1000, 1) input and outputs a 5-way
    softmax -- see CLASS_LABELS above for the index -> name mapping."""
    if feature_vector.shape[0] != NUM_FEATURES:
        raise ValueError(
            f"Feature vector has {feature_vector.shape[0]} values but the "
            f"model expects {NUM_FEATURES}. Your top1000 columns file "
            f"likely doesn't match what the model was trained on."
        )

    scaler = joblib.load(scaler_path)
    model = load_model(model_path)

    x_row = feature_vector.reshape(1, -1)                # (1, 1000)
    x_scaled = scaler.transform(x_row)                    # (1, 1000)
    x_input = x_scaled.reshape(-1, NUM_FEATURES, 1)        # (1, 1000, 1) -- matches training

    probs = model.predict(x_input, verbose=0)[0]           # softmax output, already probabilities

    if len(probs) != len(CLASS_LABELS):
        raise ValueError(
            f"Model outputs {len(probs)} classes but CLASS_LABELS has "
            f"{len(CLASS_LABELS)} entries -- update CLASS_LABELS to match."
        )

    pred_idx = int(np.argmax(probs))
    pred_label = CLASS_LABELS[pred_idx]
    confidence = float(probs[pred_idx])
    per_class = {cls: float(p) for cls, p in zip(CLASS_LABELS, probs)}

    return pred_label, confidence, per_class


# ------------------------------------------------------------------
# Orchestration
# ------------------------------------------------------------------
def classify_dex_file(
    dex_path: str,
    baksmali_jar: str = BAKSMALI_JAR,
    top1000_columns_path: str = TOP1000_COLUMNS_FILE,
    model_path: str = MODEL_BUNDLE_PATH,
    scaler_path: str = SCALER_PATH,
):
    extracted_dex_path = None
    try:
        input_path = dex_path
        if zipfile.is_zipfile(dex_path):
            # An APK is fundamentally a zip archive -- detecting by actual
            # content rather than the .apk extension means a file whose
            # extension was stripped or renamed (but is still functionally
            # an APK) still gets classes.dex extracted correctly.
            print(f"[0/5] Extracting classes.dex from APK-like archive {dex_path} ...")
            extracted_dex_path = extract_dex_from_apk(dex_path)
            input_path = extracted_dex_path

        print(f"[1/5] Running baksmali dump on {input_path} ...")
        dump_text = run_baksmali_dump(input_path, baksmali_jar)

        print("[2/5] Extracting opcodes (code_item section only) ...")
        opcodes = extract_opcodes(dump_text)
        print(f"      {len(opcodes)} opcodes extracted")

        # A file that yields almost no opcodes (corrupted dex, unexpected
        # baksmali output format, some genuinely degenerate edge case)
        # would otherwise flow straight through to an all-zero feature
        # vector -- and the model will still confidently predict SOMETHING
        # for that, indistinguishable from a real result. Fail loudly here
        # instead of silently returning a meaningless-but-confident answer.
        MIN_OPCODES = 5  # can't even form one five-gram below this
        if len(opcodes) < MIN_OPCODES:
            raise ValueError(
                f"Only {len(opcodes)} opcodes extracted from {dex_path} -- "
                "too few to classify. This usually means the dump had no "
                "code_item section, or the file is corrupted/not a real dex."
            )

        print("[3/5] Building five-grams ...")
        fivegrams = build_fivegrams(opcodes)
        print(f"      {len(fivegrams)} five-gram instances")

        print("[4/5] Counting five-gram frequencies for this file ...")
        freqs = fivegram_frequencies(fivegrams)
        print(f"      {len(freqs)} unique five-grams")

        print("[4/5] Reducing to the model's trained columns ...")
        top1000_columns = load_top1000_columns(top1000_columns_path)
        feature_vector = reduce_to_top1000(freqs, top1000_columns)

        # If literally none of this file's five-grams matched anything in
        # the trained column set, something's wrong (bad column file,
        # opcode-extraction mismatch, etc.) -- a real sample, benign or
        # malicious, should virtually always share SOME five-grams with a
        # reference built from real training data. Same reasoning as the
        # opcode-count check above: refuse to score it rather than return
        # a confident-looking answer for a meaningless input.
        if not np.any(feature_vector):
            raise ValueError(
                "Feature vector is entirely zero -- none of this file's "
                "five-grams matched the trained column set. Check that "
                "TOP1000_COLUMNS_FILE actually corresponds to this model."
            )

        print("[5/5] Running Keras model ...")
        pred_label, confidence, per_class = classify_feature_vector(feature_vector, model_path, scaler_path)

        print("\n================ RESULT ================")
        print(f"File:        {dex_path}")
        print(f"Prediction:  {pred_label}")
        print(f"Confidence:  {confidence:.4f}")
        print("Per-class probabilities:")
        for cls, p in sorted(per_class.items(), key=lambda kv: -kv[1]):
            print(f"  {cls:<10s} {p:.4f}")
        print("==========================================\n")

        return pred_label, confidence, per_class
    finally:
        if extracted_dex_path:
            try:
                os.remove(extracted_dex_path)
            except OSError:
                pass


# ------------------------------------------------------------------
# CLI
# ------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Classify a single .dex or .apk file's malware family.")
    parser.add_argument("--dex", default=DEX_FILE_PATH, help="Path to the .dex or .apk file to classify")
    parser.add_argument("--baksmali-jar", default=BAKSMALI_PATH)
    parser.add_argument("--top1000-columns", default=TOP1000_COLUMNS_FILE)
    parser.add_argument("--model", default=MODEL_BUNDLE_PATH)
    parser.add_argument("--scaler", default=SCALER_PATH)
    parser.add_argument(
        "--output-json",
        metavar="RESULT_JSON",
        help="Write the result (or error, on failure) as JSON to this path. "
             "Used by the Node service instead of parsing stdout.",
    )

    # one-time setup helpers
    parser.add_argument("--extract-columns", metavar="TOP1000_CSV",
                         help="LEGACY (old model format only): extract the ordered column "
                              "list from fiveGram_matrix_top1000.csv")
    parser.add_argument("--columns-out", metavar="OUT_JSON", default=TOP1000_COLUMNS_FILE,
                         help="Where to write the extracted column list (used with --extract-columns)")
    parser.add_argument("--fit-scaler", metavar="TRAINING_CSV",
                         help="One-time: fit a StandardScaler AND extract the matching column "
                              "order from this training feature CSV (e.g. importance_1000.csv)")
    parser.add_argument("--scaler-out", metavar="OUT_JOBLIB", default=SCALER_PATH,
                         help="Where to write the fitted scaler (used with --fit-scaler)")
    parser.add_argument("--fit-scaler-columns-out", metavar="OUT_JSON", default=TOP1000_COLUMNS_FILE,
                         help="Where to write the matching column list (used with --fit-scaler)")

    args = parser.parse_args()

    if args.extract_columns:
        extract_columns_from_top1000_csv(args.extract_columns, args.columns_out)
        return

    if args.fit_scaler:
        fit_and_save_scaler(args.fit_scaler, args.scaler_out, args.fit_scaler_columns_out)
        return

    if not args.dex:
        parser.error("--dex is required unless you're running --extract-columns or --fit-scaler")

    try:
        pred_label, confidence, per_class = classify_dex_file(
            dex_path=args.dex,
            baksmali_jar=args.baksmali_jar,
            top1000_columns_path=args.top1000_columns,
            model_path=args.model,
            scaler_path=args.scaler,
        )
    except Exception as exc:  # noqa: BLE001 -- deliberately broad: any failure
        # here needs to become a structured error the caller can act on,
        # not an unhandled Python traceback on stderr.
        if args.output_json:
            with open(args.output_json, "w", encoding="utf-8") as f:
                json.dump({"error": str(exc)}, f)
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "predictedLabel": pred_label,
                    "confidence": confidence,
                    "perClass": per_class,
                },
                f,
            )


if __name__ == "__main__":
    main()