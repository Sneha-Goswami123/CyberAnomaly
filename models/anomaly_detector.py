
"""
Trains multiple anomaly detection models on processed enterprise logs,
evaluates them against ground truth labels, and saves trained models.
"""

import os
import joblib
import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)

DATA_DIR = "data"
MODEL_DIR = "models"
RESULT_DIR = "results"

INPUT_FILE = os.path.join(DATA_DIR, "processed_logs.csv")

os.makedirs(MODEL_DIR, exist_ok=True)
os.makedirs(RESULT_DIR, exist_ok=True)


def load_data():
    if not os.path.exists(INPUT_FILE):
        raise FileNotFoundError(INPUT_FILE)

    df = pd.read_csv(INPUT_FILE)

    if "label" not in df.columns:
        raise ValueError("label column missing.")

    y = df["label"].copy()

    # LabelEncoder encoded label alphabetically:
    # Attack -> 0, Normal -> 1
    attack_value = min(y.unique())

    y_true = (y == attack_value).astype(int)

    X = df.drop(columns=["label"])

    return X, y_true, df


def evaluate(name, y_true, pred):
    print("\n" + "=" * 60)
    print(name)
    print("=" * 60)

    print("Accuracy :", round(accuracy_score(y_true, pred), 4))
    print("Precision:", round(precision_score(y_true, pred, zero_division=0), 4))
    print("Recall   :", round(recall_score(y_true, pred, zero_division=0), 4))
    print("F1 Score :", round(f1_score(y_true, pred, zero_division=0), 4))

    print("\nConfusion Matrix")
    print(confusion_matrix(y_true, pred))

    print("\nClassification Report")
    print(classification_report(y_true, pred, zero_division=0))


def train_isolation_forest(X, contamination=0.20):
    model = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        random_state=42,
    )
    pred = model.fit_predict(X)
    pred = (pred == -1).astype(int)

    joblib.dump(model, os.path.join(MODEL_DIR, "isolation_forest.pkl"))
    return pred


def train_lof(X, contamination=0.20):
    model = LocalOutlierFactor(
        n_neighbors=20,
        contamination=contamination,
    )
    pred = model.fit_predict(X)
    pred = (pred == -1).astype(int)

    # novelty=False models cannot be reused for prediction.
    return pred


def train_ocsvm(X):
    model = OneClassSVM(kernel="rbf", gamma="scale", nu=0.20)
    pred = model.fit_predict(X)
    pred = (pred == -1).astype(int)

    joblib.dump(model, os.path.join(MODEL_DIR, "oneclass_svm.pkl"))
    return pred


def save_predictions(df, iso, lof, ocsvm):
    out = df.copy()
    out["IsolationForest"] = iso
    out["LOF"] = lof
    out["OneClassSVM"] = ocsvm

    outfile = os.path.join(RESULT_DIR, "anomaly_predictions.csv")
    out.to_csv(outfile, index=False)
    print("\nSaved predictions to:")
    print(outfile)


def main():
    print("Loading processed dataset...")
    X, y_true, df = load_data()

    print("\nTraining Isolation Forest...")
    iso = train_isolation_forest(X)
    evaluate("Isolation Forest", y_true, iso)

    print("\nTraining Local Outlier Factor...")
    lof = train_lof(X)
    evaluate("Local Outlier Factor", y_true, lof)

    print("\nTraining One-Class SVM...")
    ocsvm = train_ocsvm(X)
    evaluate("One-Class SVM", y_true, ocsvm)

    save_predictions(df, iso, lof, ocsvm)

    print("\nFinished successfully.")


if __name__ == "__main__":
    main()
