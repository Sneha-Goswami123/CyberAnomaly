
import os
import joblib
import pandas as pd
from sklearn.preprocessing import LabelEncoder, StandardScaler


DATA_DIR = "data"
INPUT_FILE = os.path.join(DATA_DIR, "enterprise_logs.csv")
OUTPUT_FILE = os.path.join(DATA_DIR, "processed_logs.csv")
ENCODER_FILE = os.path.join(DATA_DIR, "label_encoders.pkl")
SCALER_FILE = os.path.join(DATA_DIR, "scaler.pkl")


def load_dataset(path=INPUT_FILE):
    if not os.path.exists(path):
        raise FileNotFoundError(f"{path} not found.")
    df = pd.read_csv(path)
    return df


def preprocess_timestamp(df):
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["hour"] = df["timestamp"].dt.hour
    df["day"] = df["timestamp"].dt.day
    df["weekday"] = df["timestamp"].dt.dayofweek
    df["month"] = df["timestamp"].dt.month
    df["is_weekend"] = df["weekday"].isin([5, 6]).astype(int)
    df.drop(columns=["timestamp"], inplace=True)
    return df


def encode_features(df):
    encoders = {}

    categorical = [
        "entity_id",
        "entity_type",
        "source_ip",
        "geo_location",
        "resource_accessed",
        "auth_method",
        "device_fingerprint",
        "command_sequence",
        "attack_type",
        "label",
    ]

    for col in categorical:
        if col in df.columns:
            le = LabelEncoder()
            df[col] = le.fit_transform(df[col].astype(str))
            encoders[col] = le

    joblib.dump(encoders, ENCODER_FILE)
    return df


def scale_features(df):
    scaler = StandardScaler()

    exclude = ["label"]

    cols = [c for c in df.columns if c not in exclude]

    df[cols] = scaler.fit_transform(df[cols])

    joblib.dump(scaler, SCALER_FILE)

    return df


def feature_engineering():
    print("Loading dataset...")
    df = load_dataset()

    print("Processing timestamps...")
    df = preprocess_timestamp(df)

    print("Encoding categorical features...")
    df = encode_features(df)

    print("Scaling numerical features...")
    df = scale_features(df)

    df.to_csv(OUTPUT_FILE, index=False)

    print("\nSaved processed dataset:")
    print(OUTPUT_FILE)

    print("\nDataset Shape:", df.shape)

    return df


if __name__ == "__main__":
    processed = feature_engineering()

    print("\nFirst five rows:")
    print(processed.head())
