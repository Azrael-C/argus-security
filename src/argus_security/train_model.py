"""Train an eight-to-four-to-eight autoencoder from explicitly selected benign transitions."""

from __future__ import annotations

import argparse
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import RobustScaler


def train(database: Path, output: Path, *, max_rows: int = 100_000) -> dict:
    with sqlite3.connect(database) as connection:
        rows = connection.execute(
            "SELECT payload_json FROM transitions WHERE violation=0 ORDER BY timestamp,id LIMIT ?", (max_rows,)
        ).fetchall()
    vectors = []
    for (payload,) in rows:
        raw = json.loads(payload)
        values = raw.get("feature_vector")
        if values is not None and len(values) == 8 and all(np.isfinite(values)):
            vectors.append(values)
    if len(vectors) < 128:
        raise ValueError("at least 128 reviewed benign transition vectors are required")
    data = np.asarray(vectors, dtype=np.float32)
    split = max(100, int(len(data) * 0.8))
    if split >= len(data):
        split = len(data) - 1
    scaler = RobustScaler()
    training = scaler.fit_transform(data[:split]).astype(np.float32)
    validation = scaler.transform(data[split:]).astype(np.float32)
    model = MLPRegressor(hidden_layer_sizes=(4,), activation="relu", solver="adam",
                         max_iter=400, random_state=7, early_stopping=True)
    model.fit(training, training)
    prediction = model.predict(validation)
    errors = np.mean((validation - prediction) ** 2, axis=1)
    threshold = float(np.quantile(errors, 0.99))
    artifact = {
        "schema_version": 1, "architecture": "8-4-8-relu-linear",
        "trained_at": datetime.now(timezone.utc).isoformat(), "baseline_rows": len(data),
        "training_rows": split, "validation_rows": len(validation),
        "w1": model.coefs_[0].ravel().tolist(), "b1": model.intercepts_[0].tolist(),
        "w2": model.coefs_[1].ravel().tolist(), "b2": model.intercepts_[1].tolist(),
        "center": scaler.center_.tolist(), "scale": scaler.scale_.tolist(),
        "threshold": threshold,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    return {"model": str(output), "baseline_rows": len(data), "validation_rows": len(validation),
            "threshold": threshold}


def main() -> int:
    parser = argparse.ArgumentParser(description="Train ARGUS autoencoder from reviewed benign transitions")
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--max-rows", type=int, default=100_000)
    args = parser.parse_args()
    print(json.dumps(train(args.database, args.output, max_rows=args.max_rows), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
