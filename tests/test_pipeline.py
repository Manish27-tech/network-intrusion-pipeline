import numpy as np

from network_intrusion.pipeline import _jsonable, _split_summary


def test_split_summary_counts_match(data):
    train, test = data
    fit = train.iloc[: int(len(train) * 0.85)].reset_index(drop=True)
    validation = train.iloc[int(len(train) * 0.85) :].reset_index(drop=True)
    summary = _split_summary(fit, validation, test)
    assert summary["train_rows"] == len(fit)
    assert summary["val_rows"] == len(validation)
    assert summary["test_rows"] == len(test)
    assert summary["train_attacks"] + summary["val_attacks"] + summary["test_attacks"] == (
        fit["attack"].sum() + validation["attack"].sum() + test["attack"].sum()
    )


def test_jsonable_converts_numpy_and_nan():
    payload = {
        "integer": np.int64(4),
        "floating": np.float64(0.5),
        "nan": float("nan"),
        "nested": [np.bool_(True), {"value": np.float32(1.25)}],
    }
    cleaned = _jsonable(payload)
    assert cleaned["integer"] == 4
    assert cleaned["floating"] == 0.5
    assert cleaned["nan"] is None
    assert cleaned["nested"][0] is True
    assert cleaned["nested"][1]["value"] == 1.25
