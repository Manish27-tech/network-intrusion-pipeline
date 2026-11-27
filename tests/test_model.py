import numpy as np

from network_intrusion.config import ATTACK_TYPES, TARGET
from network_intrusion.features import model_input
from network_intrusion.model import (
    IsotonicCalibrator,
    attack_type_probabilities,
    build_pipeline,
    candidate_models,
    category_labels,
    fit_attack_type_model,
    fit_model,
    load_model,
    predict_attack_type,
    save_model,
    select_model,
)


def test_candidate_models_cover_four_families():
    assert set(candidate_models()) == {
        "logistic_regression",
        "random_forest",
        "extra_trees",
        "hist_gradient_boosting",
    }


def test_pipeline_fit_predict(small_sample):
    pipeline = build_pipeline(candidate_models()["logistic_regression"])
    pipeline.fit(model_input(small_sample), small_sample[TARGET])
    probabilities = pipeline.predict_proba(model_input(small_sample))
    assert probabilities.shape == (len(small_sample), 2)
    assert np.allclose(probabilities.sum(axis=1), 1.0)


def test_select_model_ranks_by_pr_auc(sample):
    best, comparison = select_model(sample, folds=2, sample_size=1500, seed=13)
    assert best == comparison.iloc[0]["model"]
    assert len(comparison) == 4
    assert comparison["pr_auc_mean"].is_monotonic_decreasing


def test_calibration_and_persistence(small_sample, tmp_path):
    model = fit_model("logistic_regression", small_sample)
    calibrated = IsotonicCalibrator(model).fit(
        model_input(small_sample), small_sample[TARGET].to_numpy()
    )
    before = calibrated.predict_proba(model_input(small_sample))[:, 1]
    path = save_model(calibrated, tmp_path / "model.joblib")
    restored = load_model(path)
    after = restored.predict_proba(model_input(small_sample))[:, 1]
    assert np.allclose(before, after)
    assert restored.predict(model_input(small_sample)).shape == (len(small_sample),)


def test_attack_type_model(sample):
    model = fit_attack_type_model(sample)
    attacks = sample[sample[TARGET] == 1]
    predictions = predict_attack_type(model, attacks)
    probabilities = attack_type_probabilities(model, attacks)
    assert set(predictions).issubset(set(ATTACK_TYPES))
    assert probabilities.shape[0] == len(attacks)
    assert category_labels() == ATTACK_TYPES
