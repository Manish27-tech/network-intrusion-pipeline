"""Candidate models, selection, calibration and attack-type classification."""

from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, ClassifierMixin
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold, cross_validate, train_test_split
from sklearn.pipeline import Pipeline

from .config import (
    ATTACK_TYPES,
    CATEGORY_TARGET,
    CV_FOLDS,
    RANDOM_STATE,
    SELECT_SAMPLE,
    TARGET,
)
from .features import build_preprocessor, model_input


def candidate_models() -> dict:
    return {
        "logistic_regression": LogisticRegression(
            C=1.0,
            max_iter=2000,
            class_weight="balanced",
            random_state=RANDOM_STATE,
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=220,
            min_samples_leaf=2,
            max_features="sqrt",
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=RANDOM_STATE,
        ),
        "extra_trees": ExtraTreesClassifier(
            n_estimators=220,
            min_samples_leaf=2,
            max_features="sqrt",
            class_weight="balanced",
            n_jobs=-1,
            random_state=RANDOM_STATE,
        ),
        "hist_gradient_boosting": HistGradientBoostingClassifier(
            max_iter=140,
            learning_rate=0.08,
            max_leaf_nodes=31,
            l2_regularization=0.1,
            early_stopping=True,
            validation_fraction=0.1,
            random_state=RANDOM_STATE,
        ),
    }


def build_pipeline(estimator) -> Pipeline:
    return Pipeline([("preprocess", build_preprocessor()), ("model", estimator)])


def sample_for_selection(
    train: pd.DataFrame,
    sample_size: int = SELECT_SAMPLE,
    seed: int = RANDOM_STATE,
) -> pd.DataFrame:
    if len(train) <= sample_size:
        return train.copy()
    sample, _ = train_test_split(
        train,
        train_size=sample_size,
        stratify=train[CATEGORY_TARGET],
        random_state=seed,
    )
    return sample.reset_index(drop=True)


def select_model(
    train: pd.DataFrame,
    folds: int = CV_FOLDS,
    sample_size: int = SELECT_SAMPLE,
    seed: int = RANDOM_STATE,
) -> tuple[str, pd.DataFrame]:
    sample = sample_for_selection(train, sample_size=sample_size, seed=seed)
    inputs = model_input(sample)
    labels = sample[TARGET].to_numpy()
    splitter = StratifiedKFold(n_splits=folds, shuffle=True, random_state=seed)

    rows = []
    for name, estimator in candidate_models().items():
        pipeline = build_pipeline(estimator)
        scores = cross_validate(
            pipeline,
            inputs,
            labels,
            cv=splitter,
            scoring=("average_precision", "roc_auc", "f1", "balanced_accuracy"),
            n_jobs=1,
        )
        rows.append(
            {
                "model": name,
                "pr_auc_mean": float(scores["test_average_precision"].mean()),
                "pr_auc_std": float(scores["test_average_precision"].std()),
                "roc_auc_mean": float(scores["test_roc_auc"].mean()),
                "roc_auc_std": float(scores["test_roc_auc"].std()),
                "f1_mean": float(scores["test_f1"].mean()),
                "balanced_accuracy_mean": float(scores["test_balanced_accuracy"].mean()),
            }
        )

    comparison = pd.DataFrame(rows).sort_values("pr_auc_mean", ascending=False).reset_index(drop=True)
    return str(comparison.loc[0, "model"]), comparison


def fit_model(name: str, train: pd.DataFrame) -> Pipeline:
    pipeline = build_pipeline(candidate_models()[name])
    pipeline.fit(model_input(train), train[TARGET].to_numpy())
    return pipeline


def fit_attack_type_model(train: pd.DataFrame) -> Pipeline:
    attacks = train[train[TARGET] == 1]
    estimator = HistGradientBoostingClassifier(
        max_iter=160,
        learning_rate=0.07,
        max_leaf_nodes=31,
        l2_regularization=0.1,
        early_stopping=True,
        validation_fraction=0.1,
        random_state=RANDOM_STATE,
    )
    pipeline = build_pipeline(estimator)
    pipeline.fit(model_input(attacks), attacks[CATEGORY_TARGET].to_numpy())
    return pipeline


class IsotonicCalibrator(ClassifierMixin, BaseEstimator):
    """Wrap a fitted binary model with isotonic calibration on a validation split."""

    def __init__(self, model):
        self.model = model
        self.calibrator = IsotonicRegression(out_of_bounds="clip")
        self.classes_ = np.array([0, 1])

    def fit(self, inputs, labels):
        raw = self.model.predict_proba(inputs)[:, 1]
        self.calibrator.fit(raw, labels)
        return self

    def predict_proba(self, inputs):
        raw = self.model.predict_proba(inputs)[:, 1]
        calibrated = np.clip(self.calibrator.predict(raw), 0.0, 1.0)
        return np.column_stack([1.0 - calibrated, calibrated])

    def predict(self, inputs):
        return (self.predict_proba(inputs)[:, 1] >= 0.5).astype(int)


def predict_attack_type(model: Pipeline, frame: pd.DataFrame) -> np.ndarray:
    return model.predict(model_input(frame))


def attack_type_probabilities(model: Pipeline, frame: pd.DataFrame) -> np.ndarray:
    return model.predict_proba(model_input(frame))


def save_model(model, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, path)
    return path


def load_model(path: str | Path):
    return joblib.load(path)


def category_labels() -> list[str]:
    return list(ATTACK_TYPES)
