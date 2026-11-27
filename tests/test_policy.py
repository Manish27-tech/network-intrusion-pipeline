import numpy as np
import pandas as pd

from network_intrusion.evaluate import score_frame
from network_intrusion.policy import (
    action_for_tier,
    choose_policy,
    feature_group_importance,
    novel_attack_summary,
    operational_slices,
    policy_curve,
)


def test_policy_curve_is_complete():
    rng = np.random.default_rng(3)
    labels = rng.integers(0, 2, 800)
    scores = np.clip(labels * 0.35 + rng.random(800) * 0.5, 0, 1)
    curve = policy_curve(labels, scores)
    assert len(curve) == 99
    assert (curve["missed_attacks"] >= 0).all()
    assert (curve["false_alarms"] >= 0).all()


def test_choose_policy_respects_recall_floor():
    rng = np.random.default_rng(4)
    labels = rng.integers(0, 2, 500)
    scores = np.clip(labels * 0.4 + rng.random(500) * 0.4, 0, 1)
    curve = policy_curve(labels, scores)
    chosen = choose_policy(curve, recall_floor=0.9, cost_multiplier=2.0)
    assert 0 < chosen["threshold"] < 1
    assert chosen["recall"] >= 0.9
    assert chosen["cost_per_1000"] <= 2.0 * curve["cost_per_1000"].min() + 1e-9


def test_feature_group_importance():
    importance = pd.DataFrame(
        {
            "feature": ["src_bytes", "duration", "count", "service", "log_dst_bytes"],
            "importance_mean": [0.01, 0.02, 0.03, 0.04, 0.05],
            "importance_std": [0.001, 0.002, 0.003, 0.004, 0.005],
        }
    )
    table = feature_group_importance(importance)
    assert len(table) == 6
    assert table["importance_mean"].sum() > 0


def test_operational_slices(sample):
    scores = np.linspace(0, 1, len(sample))
    scored = score_frame(sample, scores, 0.3)
    table = operational_slices(scored, "protocol_type")
    assert table["connections"].sum() == len(sample)
    assert {"flag_rate", "recall", "precision", "mean_score"}.issubset(table.columns)


def test_novel_attack_summary(sample):
    scores = np.linspace(0, 1, len(sample))
    scored = score_frame(sample, scores, 0.3)
    table = novel_attack_summary(scored)
    assert set(table["group"]).issubset({"Normal", "Known", "Novel"})
    assert table["connections"].sum() == len(sample)


def test_action_mapping():
    assert action_for_tier("Critical").startswith("Block")
    assert action_for_tier("Low").startswith("Allow")
    assert action_for_tier("unknown").startswith("Enrich")
