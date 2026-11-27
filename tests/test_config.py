import itertools

from network_intrusion.config import (
    ATTACK_CATEGORIES,
    ATTACK_TYPES,
    CATEGORICAL_FEATURES,
    ENGINEERED,
    FEATURES,
    NUMERIC_FEATURES,
    RAW_FEATURES,
    RISK_TIERS,
)


def test_features_are_unique_and_disjoint():
    assert len(FEATURES) == len(set(FEATURES))
    assert set(NUMERIC_FEATURES).isdisjoint(CATEGORICAL_FEATURES)


def test_raw_feature_count_and_groups():
    assert len(RAW_FEATURES) == 41
    assert len(NUMERIC_FEATURES) == 52
    assert len(ENGINEERED) == 14
    assert len(CATEGORICAL_FEATURES) == 3


def test_attack_categories_are_complete():
    assert ATTACK_CATEGORIES == ["Normal", "DoS", "Probe", "R2L", "U2R"]
    assert ATTACK_TYPES == ["DoS", "Probe", "R2L", "U2R"]


def test_risk_tiers_are_contiguous():
    assert RISK_TIERS[0][1] == 0.0
    assert RISK_TIERS[-1][2] >= 1.0
    for previous, current in itertools.pairwise(RISK_TIERS):
        assert previous[2] == current[1]
