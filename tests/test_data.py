import pandas as pd

from network_intrusion.data import (
    ATTACK_MAP,
    clean_frame,
    dataset_summary,
    median_template,
    save_processed,
    split_validation,
)


def test_official_shapes(data):
    train, test = data
    assert len(train) == 125973
    assert len(test) == 22544
    assert train["split"].eq("train").all()
    assert test["split"].eq("test").all()


def test_category_mapping(data):
    train, test = data
    assert set(train["attack_category"]) == {"Normal", "DoS", "Probe", "R2L", "U2R"}
    assert set(test["attack_category"]).issubset({"Normal", "DoS", "Probe", "R2L", "U2R"})
    assert ATTACK_MAP["neptune"] == "DoS"
    assert ATTACK_MAP["satan"] == "Probe"
    assert ATTACK_MAP["guess_passwd"] == "R2L"
    assert ATTACK_MAP["buffer_overflow"] == "U2R"
    assert (train["attack"] == (train["attack_category"] != "Normal")).all()


def test_unknown_label_is_rejected(sample):
    edited = sample.head(5).copy()
    edited.loc[edited.index[0], "label"] = "mystery"
    try:
        clean_frame(edited)
    except ValueError as error:
        assert "unknown attack labels" in str(error)
    else:
        raise AssertionError("expected ValueError")


def test_validation_split_is_stratified(data):
    train, _ = data
    fit, validation = split_validation(train)
    assert len(fit) + len(validation) == len(train)
    assert 0.14 < len(validation) / len(train) < 0.16
    assert set(validation["attack_category"]) == {"Normal", "DoS", "Probe", "R2L", "U2R"}


def test_novelty_is_computed_on_test(data):
    train, test = data
    assert set(train["unseen_attack"]) == {"Normal", "Known"}
    assert "Novel" in set(test["unseen_attack"])
    assert (test.loc[test["attack"] == 0, "unseen_attack"] == "Normal").all()


def test_summary_and_template(data):
    train, test = data
    summary = dataset_summary(pd.concat([train, test], ignore_index=True))
    assert summary["rows"] == 148517
    assert summary["features"] == 41
    assert summary["attacks"] > 0
    assert summary["novel_attacks"] > 0
    assert summary["categories"]["Normal"] > 0

    template = median_template(train)
    assert len(template) == 41
    assert "attack" not in template
    assert isinstance(template["src_bytes"], float)


def test_save_processed_roundtrip(sample, tmp_path):
    path = save_processed(sample, tmp_path / "processed.csv")
    restored = pd.read_csv(path)
    assert len(restored) == len(sample)
    assert "attack" in restored.columns
