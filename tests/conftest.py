"""Shared fixtures for the network-intrusion test suite."""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from network_intrusion.data import load_data


@pytest.fixture(scope="session")
def data():
    return load_data()


@pytest.fixture(scope="session")
def sample(data):
    train, _ = data
    parts = [
        group.sample(n=min(len(group), 800), random_state=42)
        for _, group in train.groupby("attack_category")
    ]
    return pd.concat(parts).sample(frac=1, random_state=42).reset_index(drop=True)


@pytest.fixture(scope="session")
def small_sample(sample):
    return sample.sample(n=1200, random_state=7).reset_index(drop=True)
