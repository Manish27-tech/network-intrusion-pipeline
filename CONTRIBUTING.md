# Contributing

Thanks for looking at the network-intrusion pipeline.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
python -m network_intrusion.pipeline
streamlit run dashboard/app.py
```

## Checks

```bash
ruff check src tests scripts dashboard
pytest
python -m network_intrusion.cli check
```

## Guidelines

- Keep the official KDDTrain+ and KDDTest+ files separate.
- Add derived features in `features.py`.
- Do not tune the threshold on the official test split.
- Report known and novel attack performance separately.
- Update `docs/POLICY.md` if the cost ratio or recall floor changes.
- Commit generated artifacts with the code that produced them.
