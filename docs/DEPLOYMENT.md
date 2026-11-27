# Deployment

## Local

```bash
pip install -e ".[dev]"
python -m network_intrusion.pipeline
streamlit run dashboard/app.py
```

## Docker

```bash
docker build -t network-intrusion .
docker run --rm -p 8501:8501 network-intrusion
```

## GitHub Pages

The static site is published from `docs/` on `main`. Re-run the pipeline after a data or model change and commit `docs/` and `artifacts/` together.

## Retraining checklist

1. Refresh `data/raw/KDDTrain+.txt` and `data/raw/KDDTest+.txt`.
2. Run `python -m network_intrusion.pipeline`.
3. Run `ruff check src tests scripts dashboard`.
4. Run `pytest`.
5. Run `python -m network_intrusion.cli check`.
6. Review known and novel attack recall separately.
7. Publish only if calibration and false-alarm burden are acceptable.

## Monitoring

- Score distribution by risk tier.
- Known versus novel attack recall.
- False-alarm burden on analysts.
- Feature-group importance drift.
- Attack-type confusion matrix drift.
- Cost ratio and recall-floor changes from SOC economics.
