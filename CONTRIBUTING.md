# Contributing

Issues and pull requests are welcome. This is a personal learning project.

## Development setup

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env    # optional: add API keys to enable enrichment/AI features
```

Run the app with `streamlit run app.py`.

## Before opening a pull request

Run the same checks CI runs:

```bash
ruff check .            # linting
python -m pytest -q     # test suite
```

- Add or update tests for behaviour you change, especially detection logic.
- **Never commit secrets.** Keys belong in `.env` (git-ignored), not in code or `.env.example`.
- Keep pull requests focused; one logical change each.

## Commit style

Short, imperative subject lines; explain the *why* in the body when it isn't obvious.
