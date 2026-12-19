# Contributing to NetworkGuard

Discuss proposed changes in an issue first. For sensitive findings, follow [the security policy](SECURITY.md).

Create a branch from main and use a virtual environment with Python 3.12. Run the following from the directory containing app.py.

```sh
python -m pip install -r requirements-dev.txt
python -m ruff check .
python -m pytest -q
```

For detector changes, include a positive example, a normal-traffic example and a threshold boundary test. Use synthetic input and mock external services. For UI changes, include a screenshot using a bundled demo and describe the steps to reproduce it.

Keep the pull request focused. Explain what changed, how you verified it and any effect on stored incidents or rules. Review the staged diff for credentials and personal data. The test suite requires no live network capture or API key.
