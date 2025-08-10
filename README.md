# SilentGuard

> `pip install silentguard` — detect silent failures and unexpected runtime side effects.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

---

## Installation

```bash
pip install silentguard
```

## Quick Start

```python
from silentguard import guard

@guard()
def process_data():
    try:
        result = risky_operation()
    except Exception:
        pass  # SilentGuard flags this
```

## Status

Work in progress — see CHANGELOG.md for details.

## License

MIT — see [LICENSE](LICENSE).
