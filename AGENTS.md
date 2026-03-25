# AGENTS.md

## Cursor Cloud specific instructions

### Overview

This is a single-file Python 3 CLI tool (`f5conf_to_haproxy.py`) that converts F5 BIG-IP load balancer configurations into HAProxy configuration files. It uses only the Python standard library (`re`, `os`) — no external dependencies.

### Running the application

```bash
python3 f5conf_to_haproxy.py
```

The script reads `f5config.conf` from the current working directory and writes `haproxy.cfg`. A sample `f5config.conf` must exist for the script to produce output; without it, the script prints an error and exits gracefully.

### Linting

```bash
flake8 f5conf_to_haproxy.py
pylint f5conf_to_haproxy.py
```

Dev lint tools (`flake8`, `pylint`) are installed via `pip3 install flake8 pylint` in the update script. Ensure `~/.local/bin` is on `PATH`.

### Known caveats

- The F5 config parser uses `[^}]` in its regex patterns, which means it only matches the first closing brace. Deeply nested F5 config blocks (multi-level `{ ... { ... } ... }`) will not be fully captured. The sample `f5config.conf` uses a flat member format (`10.0.2.10:8080 { address 10.0.2.10 }` on one line) to work with the existing regex.
- There are no automated tests in the repository. Verification is done by running the script and inspecting the generated `haproxy.cfg`.
