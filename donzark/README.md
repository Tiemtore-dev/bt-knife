# `donzark/` — Donzark Core Python CLI, FastAPI REST API & 8 Rust Crates

This subdirectory contains the Python package, FastAPI backend, detection rule sets, and Cargo workspace (7 PyO3 Rust engines + shared `log_common` crate) for **Donzark**.

> **Central documentation** (to avoid drift between READMEs):
> - **English:** [../README.md](../README.md)
> - **Français :** [../README.fr.md](../README.fr.md)
> - **API & Web UI reference:** [../docs/API_AND_WEB.md](../docs/API_AND_WEB.md)
> - **Behavioral UEBA/RBA report:** [../behavioral_engine/RAPPORT_MODELES.md](../behavioral_engine/RAPPORT_MODELES.md)

## Quick commands

[Install from source](../README.md#3-installation--cross-platform-build) by running `python setup_donzark.py` from the repository root. Use the same script with `--serve` to start the installed server, or activate the Python environment and use these commands from this directory.

```bash
# CLI help, rules sync & system status
donzark --help
donzark update-rules
donzark status

# Start FastAPI REST API + React Web UI (http://127.0.0.1:8000/)
donzark-api
```

> The repository root groups the core package (`donzark/`), the React frontend (`donzark-web/`), the behavioral engine (`behavioral_engine/`), and documentation (`docs/`). All Python/Cargo commands run inside `donzark/`.
