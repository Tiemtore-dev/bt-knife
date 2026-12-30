# `bt-knife/` — Donzark Core Python CLI, FastAPI REST API & 8 Rust Crates

This subdirectory contains the Python package, FastAPI backend, detection rule sets, and Cargo workspace (7 PyO3 Rust engines + shared `log_common` crate) for **Donzark** *(formerly `bt-knife`)*.

> **Central documentation** (to avoid drift between READMEs):
> - **English:** [../README.md](../README.md)
> - **Français :** [../README.fr.md](../README.fr.md)
> - **API & Web UI reference:** [../docs/API_AND_WEB.md](../docs/API_AND_WEB.md)
> - **Behavioral UEBA/RBA report:** [../behavioral_engine/RAPPORT_MODELES.md](../behavioral_engine/RAPPORT_MODELES.md)

## Quick commands (from this directory)

```bash
# CLI help, rules sync & system status
python main.py -h
python main.py update-rules
python main.py status

# Start FastAPI REST API + React Web UI (http://127.0.0.1:8000/)
python main.py serve
```

> Why is there a `bt-knife/bt-knife/` nesting? The repository root groups the core package (`bt-knife/`), the React frontend (`bt-knife-web/`), the behavioral engine (`behavioral_engine/`), and documentation (`docs/`). All Python/Cargo commands run inside `bt-knife/`.
