#!/usr/bin/env python3
"""Install Donzark from its source checkout on Windows, macOS or Linux."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import venv

from donzark.core.web_build import build_lock, ensure_frontend, find_npm


ROOT = Path(__file__).resolve().parent
BACKEND = ROOT / "donzark"
FRONTEND = ROOT / "donzark-web"
ENVIRONMENT = BACKEND / ".venv"
WINDOWS = os.name == "nt"
BIN = ENVIRONMENT / ("Scripts" if WINDOWS else "bin")
PYTHON = BIN / ("python.exe" if WINDOWS else "python")
ENGINES = ("utils_rs", "cache_rs", "log_analyzer_rs", "ioc_export_rs", "sigma_rs", "snort_rs")


def install(*, full: bool, build_web: bool, environment: dict[str, str]) -> None:
    if sys.version_info < (3, 10):
        raise RuntimeError("Donzark needs Python 3.10 or later.")
    if not all(shutil.which(program) for program in ("rustc", "cargo")):
        raise RuntimeError("Install Rust and Cargo and add both to PATH before building Donzark.")
    if build_web:
        find_npm()

    with build_lock(ENVIRONMENT / ".setup.lock"):
        if not PYTHON.is_file():
            venv.EnvBuilder(with_pip=True).create(ENVIRONMENT)
        subprocess.run([PYTHON, "-m", "ensurepip"], check=True, env=environment)

        package = ".[full]" if full else "."
        subprocess.run(
            [PYTHON, "-m", "pip", "install", "-e", package, "maturin", "scapy>=2.5", "yara-python>=4.3"],
            cwd=BACKEND,
            env=environment,
            check=True,
        )
        maturin = BIN / ("maturin.exe" if WINDOWS else "maturin")
        for engine in ENGINES:
            subprocess.run(
                [maturin, "develop", "--release", "--locked"],
                cwd=BACKEND / "engines" / engine,
                env=environment,
                check=True,
            )

        subprocess.run(
            [PYTHON, "-c", "from api.app import run_cli; import log_analyzer_rs, scapy, sigma_rs, snort_rs, yara"],
            cwd=BACKEND,
            env=environment,
            check=True,
        )
        if build_web:
            ensure_frontend(FRONTEND)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--serve", action="store_true", help="Start the installed server on 127.0.0.1:8000.")
    options.add_argument("--cli-only", action="store_true", help="Install the CLI without building the web interface.")
    parser.add_argument("--full", action="store_true", help="Install the optional file triage dependencies.")
    args = parser.parse_args()
    if args.serve and args.full:
        parser.error("--full is an installation option and cannot be used with --serve.")

    environment = os.environ.copy()
    for name in ("CONDA_PREFIX", "PYTHONHOME", "PYTHONPATH"):
        environment.pop(name, None)
    environment["VIRTUAL_ENV"] = str(ENVIRONMENT)
    environment["PATH"] = os.pathsep.join((str(BIN), os.environ.get("PATH", os.defpath)))

    try:
        if args.serve:
            launcher = BIN / ("donzark-api.exe" if WINDOWS else "donzark-api")
            if not launcher.is_file():
                raise RuntimeError("Run python setup_donzark.py once to install Donzark.")
            return subprocess.run([launcher], cwd=BACKEND, env=environment).returncode

        install(full=args.full, build_web=not args.cli_only, environment=environment)
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"Donzark setup: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130

    if args.cli_only:
        cli = BIN / ("donzark.exe" if WINDOWS else "donzark")
        prefix = ".\\" if WINDOWS else "./"
        print(f"Donzark CLI is ready. From the repository root, run: {prefix}{cli.relative_to(ROOT)} --help")
    else:
        print("Donzark is ready. Start it with: python setup_donzark.py --serve")
    return 0


if __name__ == "__main__":
    sys.exit(main())
