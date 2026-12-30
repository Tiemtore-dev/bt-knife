"""Build the web console from a source checkout."""

from contextlib import contextmanager
import errno
from hashlib import sha256
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory


BUILD_STATE_DIR = ".donzark-build"


@contextmanager
def build_lock(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as lock:
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                raise
            raise RuntimeError("Another Donzark installation or build is already running. Retry when it finishes.") from exc
        yield


def find_npm() -> str:
    node = shutil.which("node")
    npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
    if not node or not npm:
        raise RuntimeError("Install Node.js 22.13 or later with npm and add both to PATH.")
    version = subprocess.check_output([node, "--version"], text=True).strip()
    match = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", version)
    if not match or tuple(map(int, match.groups())) < (22, 13, 0):
        raise RuntimeError("Donzark's web build needs Node.js 22.13 or later.")
    return npm


def _fingerprint(project: Path, inputs: list[Path]) -> str:
    digest = sha256()
    for file in sorted(inputs):
        digest.update(file.relative_to(project).as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(sha256(file.read_bytes()).digest())
    return digest.hexdigest()


def _matches_stamp(path: Path, fingerprint: str) -> bool:
    try:
        return path.read_text(encoding="ascii") == fingerprint
    except (FileNotFoundError, UnicodeDecodeError):
        return False


def _run_npm(npm: str, args: list[str], project: Path) -> None:
    # Windows npm uses a .cmd launcher. Arguments are fixed or generated locally.
    subprocess.run([npm, *args], cwd=project, check=True, shell=os.name == "nt")


def _build_web(npm: str, project: Path, state: Path, dist: Path) -> None:
    # Build beside dist so a failed build leaves the previous output available.
    with TemporaryDirectory(prefix="web-", dir=state) as temporary:
        staging = Path(temporary) / "output"
        _run_npm(npm, ["run", "build", "--", "--outDir", staging.relative_to(project).as_posix()], project)
        if not (staging / "index.html").is_file() or not (staging / "assets").is_dir():
            raise RuntimeError("The web build did not produce index.html and its assets.")

        previous = staging.with_name("previous")
        if dist.exists():
            dist.rename(previous)
        try:
            staging.rename(dist)
        except BaseException:
            if previous.exists():
                previous.rename(dist)
            raise


def ensure_frontend(project: Path, *, offline: bool = False) -> None:
    """Refresh the standard frontend build if the checkout sources have changed."""
    project = project.resolve()
    manifest = project / "package.json"
    if not manifest.is_file():
        return  # An installed API can run without the frontend checkout.

    state = project / BUILD_STATE_DIR
    dist = project / "dist"
    build_stamp = state / "frontend"
    dependencies_stamp = project / "node_modules" / ".donzark-dependencies"
    with build_lock(state / "frontend.lock"):
        dependencies = [manifest, project / "package-lock.json"]
        if (project / ".npmrc").is_file():
            dependencies.append(project / ".npmrc")
        dependencies_hash = _fingerprint(project, dependencies)

        configs = [project / "index.html", *project.glob("tsconfig*.json"), *project.glob("vite.config.*")]
        sources = [file for folder in ("src", "public") for file in (project / folder).rglob("*") if file.is_file()]
        env_files = [file for file in project.glob(".env*") if file.is_file()]
        build_hash = _fingerprint(project, [*dependencies, *configs, *sources, *env_files])
        if (dist / "index.html").is_file() and (dist / "assets").is_dir() and _matches_stamp(build_stamp, build_hash):
            return

        npm = find_npm()
        vite = project / "node_modules" / ".bin" / ("vite.cmd" if os.name == "nt" else "vite")
        if not vite.is_file() or not _matches_stamp(dependencies_stamp, dependencies_hash):
            args = ["ci", "--include=dev", "--no-audit", "--no-fund"]
            if offline:
                args.append("--offline")
            _run_npm(npm, args, project)
            dependencies_stamp.write_text(dependencies_hash, encoding="ascii")

        _build_web(npm, project, state, dist)
        build_stamp.write_text(build_hash, encoding="ascii")
