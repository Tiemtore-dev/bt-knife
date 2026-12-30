"""Téléchargement en streaming parallèle + extraction sélective + contrôle SHA-256 de CERT r4.2.

Pourquoi en streaming :
- L'archive `r4.2.tar.bz2` pèse 4,82 Go compressés (> 16 Go décompressés avec `http.csv`).
- En streamant 8 plages HTTP parallèles dans l'ordre vers `tar -xjf - --exclude='r4.2/http.csv'`,
  on extrait `logon.csv` (58 Mo), `device.csv` (29 Mo), `file.csv` (193 Mo), `email.csv` (1,36 Go),
  `psychometric.csv` et `LDAP/` (~1,65 Go total) sans jamais saturer le disque local.
- L'empreinte SHA-256 officielle CMU KiltHub est vérifiée sur l'intégralité du flux.
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

URL = "https://ndownloader.figshare.com/files/24856766"
EXPECTED_SIZE = 4_824_293_977  # sera confirmé via Content-Range
EXPECTED_SHA256 = "586446b00e83ce5cdabf9dc889b0b6e7a9f44556cee3c03d39445d790122556c"
CHUNK_SIZE = 16 * 1024 * 1024  # 16 Mo (sature le lien sans surcharge de redirection)
WORKERS = 2
MAX_RETRIES = 8

DEST = Path(__file__).resolve().parent / "data" / "cert"


def probe_size(url: str) -> tuple[str, int]:
    """Résout la redirection S3 et récupère la taille exacte via Range: bytes=0-0."""
    req = urllib.request.Request(url, headers={"Range": "bytes=0-0", "User-Agent": "bt-knife-ueba/1.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        cr = r.headers.get("Content-Range", "")
        if "/" in cr:
            total = int(cr.rsplit("/", 1)[1])
        else:
            raise RuntimeError(f"Content-Range manquant : {cr!r}")
        return r.geturl(), total


def fetch_chunk(url: str, fallback_url: str, start: int, end: int) -> bytes:
    """Télécharge une plage `[start, end]` avec reprises et rafraîchissement si URL expirée."""
    last_err: Exception | None = None
    cur_url = url
    for attempt in range(MAX_RETRIES):
        try:
            req = urllib.request.Request(
                cur_url,
                headers={"Range": f"bytes={start}-{end}", "User-Agent": "bt-knife-ueba/1.0"},
            )
            with urllib.request.urlopen(req, timeout=120) as r:
                data = r.read()
            expected = end - start + 1
            if len(data) != expected:
                raise IOError(f"Taille incomplète {len(data)} != {expected}")
            return data
        except Exception as e:
            last_err = e
            # Re-résoudre via l'URL Figshare d'origine si le lien présigné S3 expire
            cur_url = fallback_url
            time.sleep(min(2 ** attempt, 20))
    raise RuntimeError(f"Échec plage {start}-{end} après {MAX_RETRIES} essais : {last_err}")


def main() -> int:
    DEST.mkdir(parents=True, exist_ok=True)
    print("Résolution de l'URL et taille exacte de CERT r4.2.tar.bz2...", flush=True)
    resolved_url, total = probe_size(URL)
    print(f"Taille exacte : {total / 1e9:.3f} Go ({total} octets)", flush=True)

    # Extraire `answers.tar.bz2` r4.2 si absent
    ans_dir = DEST / "answers"
    if not (ans_dir / "insiders.csv").exists():
        subprocess.run(
            ["tar", "-xjf", str(DEST / "answers.tar.bz2"), "-C", str(DEST)],
            check=True,
        )
        print("Vérité terrain `answers/` extraite.", flush=True)

    tar_cmd = [
        "tar", "-xjf", "-",
        "--exclude=r4.2/http.csv",
        "-C", str(DEST),
    ]
    proc = subprocess.Popen(tar_cmd, stdin=subprocess.PIPE)
    assert proc.stdin is not None

    sha = hashlib.sha256()
    t0 = time.time()
    written = 0
    ranges = [(s, min(s + CHUNK_SIZE - 1, total - 1)) for s in range(0, total, CHUNK_SIZE)]
    n_chunks = len(ranges)

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as ex:
            # Fenêtre glissante stricte : soumet au plus WORKERS plages en avance
            pending: dict[int, concurrent.futures.Future[bytes]] = {}
            next_submit = 0
            for idx in range(n_chunks):
                while next_submit < n_chunks and len(pending) < WORKERS * 2:
                    s, e = ranges[next_submit]
                    # Utiliser URL d'origine si le lien présigné approche l'expiration (15 min)
                    u = URL if (time.time() - t0 > 900) else resolved_url
                    pending[next_submit] = ex.submit(fetch_chunk, u, URL, s, e)
                    next_submit += 1
                fut = pending.pop(idx)
                data = fut.result()
                sha.update(data)
                proc.stdin.write(data)
                written += len(data)
                if (idx + 1) % 16 == 0 or idx + 1 == n_chunks:
                    dt = time.time() - t0
                    speed = written / max(dt, 1e-6) / 1e6
                    pct = 100.0 * written / total
                    eta = (total - written) / max(written / max(dt, 1e-6), 1.0)
                    print(
                        f"  [{idx+1:3d}/{n_chunks}] {pct:5.1f}% | {written/1e9:.2f}/{total/1e9:.2f} Go | "
                        f"{speed:.2f} Mo/s | ETA {eta/60:.1f} min",
                        flush=True,
                    )
    except Exception:
        proc.stdin.close()
        proc.terminate()
        raise
    finally:
        if not proc.stdin.closed:
            proc.stdin.close()

    rc = proc.wait()
    digest = sha.hexdigest()
    print(f"tar exit={rc} | SHA-256={digest}", flush=True)
    if digest != EXPECTED_SHA256:
        raise RuntimeError(f"SHA-256 INVALIDE : {digest} != {EXPECTED_SHA256}")
    if rc != 0:
        raise RuntimeError(f"tar a échoué avec code {rc}")
    (DEST / "r4.2_verified.sha256").write_text(f"{digest}  r4.2.tar.bz2 (streamed, http.csv excluded)\n", encoding="utf-8")
    print("SUCCÈS : CERT r4.2 vérifié et extrait dans", DEST / "r4.2", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
