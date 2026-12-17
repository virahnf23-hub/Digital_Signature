#!/usr/bin/env python3
"""
Menyalakan 3 portal dengan SATU perintah, tetapi sebagai 3 PROSES TERPISAH:
- http://127.0.0.1:5001 -> portal_siswa.py
- http://127.0.0.1:5002 -> portal_penandatangan.py
- http://127.0.0.1:5003 -> portal_verifikasi.py

Hanya perintah menyalakannya yang satu. Tiap portal tetap aplikasi sendiri
(proses sendiri); satu portal berhenti tidak mematikan yang lain.
Ctrl+C menghentikan semuanya.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PORTAL = [
    ("Portal Siswa / OSIS", "portal_siswa.py", 5001),
    ("Portal Kepsek / Guru", "portal_penandatangan.py", 5002),
    ("Portal Verifikasi", "portal_verifikasi.py", 5003),
]


def main() -> None:
    proses = []
    for nama, skrip, port in PORTAL:
        p = subprocess.Popen([sys.executable, os.path.join(BASE_DIR, skrip)], cwd=BASE_DIR)
        proses.append((nama, port, p))
        print(f"  [AKTIF] {nama:<22} -> http://127.0.0.1:{port}  (PID {p.pid})")
        time.sleep(0.5)
    print("\nTekan Ctrl+C untuk menghentikan semua portal.")
    try:
        while proses:
            for item in list(proses):
                nama, port, p = item
                if p.poll() is not None:
                    print(f"  [MATI]  {nama} (:{port}) berhenti (kode {p.returncode}). Portal lain tetap jalan.")
                    proses.remove(item)
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nMenghentikan semua portal...")
    finally:
        for _, _, p in proses:
            if p.poll() is None:
                p.terminate()
        for _, _, p in proses:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()


if __name__ == "__main__":
    main()
