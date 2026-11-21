"""Download the official CSIC 2010 HTTP dataset raw files into data/raw/.

Dataset attribution:
    Carmen Torrano-Gimenez, Alejandro Perez-Villegas, and Gonzalo Alvarez (2010).
    "HTTP Dataset CSIC 2010." Spanish Research National Council (CSIC),
    Information Security Institute.

Usage:
    python src/download_csic.py
"""

from pathlib import Path
import sys
import urllib.request
import urllib.error

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = PROJECT_ROOT / "data" / "raw"

CSIC_FILES = {
    "normalTrafficTraining.txt": (
        "https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/"
        "master/OriginalDataSets/csic_2010/normalTrafficTraining.txt"
    ),
    "normalTrafficTest.txt": (
        "https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/"
        "master/OriginalDataSets/csic_2010/normalTrafficTest.txt"
    ),
    "anomalousTrafficTest.txt": (
        "https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/"
        "master/OriginalDataSets/csic_2010/anomalousTrafficTest.txt"
    ),
}


def download_file(url: str, dest: Path, timeout: int = 60) -> None:
    """Download a single file from url to dest using standard library urllib."""
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "CMPE253-Academic-WAF-Audit/1.0"},
    )
    tmp_path = dest.with_suffix(dest.suffix + ".part")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                raise RuntimeError(f"HTTP {resp.status} while downloading {url}")
            data = resp.read()
        if not data:
            raise RuntimeError(f"Empty response received for {url}")
        tmp_path.write_bytes(data)
        tmp_path.replace(dest)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def download_all(raw_dir: Path = RAW_DIR) -> dict:
    """Download all three CSIC 2010 raw traffic files if not already present."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    results = {}
    for filename, url in CSIC_FILES.items():
        dest = raw_dir / filename
        if dest.exists() and dest.stat().st_size > 0:
            size_mb = dest.stat().st_size / (1024 * 1024)
            print(f"[SKIP] {filename} already exists ({size_mb:.2f} MB)")
            results[filename] = {"path": str(dest), "bytes": dest.stat().st_size, "skipped": True}
            continue
        print(f"[DOWNLOAD] {filename} from {url} ...")
        download_file(url, dest)
        size_mb = dest.stat().st_size / (1024 * 1024)
        print(f"[OK] Saved {filename} ({size_mb:.2f} MB)")
        results[filename] = {"path": str(dest), "bytes": dest.stat().st_size, "skipped": False}
    return results


def main() -> int:
    try:
        download_all()
        return 0
    except urllib.error.URLError as exc:
        print(f"[ERROR] Network download failed: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
