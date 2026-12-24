"""Build a portable Windows directory from an allowlisted source tree."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path

from bypsseng.install_xray import install

root = Path(__file__).resolve().parents[1]
dist = root / "dist"
version = tomllib.loads((root / "pyproject.toml").read_text("utf8"))["project"][
    "version"
]
label = f"BypssEng-{version}-windows-x64"


def build():
    if sys.platform != "win32" or sys.maxsize < 2**32:
        raise SystemExit("Requires Windows x64")
    dist.mkdir(exist_ok=True)
    final = dist / (label + ".zip")
    if final.exists():
        raise SystemExit("Release archive already exists")
    with tempfile.TemporaryDirectory(dir=dist) as temp:
        work = Path(temp)
        src = work / "src"
        src.mkdir()
        for name in (
            "windows_launcher.py",
            "BypssEng.py",
            "run_dashboard.py",
            "README.md",
            "OPERATIONS.md",
            "pyproject.toml",
        ):
            shutil.copy2(root / name, src / name)
        for path in (root / "bypsseng").rglob("*"):
            rel = path.relative_to(root)
            if not path.is_file() or set(rel.parts) & {
                "tests",
                "Data",
                "bin",
                "__pycache__",
            }:
                continue
            if path.suffix != ".py" and rel.as_posix() not in {
                "bypsseng/core/index.html",
                "bypsseng/third_party/manifest.json",
            }:
                continue
            (src / rel).parent.mkdir(exist_ok=True, parents=True)
            shutil.copy2(path, src / rel)
        env = dict(
            os.environ,
            PYINSTALLER_CONFIG_DIR=str(work / "cache"),
            PYTHONPATH="",
            PYTHONDONTWRITEBYTECODE="1",
            PYTHONUTF8="1",
        )
        env.pop("BYPSSENG_BIN", None)
        env.pop("BYPSSENG_DATA", None)

        def invoke(args, cwd=src):
            subprocess.run(args, cwd=cwd, env=env, check=True)

        invoke(
            [
                sys.executable,
                "-m",
                "PyInstaller",
                "--log-level",
                "ERROR",
                "--onedir",
                "--console",
                "--noupx",
                "--name",
                "BypssEng",
                "--distpath",
                str(work / "frozen"),
                "--workpath",
                str(work / "build"),
                "--add-data",
                "bypsseng/core/index.html:bypsseng/core",
                "--add-data",
                "bypsseng/third_party/manifest.json:bypsseng/third_party",
                "--hidden-import",
                "win32job",
                "--hidden-import",
                "win32timezone",
                "--exclude-module",
                "pytest",
                "--exclude-module",
                "numpy",
                "--exclude-module",
                "matplotlib",
                "--exclude-module",
                "torch",
                "--exclude-module",
                "tkinter",
                "--exclude-module",
                "IPython",
                "windows_launcher.py",
            ]
        )
        bundle = work / "frozen" / "BypssEng"
        pins = json.loads(
            (src / "bypsseng/third_party/manifest.json").read_text("utf8")
        )
        tag = next(a["version"] for a in pins["assets"] if a["name"] == "xray").lstrip(
            "v"
        )
        archive = (
            root / "bypsseng" / "Data" / f"xray-release-{tag}" / "Xray-windows-64.zip"
        )
        install(archive, bundle / "_internal" / "bypsseng" / "bin")
        invoke([str(bundle / "BypssEng.exe"), "--self-test"], bundle)
        invoke([str(bundle / "BypssEng.exe"), "--field", "--help"], bundle)
        invoke(
            [
                sys.executable,
                "-m",
                "pip",
                "wheel",
                "--no-index",
                "--disable-pip-version-check",
                "--no-deps",
                "--no-build-isolation",
                "-q",
                "--wheel-dir",
                str(work),
                ".",
            ]
        )
        wheel = next(work.glob("*.whl"))
        invoke(
            [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "--no-deps",
                "--no-index",
                "-q",
                "--target",
                str(work / "installed"),
                str(wheel),
            ]
        )
        install(archive, work / "installed" / "bypsseng" / "bin")
        invoke([sys.executable, "-B", "BypssEng.py", "--self-test"], work / "installed")
        shutil.copy2(src / "OPERATIONS.md", bundle)
        shutil.copy2(root / "validation" / "QUICKSTART.txt", bundle)
        with zipfile.ZipFile(
            work / "release.zip", "w", compression=zipfile.ZIP_DEFLATED, compresslevel=5
        ) as z:
            for path in sorted(bundle.rglob("*")):
                if path.is_file():
                    z.write(path, Path(label) / path.relative_to(bundle))
        for artifact in (work / "release.zip", wheel):
            with zipfile.ZipFile(artifact) as z:
                if z.testzip() or any(
                    Path(n).name
                    in {
                        "cnfg.json",
                        "telemetry.db",
                        "state.json",
                        "network_report.json",
                    }
                    or "bypsseng/Data/" in n
                    for n in z.namelist()
                ):
                    raise RuntimeError("Archive validation failed")
        shutil.copy2(wheel, dist)
        (work / "release.zip").rename(final)
        hashes = []
        for artifact in (final, dist / wheel.name):
            with artifact.open("rb") as stream:
                hashes.append(
                    f"{hashlib.file_digest(stream, 'sha256').hexdigest()}  {artifact.name}"
                )
        (dist / (label + ".sha256")).write_text(
            "\n".join(hashes) + "\n", encoding="ascii"
        )
        print("\n".join(hashes))


if __name__ == "__main__":
    build()
