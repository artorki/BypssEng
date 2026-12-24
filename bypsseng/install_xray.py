"""Install the pinned Windows Xray archive into a fresh component directory."""

import argparse
import hashlib
import json
import os
import tempfile
import zipfile
from pathlib import Path


def install(archive, destination):
    manifest = json.loads(
        (Path(__file__).parent / "third_party" / "manifest.json").read_text(
            encoding="utf8"
        )
    )
    pins = {
        a["name"]: a
        for a in manifest["assets"]
        if a["name"] in {"xray", "geosite", "geoip"}
    }
    expected = {
        pins[k]["filename"]: pins[k]["sha256"] for k in ("xray", "geoip", "geosite")
    }
    expected["LICENSE"] = manifest["xray_license_sha256"]
    digest = pins["xray"]["archive_sha256"]
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError("Unexpected Xray archive digest")
        stream.seek(0)
        with zipfile.ZipFile(stream) as bundle:
            files = {name: bundle.read(name) for name in expected}
    if any(
        hashlib.sha256(body).hexdigest() != expected[name]
        for name, body in files.items()
    ):
        raise ValueError("Unexpected Xray component digest")
    if destination.exists():
        if all(
            (destination / k).is_file() and (destination / k).read_bytes() == v
            for k, v in files.items()
        ):
            return "Verified existing installation"
        raise FileExistsError(
            "Choose a new component directory to preserve existing files"
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as staging:
        folder = Path(staging) / "bin"
        folder.mkdir()
        for name, body in files.items():
            (folder / name).write_bytes(body)
        folder.rename(destination)
    return "Installed verified Xray components"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument(
        "--destination",
        type=Path,
        default=Path(os.getenv("BYPSSENG_BIN", Path(__file__).parent / "bin")),
    )
    args = parser.parse_args()
    print(install(args.archive, args.destination))
