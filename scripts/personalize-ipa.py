#!/usr/bin/env python3
"""Personalize an unsigned b1tch4t IPA with the local private mesh profile.

Usage: python3 scripts/personalize-ipa.py INPUT.ipa OUTPUT.ipa

Reads the gitignored <repo>/bitchat/PrivateMesh.json, validates it exactly like
PrivateMeshConfig in BLEService.swift, and writes a LOCAL copy of the IPA with the
profile added as Payload/bitchat.app/PrivateMesh.json. The profile is never printed.
The output must not exist and must live outside the repository; it is created 0600.
"""
import json
import os
import plistlib
import re
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import NoReturn

REPO = Path(__file__).resolve().parent.parent
PROFILE = REPO / "bitchat" / "PrivateMesh.json"
APP = "Payload/bitchat.app/"
BUNDLE_ID = "chat.b1tch4t"

KEYS = {"service_uuid", "characteristic_uuid", "mesh_id"}
STOCK = {
    "f47b5e2d-4a9e-4c5a-9b3f-8e1d2c3a4b5a",
    "f47b5e2d-4a9e-4c5a-9b3f-8e1d2c3a4b5c",
    "a1b2c3d4-e5f6-4a5b-8c9d-0e1f2a3b4c5d",
}
UUID4 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def die(msg: str) -> NoReturn:
    sys.exit(f"personalize-ipa: {msg}")


def load_profile():
    """Return the validated, lowercased profile; error text never includes values."""
    try:
        fd = os.open(PROFILE, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            raw = json.loads(f.read().decode("utf-8"))
    except FileNotFoundError:
        die("bitchat/PrivateMesh.json not found")
    except (OSError, ValueError):
        die("bitchat/PrivateMesh.json is unreadable or not valid JSON")
    if (not isinstance(raw, dict) or set(raw) != KEYS
            or not all(isinstance(v, str) for v in raw.values())):
        die("PrivateMesh.json must hold exactly service_uuid, characteristic_uuid, mesh_id as strings")
    prof = {k: raw[k].lower() for k in sorted(KEYS)}
    vals = list(prof.values())
    if not all(UUID4.fullmatch(v) for v in vals):
        die("PrivateMesh.json values must be canonical UUIDv4")
    if len(set(vals)) != len(vals) or set(vals) & STOCK:
        die("PrivateMesh.json values must be distinct and non-stock")
    return prof


def check_ipa(zin):
    names = zin.namelist()
    if len(set(names)) != len(names):
        die("input IPA has duplicate entries")
    if any(n.rstrip("/").rsplit("/", 1)[-1].lower() == "privatemesh.json" for n in names):
        die("input IPA already contains a PrivateMesh.json")
    plist_name = APP + "Info.plist"
    if plist_name not in names:
        die(f"input IPA has no {plist_name}")
    try:
        info = plistlib.loads(zin.read(plist_name))
        bundle_id = info.get("CFBundleIdentifier")
    except (plistlib.InvalidFileException, ValueError, AttributeError):
        die("main Info.plist is unreadable")
    if bundle_id != BUNDLE_ID:
        die(f"main bundle identifier must be {BUNDLE_ID}")


def main():
    if len(sys.argv) != 3:
        sys.exit(f"usage: {sys.argv[0]} INPUT.ipa OUTPUT.ipa")
    src, dst = Path(sys.argv[1]), Path(sys.argv[2])
    if not src.is_file():
        die("input IPA not found")
    dst_abs = dst.parent.resolve() / dst.name
    if dst_abs.is_relative_to(REPO.resolve()):
        die("output must be outside the repository")
    if os.path.lexists(dst_abs):
        die("output already exists; refusing to overwrite")
    if not dst_abs.parent.is_dir():
        die("output directory does not exist")

    profile = load_profile()
    payload = json.dumps(profile, indent=2, sort_keys=True).encode() + b"\n"

    # Append to a private copy instead of recompressing the app and its extensions.
    try:
        with tempfile.NamedTemporaryFile(dir=dst_abs.parent) as tmp:
            with src.open("rb") as source, zipfile.ZipFile(source) as ipa:
                check_ipa(ipa)
                source.seek(0)
                shutil.copyfileobj(source, tmp, 1 << 20)
            with zipfile.ZipFile(tmp, "a") as output:
                output.writestr(APP + "PrivateMesh.json", payload)
            tmp.flush()
            with zipfile.ZipFile(tmp) as chk:
                if chk.testzip() is not None:
                    die("output archive failed integrity check")
            os.link(tmp.name, dst_abs)  # Publish atomically without overwriting.
    except FileExistsError:
        die("output already exists; refusing to overwrite")
    except zipfile.BadZipFile:
        die("input is not a valid IPA/zip")
    print(f"wrote {dst_abs} (mode 0600)")


if __name__ == "__main__":
    main()
