#!/usr/bin/env python3
"""Check the ELF headers, imported symbol versions and injected CLI entry point."""

import argparse
import os
from pathlib import Path
import re
import struct
import subprocess


def check_elf(path):
    with Path(path).open("rb") as file:
        header = file.read(64)
    if (len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01"
            or struct.unpack_from("<H", header, 18)[0] != 62):
        raise ValueError(f"{path} must be a little-endian x86-64 ELF")


def check_versions(path):
    versions = subprocess.check_output(
        ["readelf", "--wide", "--dynamic", "--version-info", str(path)],
        text=True, env={**os.environ, "LC_ALL": "C"})
    # Packed relative relocations need loader support even if all numbered
    # GLIBC symbol versions are below our baseline.
    if "(RELR)" in versions:
        raise ValueError(f"{path} uses DT_RELR, unsupported by glibc 2.31")
    needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", versions)
    forbidden = ("libcurl", "libssl", "libcrypto", "libstdc++")
    for lib in needed:
        if any(lib.startswith(prefix) for prefix in forbidden):
            raise ValueError(f"{path} dynamically links {lib} instead of bundling it statically")
    for prefix, limit in {"GLIBC": (2, 31), "GLIBCXX": (3, 4, 28), "CXXABI": (1, 3, 12)}.items():
        found = [tuple(map(int, version.split("."))) for version in
                 re.findall(r"Name: " + prefix + r"_([0-9.]+)", versions)]
        if found and max(found) > limit:
            raise ValueError(f"{path} requires {prefix}_{max(found)}, exceeding {limit}")
        if found:
            print(f"{path.name}: {prefix}_{'.'.join(map(str, max(found)))}")


def check_library_symbols(path):
    symbols = subprocess.check_output(
        ["nm", "-D", "--defined-only", str(path)],
        text=True, env={**os.environ, "LC_ALL": "C"})
    for required in ("CloudRedirect_CliMain", "CR_GetVersion"):
        if not re.search(rf"\b{required}$", symbols, re.MULTILINE):
            raise ValueError(f"Missing exported {required}")
    leaked = re.findall(
        r"^[0-9a-fA-F]+\s+[A-Z]\s+((?:curl_|SSL_|OPENSSL_|CRYPTO_|EVP_)\S+)$",
        symbols, re.MULTILINE)
    if leaked:
        sample = ", ".join(leaked[:5])
        raise ValueError(f"{path} exports internal static library symbols: {sample}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    parser.add_argument("--cli", type=Path)
    args = parser.parse_args()
    try:
        for path in [args.library] + ([args.cli] if args.cli else []):
            check_elf(path)
            check_versions(path)
        check_library_symbols(args.library)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"ABI check failed: {error}\n")
    print("Steam Runtime x86-64 ABI check passed")


if __name__ == "__main__":
    main()
