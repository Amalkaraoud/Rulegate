"""Safe readers for untrusted text inputs: YAML without aliases, bounded sizes, strict UTF-8.

Rules arrive in pull requests, so their text is untrusted. ``yaml.safe_load``
already refuses arbitrary Python objects, but it accepts anchors and aliases: a
small file can describe a structure that grows exponentially once it is walked
(the "billion laughs" pattern), and pySigma walks every detection value. Rules,
manifests and configuration files never need aliases, so they are refused
outright: the YAML event stream is scanned first, and only an alias-free
document is constructed.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

MAX_YAML_BYTES = 1 << 20  # 1 MiB: far above any rule, manifest or configuration file


class UnsafeInputError(ValueError):
    """An input file is too large, not UTF-8, not valid YAML, or uses YAML aliases."""


def decode_utf8(data: bytes, *, source: str) -> str:
    """Decode UTF-8 (a leading BOM is tolerated); refuse other encodings with a clear message."""
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise UnsafeInputError(f"{source}: not valid UTF-8 (byte {exc.start})") from exc


def check_yaml_text(text: str, *, source: str = "<text>", max_bytes: int = MAX_YAML_BYTES) -> None:
    """Refuse oversized YAML and YAML that uses aliases, without constructing any object."""
    size = len(text.encode("utf-8"))
    if size > max_bytes:
        raise UnsafeInputError(f"{source}: {size} bytes exceeds the {max_bytes}-byte limit")
    try:
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(event, yaml.AliasEvent):
                line = event.start_mark.line + 1 if event.start_mark else "?"
                raise UnsafeInputError(f"{source}: YAML aliases are not allowed (line {line})")
    except yaml.YAMLError as exc:
        raise UnsafeInputError(f"{source}: invalid YAML ({exc})") from exc


def load_yaml_text(text: str, *, source: str = "<text>", max_bytes: int = MAX_YAML_BYTES) -> Any:
    """Parse YAML text safely: size limit, no aliases, no Python-specific tags."""
    check_yaml_text(text, source=source, max_bytes=max_bytes)
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:  # e.g. a !!python tag, which the safe loader refuses
        raise UnsafeInputError(f"{source}: invalid YAML ({exc})") from exc


def read_text_limited(path: str | Path, *, max_bytes: int = MAX_YAML_BYTES) -> str:
    """Read a UTF-8 text file (BOM tolerated), refusing files above ``max_bytes``.

    Line endings are translated to ``\\n`` as ``Path.read_text`` does, so a rule checked out
    with CRLF (Git's ``core.autocrlf`` on Windows) has the same text and SHA-256 as the same
    rule on Linux or at a Git revision.
    """
    p = Path(path)
    size = p.stat().st_size
    if size > max_bytes:
        raise UnsafeInputError(f"{p.name}: {size} bytes exceeds the {max_bytes}-byte limit")
    return decode_utf8(p.read_bytes(), source=p.name).replace("\r\n", "\n").replace("\r", "\n")


def load_yaml_file(path: str | Path, *, max_bytes: int = MAX_YAML_BYTES) -> Any:
    """Read and parse a YAML file safely (size limit, strict UTF-8, no aliases, no Python tags)."""
    p = Path(path)
    return load_yaml_text(read_text_limited(p, max_bytes=max_bytes), source=p.name, max_bytes=max_bytes)
