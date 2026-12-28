"""Deterministic Bitcoin Core subsystem checklist router and layered Markdown loader."""

from __future__ import annotations

import importlib.resources
import re
import stat
from collections.abc import Iterable
from pathlib import Path

from bitcoin_review_bot.fs_utils import is_symlink_or_reparse
from bitcoin_review_bot.models import DiffPayload

MAX_CHECKLIST_FILE_BYTES = 64_000

DOMAIN_CHECKLIST_IDS: tuple[str, ...] = (
    "consensus_script",
    "p2p_mempool",
    "wallet_keys_db",
    "crypto_secp256k1",
    "state_durability",
    "concurrency_ipc",
    "public_contract_rpc",
    "qt_gui_lifetimes",
    "build_ci_guix",
)
FALLBACK_CHECKLIST_ID = "general"
ALL_CHECKLIST_IDS: tuple[str, ...] = (*DOMAIN_CHECKLIST_IDS, FALLBACK_CHECKLIST_ID)
RECOGNIZED_CHECKLIST_FILENAMES: frozenset[str] = frozenset(f"{cid}.md" for cid in ALL_CHECKLIST_IDS)

_STATIC_ANALYSIS_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])"
    r"("
    r"(?:src|test|doc|cmake|depends|ci|contrib)/[A-Za-z0-9_./-]+\.[A-Za-z0-9]+"
    r"|(?:[A-Za-z0-9_.-]+/)*CMakeLists\.txt"
    r"|(?:[A-Za-z0-9_.-]+/)*Makefile(?:\.[A-Za-z0-9_.-]+)?"
    r")"
    r"(?=[:\s`\",)\]'>]|$)"
)
_BLAST_RADIUS_SECTION_RE = re.compile(
    r"(?i)^###[ \t]+Build-Flag Blast Radius\b.*?(?=^#{1,3}[ \t]+|\Z)",
    re.DOTALL | re.MULTILINE,
)


class ChecklistLoadError(ValueError):
    """Raised when configured private checklists_dir or a checklist file fails fail-closed validation."""


def _normalize_path(raw: str) -> str:
    norm = raw.replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _compile_pattern(pattern: str) -> re.Pattern[str]:
    """Compile a repo-relative path matcher (trailing '/' = dir prefix; '*' = within-segment wildcard)."""
    if pattern.endswith("/"):
        return re.compile(r"^" + re.escape(pattern))
    parts = [re.escape(part) for part in pattern.split("*")]
    return re.compile(r"^" + r"[^/]*".join(parts) + r"$")


def _build_domain_matchers() -> dict[str, tuple[re.Pattern[str], ...]]:
    raw_specs: dict[str, tuple[str, ...]] = {
        "consensus_script": (
            "src/consensus/",
            "src/script/",
            "src/validation*",
            "src/primitives/",
            "src/pow.*",
            "src/kernel/",
            "src/coins.*",
            "src/txdb.*",
            "src/uint256.*",
            "src/arith_uint256.*",
        ),
        "p2p_mempool": (
            "src/net*",
            "src/node/txdownload*",
            "src/node/peerman*",
            "src/txmempool*",
            "src/policy/",
            "src/txgraph*",
            "src/txorphanage*",
            "src/addrman*",
            "src/addrdb*",
            "src/banman*",
            "src/i2p*",
            "src/torcontrol*",
            "src/protocol*",
            "src/headerssync*",
            "src/blockencodings*",
        ),
        "wallet_keys_db": (
            "src/wallet/",
            "src/key*",
            "src/pubkey*",
            "src/psbt*",
            "src/outputtype*",
            "src/addresstype*",
            "src/signet*",
            "src/descriptor*",
            "src/script/descriptor*",
        ),
        "crypto_secp256k1": (
            "src/crypto/",
            "src/secp256k1/",
            "src/bip324*",
            "src/random*",
            "src/support/cleanse*",
            "src/support/allocators/secure*",
            "src/support/lockedpool*",
            "src/key*",
            "src/pubkey*",
            "src/musig*",
        ),
        "state_durability": (
            "src/validation*",
            "src/coins*",
            "src/txdb*",
            "src/dbwrapper*",
            "src/flatfile*",
            "src/undo*",
            "src/node/blockstorage*",
            "src/node/chainstate*",
            "src/node/utxo_snapshot*",
            "src/index/",
            "src/txmempool*",
            "src/wallet/walletdb*",
            "src/wallet/sqlite*",
            "src/wallet/bdb*",
        ),
        "concurrency_ipc": (
            "src/sync*",
            "src/threadsafety*",
            "src/scheduler*",
            "src/util/thread*",
            "src/ipc/",
            "src/interfaces/",
            "src/init*",
            "src/httpserver*",
            "src/validationinterface*",
            "src/net*",
            "src/node/",
        ),
        "public_contract_rpc": (
            "src/rpc/",
            "src/wallet/rpc/",
            "src/rest*",
            "src/common/args*",
            "src/init*",
            "src/bitcoin-*.cpp",
            "src/bitcoind.cpp",
            "src/bitcoin.cpp",
            "src/node/interface_ui*",
            "src/zmq/",
            "doc/REST-interface.md",
            "doc/JSON-RPC-interface.md",
            "doc/release-notes*",
            "doc/release-notes/",
        ),
        "qt_gui_lifetimes": (
            "src/qt/",
        ),
        "build_ci_guix": (
            "cmake/",
            "depends/",
            "ci/",
            "contrib/guix/",
            "contrib/devtools/",
            "contrib/macdeploy/",
        ),
    }
    return {
        domain_id: tuple(_compile_pattern(pat) for pat in patterns)
        for domain_id, patterns in raw_specs.items()
    }


_DOMAIN_MATCHERS: dict[str, tuple[re.Pattern[str], ...]] = _build_domain_matchers()


def _matches_build_ci_guix(norm_path: str) -> bool:
    for pat in _DOMAIN_MATCHERS["build_ci_guix"]:
        if pat.match(norm_path):
            return True
    basename = norm_path.rsplit("/", 1)[-1]
    if basename == "CMakeLists.txt" or basename.startswith("Makefile"):
        return True
    if norm_path.endswith((".mk", ".cmake", ".cmake.in")):
        return True
    return False


def _matches_domain(domain_id: str, norm_path: str) -> bool:
    if domain_id == "build_ci_guix":
        return _matches_build_ci_guix(norm_path)
    return any(pat.match(norm_path) for pat in _DOMAIN_MATCHERS[domain_id])


def extract_static_analysis_paths(static_analysis: str) -> tuple[str, ...]:
    """Extract normalized repo-relative paths referenced in companion worker static_analysis Markdown.

    Excludes the ``### Build-Flag Blast Radius`` subsection so untouched blast-radius leads on
    CMake PRs do not falsely activate unrelated domain checklists.
    """
    if not static_analysis:
        return ()
    filtered = _BLAST_RADIUS_SECTION_RE.sub("", static_analysis)
    seen: list[str] = []
    seen_set: set[str] = set()
    for match in _STATIC_ANALYSIS_PATH_RE.finditer(filtered):
        raw = match.group(1)
        norm = _normalize_path(raw)
        if not norm or ".." in norm.split("/"):
            continue
        if norm not in seen_set:
            seen_set.add(norm)
            seen.append(norm)
    return tuple(seen)


def match_subsystem_checklists(
    payload: DiffPayload,
    *,
    extra_paths: Iterable[str] = (),
) -> tuple[str, ...]:
    """Deterministically match all applicable domain checklists (zero cap), falling back to ('general',)."""
    candidate_paths: list[str] = []
    seen_paths: set[str] = set()

    for raw in (*payload.changed_files, *extract_static_analysis_paths(payload.static_analysis), *extra_paths):
        if not isinstance(raw, str):
            continue
        norm = _normalize_path(raw)
        if not norm or ".." in norm.split("/"):
            continue
        if norm not in seen_paths:
            seen_paths.add(norm)
            candidate_paths.append(norm)

    matched: list[str] = []
    for domain_id in DOMAIN_CHECKLIST_IDS:
        if any(_matches_domain(domain_id, path) for path in candidate_paths):
            matched.append(domain_id)

    if not matched:
        return (FALLBACK_CHECKLIST_ID,)
    return tuple(matched)


def _safe_os_error_reason(exc: OSError) -> str:
    """Return a concise OS error reason without leaking host filesystem paths (exc.filename)."""
    return exc.strerror or type(exc).__name__


def _read_validated_override_file(entry: Path, resolved_dir: Path) -> str:
    """Validate and read a single checklist Markdown file inside checklists_dir (fail-closed)."""
    if is_symlink_or_reparse(entry):
        raise ChecklistLoadError(f"Refusing symlink checklist file: {entry.name}")
    try:
        st = entry.lstat()
    except OSError as exc:
        raise ChecklistLoadError(
            f"Unable to stat checklist file {entry.name}: {_safe_os_error_reason(exc)}"
        ) from exc
    if not stat.S_ISREG(st.st_mode):
        raise ChecklistLoadError(f"Checklist entry is not a regular file: {entry.name}")
    try:
        resolved_entry = entry.resolve()
    except OSError as exc:
        raise ChecklistLoadError(
            f"Unable to resolve checklist file {entry.name}: {_safe_os_error_reason(exc)}"
        ) from exc
    if not resolved_entry.is_relative_to(resolved_dir):
        raise ChecklistLoadError(f"Checklist file escapes checklists_dir: {entry.name}")
    if st.st_size <= 0:
        raise ChecklistLoadError(f"Checklist file is empty: {entry.name}")
    if st.st_size > MAX_CHECKLIST_FILE_BYTES:
        raise ChecklistLoadError(
            f"Checklist file {entry.name} exceeds {MAX_CHECKLIST_FILE_BYTES} bytes ({st.st_size} bytes)."
        )
    try:
        raw_bytes = entry.read_bytes()
    except OSError as exc:
        raise ChecklistLoadError(
            f"Unable to read checklist file {entry.name}: {_safe_os_error_reason(exc)}"
        ) from exc
    if len(raw_bytes) == 0:
        raise ChecklistLoadError(f"Checklist file is empty: {entry.name}")
    if len(raw_bytes) > MAX_CHECKLIST_FILE_BYTES:
        raise ChecklistLoadError(
            f"Checklist file {entry.name} exceeds {MAX_CHECKLIST_FILE_BYTES} bytes ({len(raw_bytes)} bytes)."
        )
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ChecklistLoadError(f"Checklist file {entry.name} is not valid UTF-8: {exc}") from exc
    stripped = text.strip()
    if not stripped:
        raise ChecklistLoadError(f"Checklist file contains only whitespace: {entry.name}")
    return stripped


def _inspect_checklists_dir(dir_path: Path) -> tuple[Path, list[Path]]:
    """Fail-closed validation of checklists_dir itself, returning (resolved_dir, entries) without leaking host paths."""
    if is_symlink_or_reparse(dir_path):
        raise ChecklistLoadError("Configured checklists_dir must not be a symlink or reparse point.")
    try:
        st = dir_path.lstat()
    except FileNotFoundError as exc:
        raise ChecklistLoadError("Configured checklists_dir does not exist.") from exc
    except OSError as exc:
        raise ChecklistLoadError(
            f"Configured checklists_dir is not accessible: {_safe_os_error_reason(exc)}"
        ) from exc
    if not stat.S_ISDIR(st.st_mode):
        raise ChecklistLoadError("Configured checklists_dir is not a directory.")
    try:
        entries = list(dir_path.iterdir())
    except OSError as exc:
        raise ChecklistLoadError(
            f"Configured checklists_dir is not readable: {_safe_os_error_reason(exc)}"
        ) from exc
    try:
        resolved_dir = dir_path.resolve()
    except OSError as exc:
        raise ChecklistLoadError(
            f"Configured checklists_dir could not be resolved: {_safe_os_error_reason(exc)}"
        ) from exc
    return resolved_dir, entries


def validate_checklists_dir(checklists_dir: Path) -> tuple[str, ...]:
    """Validate configured checklists_dir fail-closed and return canonical recognized checklist IDs found."""
    resolved_dir, entries = _inspect_checklists_dir(Path(checklists_dir))
    found_ids: set[str] = set()
    for entry in sorted(entries, key=lambda p: p.name):
        if entry.name not in RECOGNIZED_CHECKLIST_FILENAMES:
            continue
        _read_validated_override_file(entry, resolved_dir)
        found_ids.add(entry.stem)

    if not found_ids:
        raise ChecklistLoadError(
            "Configured checklists_dir contains zero recognized <domain>.md checklist files "
            "(ignoring README.example.md)."
        )

    return tuple(cid for cid in ALL_CHECKLIST_IDS if cid in found_ids)


def load_checklist_text(
    checklist_id: str,
    *,
    checklists_dir: Path | None = None,
) -> str:
    """Load one checklist by ID, preferring a validated file in checklists_dir over the packaged baseline."""
    if checklist_id not in ALL_CHECKLIST_IDS:
        raise ChecklistLoadError(f"Unknown checklist ID: {checklist_id!r}")

    if checklists_dir is not None:
        resolved_dir, entries = _inspect_checklists_dir(Path(checklists_dir))
        target_name = f"{checklist_id}.md"
        for entry in entries:
            if entry.name == target_name:
                return _read_validated_override_file(entry, resolved_dir)

    try:
        resource = importlib.resources.files("bitcoin_review_bot.checklists").joinpath(f"{checklist_id}.md")
        raw_text = resource.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ChecklistLoadError(
            f"Unable to load packaged baseline checklist {checklist_id}.md: {exc}"
        ) from exc
    except OSError as exc:
        raise ChecklistLoadError(
            f"Unable to load packaged baseline checklist {checklist_id}.md: {_safe_os_error_reason(exc)}"
        ) from exc

    stripped = raw_text.strip()
    if not stripped:
        raise ChecklistLoadError(f"Packaged baseline checklist {checklist_id}.md is empty.")
    return stripped


def render_subsystem_checklists(
    payload: DiffPayload,
    *,
    checklists_dir: Path | None = None,
) -> tuple[tuple[str, ...], str]:
    """Match all applicable subsystem checklists and render them as combined Markdown without host paths."""
    if checklists_dir is not None:
        validate_checklists_dir(checklists_dir)

    matched_ids = match_subsystem_checklists(payload)
    sections: list[str] = [
        f"Active subsystem checklists ({len(matched_ids)}): "
        + ", ".join(f"`{cid}`" for cid in matched_ids)
    ]
    for cid in matched_ids:
        body = load_checklist_text(cid, checklists_dir=checklists_dir)
        sections.append(f"## Checklist: `{cid}`\n\n{body}")
    return matched_ids, "\n\n---\n\n".join(sections) + "\n"


__all__ = [
    "ALL_CHECKLIST_IDS",
    "ChecklistLoadError",
    "DOMAIN_CHECKLIST_IDS",
    "FALLBACK_CHECKLIST_ID",
    "MAX_CHECKLIST_FILE_BYTES",
    "RECOGNIZED_CHECKLIST_FILENAMES",
    "extract_static_analysis_paths",
    "load_checklist_text",
    "match_subsystem_checklists",
    "render_subsystem_checklists",
    "validate_checklists_dir",
]
