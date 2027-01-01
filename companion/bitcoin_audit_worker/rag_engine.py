"""FAISS + BGE historical bug RAG engine with atomic index swap."""

from __future__ import annotations

import hashlib
import importlib
import inspect
import json
import logging
import math
import os
import re
import shutil
import threading
import time
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from bitcoin_audit_worker.static_analyzer import get_field, is_production_cpp_path

logger = logging.getLogger("bitcoin_audit_worker.rag")

DEFAULT_EMBEDDER = "BAAI/bge-base-en-v1.5"
DEFAULT_TRIAGE_MIN_CONFIDENCE = 0.8
MAX_QUERIED_FUNCTIONS = 16
MAX_DIFF_EXCERPT_CHARS = 1200
MAX_MANIFEST_BYTES = 65_536
MAX_CONCURRENT_SEARCHES = 4
DEFAULT_BUGS_JSONL = Path("/opt/audit-worker/data/bugs.jsonl")
WORKER_MANIFEST_FILE = "worker_manifest.json"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class RagNotReadyError(RuntimeError):
    """Raised when RAG search is requested while the index is not ready."""

    def __init__(self, state: str, detail: str = "") -> None:
        self.state = state
        msg = f"RAG index is not ready (state={state})"
        if detail:
            msg = f"{msg}: {detail}"
        super().__init__(msg)


def compute_sha256(path: Path) -> str:
    """Compute hex SHA-256 of a file using bounded streaming reads."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _compute_dir_files_sha256(directory: Path) -> dict[str, str]:
    """Hash every regular file in directory (excluding worker_manifest.json), rejecting symlinks."""
    digests: dict[str, str] = {}
    root = directory.resolve()
    for cur_dir, dirnames, filenames in os.walk(root, followlinks=False):
        cur_path = Path(cur_dir)
        dirnames.sort()
        filenames.sort()
        for dname in dirnames:
            if (cur_path / dname).is_symlink():
                raise ValueError(f"Symlink directory not permitted inside RAG index dir: {cur_path / dname}")
        for fname in filenames:
            fpath = cur_path / fname
            if fpath.is_symlink():
                raise ValueError(f"Symlink file not permitted inside RAG index dir: {fpath}")
            rel = fpath.relative_to(root).as_posix()
            if rel == WORKER_MANIFEST_FILE:
                continue
            digests[rel] = compute_sha256(fpath)
    return digests


def _verify_cached_index_integrity(index_dir: Path, manifest: Mapping[str, Any]) -> None:
    """Verify every file on disk matches worker_manifest.json files_sha256 with no symlinks or extras."""
    raw_digests = manifest.get("files_sha256")
    if not isinstance(raw_digests, Mapping) or not raw_digests:
        raise ValueError("Cached RAG manifest is missing files_sha256 digests.")
    expected: dict[str, str] = {}
    for rel, sha in raw_digests.items():
        if not isinstance(rel, str) or not rel or rel == WORKER_MANIFEST_FILE:
            raise ValueError(f"Invalid manifest file path entry: {rel!r}")
        if rel.startswith("/") or ".." in rel.split("/"):
            raise ValueError(f"Unsafe manifest file path entry: {rel!r}")
        if not isinstance(sha, str) or not _SHA256_HEX_RE.fullmatch(sha.lower()):
            raise ValueError(f"Invalid manifest SHA-256 digest for {rel!r}")
        expected[rel] = sha.lower()

    actual = _compute_dir_files_sha256(index_dir)
    if set(actual.keys()) != set(expected.keys()):
        raise ValueError(
            f"Cached RAG index file set mismatch (expected={sorted(expected)}, actual={sorted(actual)})."
        )
    for rel, expected_sha in expected.items():
        if actual[rel] != expected_sha:
            raise ValueError(f"Cached RAG index digest mismatch for {rel!r}.")


def _call_retriever_search(
    retriever: Any,
    query_obj: Any,
    *,
    top_k: int,
    flt: Any,
) -> Any:
    """Invoke retriever.search according to its inspected signature without swallowing TypeErrors."""
    search_fn = retriever.search
    try:
        sig = inspect.signature(search_fn)
    except (TypeError, ValueError):
        sig = None

    if sig is None:
        return search_fn(query_obj, top_k=top_k, flt=flt)

    params = sig.parameters
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    kwargs: dict[str, Any] = {}
    if has_var_kw or "top_k" in params:
        kwargs["top_k"] = top_k
    if has_var_kw or "flt" in params:
        kwargs["flt"] = flt
    elif "filter" in params:
        kwargs["filter"] = flt
    return search_fn(query_obj, **kwargs)


def infer_subsystem(file_path: str) -> str:
    """Infer a concise Bitcoin Core subsystem hint from a repo-relative file path."""
    norm = (file_path or "").replace("\\", "/").lstrip("./")
    if not norm:
        return ""
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return ""
    if parts[0] == "src" and len(parts) >= 2:
        sub = parts[1]
        if sub in {"wallet", "net", "rpc", "script", "node", "crypto", "consensus", "policy", "zmq", "qt", "index"}:
            return sub
        stem = Path(parts[-1]).stem.lower()
        for key in ("validation", "mempool", "net", "wallet", "rpc", "script", "consensus", "tx"):
            if key in stem:
                return key
        return Path(sub).stem
    return Path(parts[0]).stem


def _import_optional(name: str) -> Any | None:
    try:
        return importlib.import_module(name)
    except ImportError:
        return None


def _resolve_symbol(root_mod: Any, submod_names: Sequence[str], symbol_name: str, default: Any = None) -> Any:
    if root_mod is not None and hasattr(root_mod, symbol_name):
        return getattr(root_mod, symbol_name)
    for mod_name in submod_names:
        mod = _import_optional(mod_name)
        if mod is not None and hasattr(mod, symbol_name):
            return getattr(mod, symbol_name)
    return default


def resolve_bugs_jsonl_path(
    explicit_path: Path | str | None = None,
    *,
    mutant_rag_mod: Any | None = None,
) -> Path:
    """Locate bugs.jsonl via explicit arg, env var, container path, or mutant_rag data."""
    candidates: list[Path] = []
    if explicit_path:
        candidates.append(Path(explicit_path))
    env_path = os.environ.get("WORKER_BUGS_JSONL", "").strip()
    if env_path:
        candidates.append(Path(env_path))
    candidates.append(DEFAULT_BUGS_JSONL)

    mod = mutant_rag_mod if mutant_rag_mod is not None else _import_optional("mutant_rag")
    if mod is not None and getattr(mod, "__file__", None):
        mod_dir = Path(mod.__file__).resolve().parent
        candidates.append(mod_dir / "data" / "bitcoin-core" / "bugs.jsonl")
        candidates.append(mod_dir.parent / "data" / "bitcoin-core" / "bugs.jsonl")
        candidates.append(mod_dir / "data" / "bugs.jsonl")
        candidates.append(mod_dir.parent / "data" / "bugs.jsonl")

    for cand in candidates:
        if cand.is_file():
            return cand
    searched = ", ".join(str(c) for c in candidates)
    raise FileNotFoundError(f"Could not locate bugs.jsonl (checked: {searched})")


class _SentenceTransformerAdapter:
    """Minimal adapter wrapping sentence_transformers.SentenceTransformer."""

    def __init__(self, model_name: str) -> None:
        st_mod = importlib.import_module("sentence_transformers")
        st_cls = st_mod.SentenceTransformer
        self._model = st_cls(model_name)
        self.model_name = model_name

    def embed(self, texts: Sequence[str]) -> Any:
        return self._model.encode(list(texts), normalize_embeddings=True)

    def embed_texts(self, texts: Sequence[str]) -> Any:
        return self.embed(texts)

    def encode(self, texts: Sequence[str], **kwargs: Any) -> Any:
        return self._model.encode(list(texts), **kwargs)

    def embed_query(self, text: str) -> Any:
        vecs = self.embed([text])
        return vecs[0]


def _resolve_mutant_rag_api(mutant_rag_mod: Any | None = None) -> dict[str, Any]:
    root = mutant_rag_mod if mutant_rag_mod is not None else importlib.import_module("mutant_rag")
    submods = (
        "mutant_rag.records",
        "mutant_rag.dataset",
        "mutant_rag.io",
        "mutant_rag.models",
        "mutant_rag.schema",
        "mutant_rag.triage",
        "mutant_rag.index",
        "mutant_rag.store",
        "mutant_rag.retriever",
        "mutant_rag.retrieval",
        "mutant_rag.embedding",
    )
    return {
        "root": root,
        "load_records": _resolve_symbol(root, submods, "load_records"),
        "is_indexable": _resolve_symbol(root, submods, "is_indexable"),
        "CONFIRMED": _resolve_symbol(root, submods, "CONFIRMED", "confirmed"),
        "BugIndex": _resolve_symbol(root, submods, "BugIndex"),
        "Retriever": _resolve_symbol(root, submods, "Retriever"),
        "Query": _resolve_symbol(root, submods, "Query"),
        "RetrievalFilter": _resolve_symbol(root, submods, "RetrievalFilter"),
        "HashingEmbedder": _resolve_symbol(root, submods, "HashingEmbedder"),
        "SentenceTransformerEmbedder": _resolve_symbol(
            root,
            submods,
            "SentenceTransformerEmbedder",
        ),
    }


def _build_embedder(
    api: Mapping[str, Any],
    embedder_name: str,
    *,
    use_hashing_embedder: bool = False,
) -> Any:
    if use_hashing_embedder or embedder_name.lower() in {"hashing", "hashingembedder", "test-hashing"}:
        hashing_cls = api.get("HashingEmbedder")
        if hashing_cls is None:
            raise RuntimeError("HashingEmbedder is unavailable in mutant_rag.")
        return hashing_cls()

    st_embedder_cls = api.get("SentenceTransformerEmbedder")
    if st_embedder_cls is not None:
        try:
            return st_embedder_cls(embedder_name)
        except TypeError:
            return st_embedder_cls(model_name=embedder_name)

    return _SentenceTransformerAdapter(embedder_name)


def _call_is_indexable(
    is_indexable_fn: Any,
    record: Any,
    confirmed_label: Any,
    triage_min_confidence: float,
) -> bool:
    if is_indexable_fn is None:
        return True
    allowed = {confirmed_label}
    try:
        return bool(is_indexable_fn(record, allowed, triage_min_confidence=triage_min_confidence))
    except TypeError:
        try:
            return bool(is_indexable_fn(record, allowed))
        except TypeError:
            return bool(is_indexable_fn(record))


def _instantiate_bug_index(bug_index_cls: Any, index_dir: Path, embedder: Any) -> Any:
    if hasattr(bug_index_cls, "create") and callable(bug_index_cls.create):
        return bug_index_cls.create(embedder)

    params: Mapping[str, inspect.Parameter]
    try:
        sig = inspect.signature(bug_index_cls)
        params = sig.parameters
    except (TypeError, ValueError):
        params = {}

    if "embedder_name" in params and "dim" in params:
        emb_name = getattr(embedder, "name", getattr(embedder, "model_name", "unknown"))
        emb_dim = int(getattr(embedder, "dim", 0))
        return bug_index_cls(embedder_name=emb_name, dim=emb_dim)
    if "index_dir" in params:
        return bug_index_cls(index_dir=index_dir)
    if "path" in params:
        return bug_index_cls(path=index_dir)
    if "dim" in params and hasattr(embedder, "dim"):
        return bug_index_cls(dim=embedder.dim)
    return bug_index_cls()


def _load_saved_bug_index(bug_index_cls: Any, index_dir: Path, embedder: Any) -> Any:
    if hasattr(bug_index_cls, "load"):
        return bug_index_cls.load(index_dir)
    return _instantiate_bug_index(bug_index_cls, index_dir, embedder)


def _populate_and_save_index(
    bug_index_cls: Any,
    staging_dir: Path,
    records: list[Any],
    embedder: Any,
) -> Any:
    if hasattr(bug_index_cls, "build"):
        try:
            idx = bug_index_cls.build(records, embedder=embedder)
        except TypeError:
            idx = bug_index_cls.build(records, embedder)
    else:
        idx = _instantiate_bug_index(bug_index_cls, staging_dir, embedder)
        if hasattr(idx, "upsert"):
            try:
                sig = inspect.signature(idx.upsert)
                if "embedder" in sig.parameters:
                    idx.upsert(records, embedder=embedder)
                elif len(sig.parameters) == 1:
                    idx.upsert(records)
                else:
                    idx.upsert(records, embedder)
            except TypeError:
                idx.upsert(records)
        elif hasattr(idx, "add"):
            try:
                idx.add(records, embedder=embedder)
            except TypeError:
                idx.add(records)

    if hasattr(idx, "save"):
        idx.save(staging_dir)
    return idx


def _rename_dir_safe(src: Path, dst: Path) -> None:
    """Rename directory, retrying brief Windows PermissionError from transient handle/AV locks."""
    if os.name != "nt":
        os.rename(src, dst)
        return
    for attempt in range(5):
        try:
            os.rename(src, dst)
            return
        except PermissionError:
            if attempt >= 4:
                raise
            time.sleep(0.05 * (attempt + 1))


def _atomic_swap_dir(staging_dir: Path, target_dir: Path) -> None:
    """Replace target_dir with staging_dir atomically on the same filesystem."""
    target_dir.parent.mkdir(parents=True, exist_ok=True)
    if not target_dir.exists():
        _rename_dir_safe(staging_dir, target_dir)
        return

    backup_dir = target_dir.parent / f".{target_dir.name}.old.{uuid.uuid4().hex}"
    _rename_dir_safe(target_dir, backup_dir)
    try:
        _rename_dir_safe(staging_dir, target_dir)
    except Exception:
        try:
            if not target_dir.exists() and backup_dir.exists():
                _rename_dir_safe(backup_dir, target_dir)
        except OSError:
            pass
        raise
    shutil.rmtree(backup_dir, ignore_errors=True)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class RagEngine:
    """Background-indexed FAISS historical bug retriever with atomic rebuilds."""

    def __init__(
        self,
        index_dir: Path | str,
        *,
        bugs_jsonl_path: Path | str | None = None,
        embedder_name: str | None = None,
        triage_min_confidence: float | None = None,
        use_hashing_embedder: bool = False,
        mutant_rag_mod: Any | None = None,
        on_error_cb: Any | None = None,
    ) -> None:
        self.index_dir = Path(index_dir)
        self.bugs_jsonl_path = Path(bugs_jsonl_path) if bugs_jsonl_path else None
        self._on_error_cb = on_error_cb
        self.embedder_name = (
            embedder_name
            or os.environ.get("WORKER_EMBEDDER", "").strip()
            or DEFAULT_EMBEDDER
        )
        if triage_min_confidence is not None:
            self.triage_min_confidence = float(triage_min_confidence)
        else:
            env_conf = os.environ.get("WORKER_TRIAGE_MIN_CONFIDENCE", "").strip()
            self.triage_min_confidence = float(env_conf) if env_conf else DEFAULT_TRIAGE_MIN_CONFIDENCE
        self.use_hashing_embedder = use_hashing_embedder
        self._mutant_rag_mod = mutant_rag_mod

        self._state_lock = threading.Lock()
        self._rebuild_lock = threading.Lock()
        self._search_sem = threading.BoundedSemaphore(MAX_CONCURRENT_SEARCHES)
        self._build_thread: threading.Thread | None = None

        self._state: str = "idle"
        self._rebuilding: bool = False
        self._records: int = 0
        self._dataset_sha256: str = ""
        self._built_at: str = ""
        self._error: str = ""
        self._index: Any = None
        self._embedder: Any = None
        self._embedder_name_loaded: str = ""

    @property
    def state(self) -> str:
        with self._state_lock:
            return self._state

    def status(self) -> dict[str, Any]:
        with self._state_lock:
            return {
                "state": self._state,
                "rebuilding": self._rebuilding,
                "records": self._records,
                "embedder": self.embedder_name,
                "dataset_sha256": self._dataset_sha256,
                "built_at": self._built_at,
                "error": self._error,
            }

    def _get_or_build_embedder(self, api: Mapping[str, Any]) -> Any:
        with self._state_lock:
            cached = self._embedder
            cached_name = self._embedder_name_loaded
        if cached is not None and cached_name == self.embedder_name:
            return cached
        return _build_embedder(
            api,
            self.embedder_name,
            use_hashing_embedder=self.use_hashing_embedder,
        )

    def start(self, *, async_: bool = True) -> dict[str, Any]:
        """Load cached index if manifest & SHA-256 digests match bugs.jsonl, otherwise trigger build."""
        try:
            dataset_path = resolve_bugs_jsonl_path(
                self.bugs_jsonl_path,
                mutant_rag_mod=self._mutant_rag_mod,
            )
            dataset_sha = compute_sha256(dataset_path)
        except Exception as exc:
            with self._state_lock:
                self._state = "error"
                self._rebuilding = False
                self._error = str(exc)
            if self._on_error_cb is not None:
                try:
                    self._on_error_cb("RAG dataset resolution failed", str(exc))
                except Exception:
                    pass
            return self.status()

        with self._rebuild_lock:
            manifest_path = self.index_dir / WORKER_MANIFEST_FILE
            if manifest_path.exists() and not manifest_path.is_symlink() and manifest_path.is_file():
                try:
                    with manifest_path.open("rb") as fh:
                        raw_manifest = fh.read(MAX_MANIFEST_BYTES + 1)
                    if len(raw_manifest) > MAX_MANIFEST_BYTES:
                        raise ValueError(
                            f"worker_manifest.json exceeds {MAX_MANIFEST_BYTES} bytes."
                        )
                    manifest = json.loads(raw_manifest.decode("utf-8"))
                    if (
                        isinstance(manifest, dict)
                        and manifest.get("dataset_sha256") == dataset_sha
                        and manifest.get("embedder") == self.embedder_name
                        and abs(
                            float(manifest.get("triage_min_confidence", -1.0))
                            - self.triage_min_confidence
                        )
                        < 1e-9
                    ):
                        _verify_cached_index_integrity(self.index_dir, manifest)
                        api = _resolve_mutant_rag_api(self._mutant_rag_mod)
                        embedder = self._get_or_build_embedder(api)
                        idx = _load_saved_bug_index(api["BugIndex"], self.index_dir, embedder)
                        with self._state_lock:
                            self._index = idx
                            self._embedder = embedder
                            self._embedder_name_loaded = self.embedder_name
                            self._records = int(manifest.get("records", 0))
                            self._dataset_sha256 = dataset_sha
                            self._built_at = str(manifest.get("built_at", ""))
                            self._error = ""
                            self._state = "ready"
                            self._rebuilding = False
                        logger.info(
                            "Loaded cached RAG index (%d records, embedder=%s)",
                            self._records,
                            self.embedder_name,
                        )
                        return self.status()
                except Exception:
                    logger.warning("Cached RAG index failed verification or load; rebuilding.", exc_info=True)

        return self.rebuild(async_=async_)

    def _build_and_swap(self) -> None:
        staging_dir: Path | None = None
        try:
            api = _resolve_mutant_rag_api(self._mutant_rag_mod)
            load_records = api["load_records"]
            is_indexable = api["is_indexable"]
            confirmed_label = api["CONFIRMED"]
            bug_index_cls = api["BugIndex"]
            if load_records is None or bug_index_cls is None:
                raise RuntimeError("mutant_rag load_records/BugIndex unavailable.")

            dataset_path = resolve_bugs_jsonl_path(
                self.bugs_jsonl_path,
                mutant_rag_mod=self._mutant_rag_mod,
            )
            dataset_sha = compute_sha256(dataset_path)

            raw_records = list(load_records(dataset_path))
            filtered = [
                rec
                for rec in raw_records
                if _call_is_indexable(
                    is_indexable,
                    rec,
                    confirmed_label,
                    self.triage_min_confidence,
                )
            ]

            embedder = self._get_or_build_embedder(api)

            self.index_dir.parent.mkdir(parents=True, exist_ok=True)
            staging_dir = self.index_dir.parent / f".{self.index_dir.name}.staging.{uuid.uuid4().hex}"
            staging_dir.mkdir(parents=True, exist_ok=True)

            idx = _populate_and_save_index(bug_index_cls, staging_dir, filtered, embedder)
            files_sha256 = _compute_dir_files_sha256(staging_dir)
            built_at = _utc_now_iso()
            manifest = {
                "embedder": self.embedder_name,
                "dataset_sha256": dataset_sha,
                "records": len(filtered),
                "triage_min_confidence": self.triage_min_confidence,
                "built_at": built_at,
                "files_sha256": files_sha256,
            }
            (staging_dir / WORKER_MANIFEST_FILE).write_text(
                json.dumps(manifest, indent=2) + "\n",
                encoding="utf-8",
            )

            _atomic_swap_dir(staging_dir, self.index_dir)
            staging_dir = None

            if hasattr(bug_index_cls, "load"):
                idx = bug_index_cls.load(self.index_dir)

            with self._state_lock:
                self._index = idx
                self._embedder = embedder
                self._embedder_name_loaded = self.embedder_name
                self._records = len(filtered)
                self._dataset_sha256 = dataset_sha
                self._built_at = built_at
                self._error = ""
                self._state = "ready"
                self._rebuilding = False
            logger.info(
                "RAG index ready (%d/%d records indexed, embedder=%s)",
                len(filtered),
                len(raw_records),
                self.embedder_name,
            )
        except Exception as exc:
            logger.exception("RAG index build failed: %s", exc)
            with self._state_lock:
                self._error = str(exc)
                self._rebuilding = False
                if self._index is None:
                    self._state = "error"
                else:
                    self._state = "ready"
            if self._on_error_cb is not None:
                try:
                    self._on_error_cb("RAG index build failed", str(exc))
                except Exception:
                    pass
        finally:
            if staging_dir is not None and staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)

    def _run_serialized_build(self) -> None:
        with self._rebuild_lock:
            self._build_and_swap()

    def rebuild(self, *, async_: bool = True) -> dict[str, Any]:
        """Trigger an atomic index rebuild (keeping existing index ready during background rebuilds)."""
        if async_:
            with self._state_lock:
                if self._build_thread is not None and self._build_thread.is_alive():
                    return {
                        "state": self._state,
                        "rebuilding": self._rebuilding,
                        "records": self._records,
                        "embedder": self.embedder_name,
                        "dataset_sha256": self._dataset_sha256,
                        "built_at": self._built_at,
                        "error": self._error,
                    }
                self._rebuilding = True
                if self._index is None:
                    self._state = "indexing"
                self._error = ""
                thread = threading.Thread(
                    target=self._run_serialized_build,
                    name="rag-index-builder",
                    daemon=True,
                )
                self._build_thread = thread
            thread.start()
            return self.status()

        with self._rebuild_lock:
            with self._state_lock:
                self._rebuilding = True
                if self._index is None:
                    self._state = "indexing"
                self._error = ""
            self._build_and_swap()
        return self.status()

    def wait_until_ready(self, timeout_s: float = 30.0) -> bool:
        """Wait for any in-progress background build thread (useful for tests/shutdown)."""
        thread: threading.Thread | None
        with self._state_lock:
            thread = self._build_thread
        if thread is not None:
            thread.join(timeout=timeout_s)
        return self.state == "ready"

    def search_for_functions(
        self,
        changed_functions: Sequence[Mapping[str, Any]],
        *,
        base_sha: str,
        head_sha: str,
        top_k: int = 5,
    ) -> dict[str, Any]:
        """Search historical bugs across up to 16 highest-signal changed functions."""
        with self._state_lock:
            state = self._state
            index = self._index
            embedder = self._embedder
            err = self._error

        if state != "ready" or index is None:
            raise RagNotReadyError(state, err)

        clamped_top_k = max(1, min(int(top_k), 20))

        # Prioritize production C++ functions, non-empty snippets, and larger change counts.
        ranked_fns: list[tuple[bool, bool, int, int, Mapping[str, Any]]] = []
        for idx_pos, fn in enumerate(changed_functions):
            file_path = str(fn.get("file", "") or "")
            snippet = str(fn.get("snippet", "") or "")
            changed_lines = fn.get("changed_lines") or []
            line_count = len(changed_lines) if isinstance(changed_lines, Sequence) else 0
            ranked_fns.append(
                (
                    is_production_cpp_path(file_path),
                    bool(snippet.strip()),
                    line_count,
                    -idx_pos,
                    fn,
                )
            )
        ranked_fns.sort(key=lambda row: (row[0], row[1], row[2], row[3]), reverse=True)
        selected = [row[4] for row in ranked_fns[:MAX_QUERIED_FUNCTIONS]]

        if not selected:
            return {
                "enabled": True,
                "embedder": self.embedder_name,
                "queried_functions": 0,
                "matches": [],
            }

        api = _resolve_mutant_rag_api(self._mutant_rag_mod)
        retriever_cls = api["Retriever"]
        query_cls = api["Query"]
        filter_cls = api["RetrievalFilter"]
        if retriever_cls is None:
            raise RuntimeError("mutant_rag.Retriever unavailable.")

        try:
            retriever = retriever_cls(index, embedder)
        except TypeError:
            retriever = retriever_cls(index)

        exclude_commits = [sha for sha in (base_sha, head_sha) if sha]
        flt = None
        if filter_cls is not None:
            try:
                flt = filter_cls(exclude_commits=exclude_commits)
            except TypeError:
                flt = filter_cls(exclude_commits)

        with self._search_sem:
            best_by_id: dict[str, dict[str, Any]] = {}
            for fn in selected:
                file_path = str(fn.get("file", "") or "")
                fn_name = str(fn.get("name") or fn.get("short_name") or "")
                snippet = str(fn.get("snippet", "") or "")
                subsystem = infer_subsystem(file_path)

                if query_cls is not None:
                    try:
                        query_obj = query_cls(
                            code=snippet,
                            function_name=fn_name,
                            subsystem=subsystem,
                        )
                    except TypeError:
                        query_obj = {
                            "code": snippet,
                            "function_name": fn_name,
                            "subsystem": subsystem,
                        }
                else:
                    query_obj = {
                        "code": snippet,
                        "function_name": fn_name,
                        "subsystem": subsystem,
                    }

                hits = _call_retriever_search(
                    retriever,
                    query_obj,
                    top_k=clamped_top_k,
                    flt=flt,
                )

                for hit in hits or []:
                    rec = get_field(hit, "record", default=None) or hit
                    record_id = str(
                        get_field(rec, "record_id", "id", default="")
                        or get_field(hit, "record_id", "id", default="")
                        or ""
                    )
                    if not record_id:
                        continue

                    raw_score = get_field(hit, "score", "similarity", default=0.0)
                    if isinstance(raw_score, bool):
                        score = 0.0
                    else:
                        try:
                            score = float(raw_score)
                        except (TypeError, ValueError):
                            score = 0.0
                        if not math.isfinite(score):
                            score = 0.0

                    diff_excerpt = str(
                        get_field(
                            rec,
                            "diff_excerpt",
                            "diff",
                            "patch",
                            "excerpt",
                            default="",
                        )
                        or get_field(hit, "diff_excerpt", "diff", default="")
                        or ""
                    )
                    if len(diff_excerpt) > MAX_DIFF_EXCERPT_CHARS:
                        diff_excerpt = diff_excerpt[:MAX_DIFF_EXCERPT_CHARS]

                    match_item = {
                        "record_id": record_id,
                        "commit_sha": str(get_field(rec, "commit_sha", "commit", default="") or ""),
                        "file_path": str(get_field(rec, "file_path", "file", default="") or ""),
                        "function_name": str(get_field(rec, "function_name", "function", default="") or ""),
                        "subsystem": str(get_field(rec, "subsystem", default="") or ""),
                        "subject": str(get_field(rec, "subject", "title", default="") or ""),
                        "score": round(score, 4),
                        "triage_bug_pattern": str(
                            get_field(rec, "triage_bug_pattern", "bug_pattern", default="") or ""
                        ),
                        "triage_reason": str(
                            get_field(rec, "triage_reason", "reason", default="") or ""
                        ),
                        "diff_excerpt": diff_excerpt,
                    }
                    existing = best_by_id.get(record_id)
                    if existing is None or match_item["score"] > existing["score"]:
                        best_by_id[record_id] = match_item

        sorted_matches = sorted(
            best_by_id.values(),
            key=lambda item: (-item["score"], item["record_id"]),
        )[:clamped_top_k]

        return {
            "enabled": True,
            "embedder": self.embedder_name,
            "queried_functions": len(selected),
            "matches": sorted_matches,
        }
