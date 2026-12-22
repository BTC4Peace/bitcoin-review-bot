"""Deterministic pre-publish citation verification against the reviewed repository checkout."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Literal

from bitcoin_review_bot.fs_utils import is_symlink_or_reparse
from bitcoin_review_bot.git_ops import run_git

_GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_MAX_CITED_FILE_BYTES = 5 * 1024 * 1024
_MAX_ISSUES_IN_REPORT = 20
_MAX_SNIPPET_LINE_CHARS = 180

_KNOWN_PATH_PREFIXES = r"(?:src|test|ci|depends|doc|contrib|cmake|share|\.github)"
_CITATION_RE = re.compile(
    r"(?<![A-Za-z0-9_./:-])"
    rf"(?P<path>{_KNOWN_PATH_PREFIXES}/[A-Za-z0-9_./-]*[A-Za-z0-9_-]|CMakeLists\.txt)"
    r"(?:"
    r":(?P<colon_spec>\d+(?:[-–]\d+)?(?:,\d+(?:[-–]\d+)?)*)"
    r"|#L(?P<hash_start>\d+)(?:[-–]L?(?P<hash_end>\d+))?"
    r")(?![0-9A-Za-z_])"
)
_BLOCKQUOTE_FENCE_RE = re.compile(r"^([ \t]*(?:>[ \t]?)*)[ \t]*(`{3,}|~{3,})")
_QUOTED_LITERAL_RE = re.compile(r'(["\'])([^"\'\r\n]{4,80})\1')
_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")
_CLAUSE_SPLIT_RE = re.compile(r"(?:\.[ \t]+|;[ \t]+|[ \t]+—[ \t]+|[ \t]+\|[ \t]+)")
_TIGHT_CONJ_RE = re.compile(r"^[ \t`]*(?:and|or|/|&)[ \t`]*$", re.IGNORECASE)
_COMMA_CONJ_RE = re.compile(r"^[ \t`]*,(?:[ \t]*and)?[ \t`]*$", re.IGNORECASE)
_OPEN_PAREN_CIT_PREFIX_RE = re.compile(
    r"\([ \t*_]*(?:(?:at|in|see)[ \t*_]+)?$",
    re.IGNORECASE,
)
_LEFT_PAREN_BIND_RE = re.compile(
    r"^[ \t*_]*\([ \t*_]*(?:(?:at|in|see)[ \t*_]+)?$",
    re.IGNORECASE,
)
_AFTER_PAREN_CIT_RE = re.compile(r"^[ \t*_]*(?:\)|,|;|/|->|→)")
_LEFT_PREP_BIND_RE = re.compile(
    r"^[ \t*_]*(?:(?:is[ \t]+)?(?:actually[ \t]+)?)?(?:at|in)[ \t*_]+$",
    re.IGNORECASE,
)
_INNER_IN_OUTER_RE = re.compile(r"^[ \t*_]*(?:in|inside)[ \t*_]+$", re.IGNORECASE)
_SYM_LIST_SEP_RE = re.compile(
    r"^[ \t*_]*(?:,(?:[ \t*_]+(?:and|or))?|and|or|/|&)[ \t*_]*$",
    re.IGNORECASE,
)
_SYM_ALT_SEP_RE = re.compile(r"(?:,|\bor\b|/)", re.IGNORECASE)
_RIGHT_PAREN_BIND_RE = re.compile(
    r"^[ \t*_]*\([ \t*_]*(?:(?:in|inside)[ \t*_]+)?$",
    re.IGNORECASE,
)
_AFTER_PAREN_SYM_RE = re.compile(r"^[ \t*_]*\)")
_CORRECTION_ARROW_RE = re.compile(r"^[ \t]*(?:->|→)[ \t]*$")
_BARE_BRACE_LINES: frozenset[str] = frozenset({"", "{", "}", "};"})
_REFUTATION_BEFORE_RE = re.compile(
    r"\b(?:mis-?cited|wrong\s+line|incorrect(?:ly)?\s+cited|stale\s+(?:line|citation)|"
    r"shifted|drifted|instead\s+of|not\s+at|"
    r"(?:corrected|adjusted|updated|changed)\b[^.;]{0,40}\bfrom)\b",
    re.IGNORECASE,
)
_REFUTATION_AFTER_RE = re.compile(
    r"(?:\b(?:actually|should\s+be|is\s+(?:wrong|stale|shifted|drifted|incorrect)|"
    r"not\s+at|(?:corrected|adjusted|updated|changed)\s+to)\b|->|→)",
    re.IGNORECASE,
)
_REMOVAL_CUE_RE = re.compile(
    r"\b(?:remov(?:e|ed|es|ing)|delet(?:e|ed|es|ing)|dropp(?:ed|ing)|"
    r"prun(?:e|ed|es|ing)|replac(?:e|ed|es|ing)|no\s+longer)\b",
    re.IGNORECASE,
)
_PROPOSED_FIX_CUE_RE = re.compile(
    r"(?:\*\*Fix:\*\*|\bFix:\s|"
    r"\b(?:should|could|recommend(?:ed)?\s+to|instead)\s+(?:use|call|assert|check|pass|return|set)\s+`|"
    r"\buse\s+`[^`\r\n]+`|"
    r"\breplace\b[^.;]{0,50}\bwith\s+`|"
    r"\bchange\b[^.;]{0,50}\bto\s+`)",
    re.IGNORECASE,
)
_BLANK_LINE_CUE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:blank|empty)[ \t-]+lines?\b",
    re.IGNORECASE,
)
_BLANK_LINE_NEG_PREFIX_RE = re.compile(
    r"(?:\b(?:not|non|never|no|neither|nor|without|isn't|aren't|wasn't|weren't)\b"
    r"(?:[ \t]+(?:an?|the|any))?[ \t]*)$",
    re.IGNORECASE,
)
_BLANK_LIST_TIGHT_RE = re.compile(r"^[ \t`*_]*(?:and|or|/|&)[ \t`*_]*$", re.IGNORECASE)
_BLANK_LIST_COMMA_RE = re.compile(
    r"^[ \t`*_]*,(?:[ \t`*_]+(?:and|or))?[ \t`*_]*$",
    re.IGNORECASE,
)
_BLANK_LIST_COMMA_AND_RE = re.compile(r"^[ \t`*_]*,[ \t`*_]+and[ \t`*_]*$", re.IGNORECASE)
_BLANK_LIST_OR_ALT_RE = re.compile(r"(?:\bor\b|/|&)", re.IGNORECASE)
_BLANK_LIST_RIGHT_CONT_RE = re.compile(
    r"^[ \t*_]*(?:$|[\)\],.;:\(]|"
    r"(?:are|were|all|both|only|just|merely|simply|in|on|of|for|from|with|as|"
    r"lines?|files?|entries|items|remain|contain|appear|belong|represent|correspond|"
    r"consist|have|do|can|could|may|might|must|should|will|would)\b)",
    re.IGNORECASE,
)
_INTER_CIT_STRONG_BREAK_RE = re.compile(
    r"(?:,[ \t]+(?:and|but|while|whereas)\b|[ \t]+(?:but|while|whereas)\b)",
    re.IGNORECASE,
)
_INTER_CIT_AND_BREAK_RE = re.compile(r"[ \t]+and\b", re.IGNORECASE)
_INTER_CIT_AND_BLANK_NP_RE = re.compile(
    r"^[ \t]+(?:blank|empty)[ \t-]+lines?\b",
    re.IGNORECASE,
)
_INTER_CIT_TRAILING_PREP_RE = re.compile(
    r"(?:[ \t]+(?:at|in|on|for|of|to|from)|:)[ \t*_]*$",
    re.IGNORECASE,
)
_BRANCH_STATE_LHS = r"[A-Za-z_][A-Za-z0-9_]*(?:(?:\.|->)[A-Za-z_][A-Za-z0-9_]*)*"
_BRANCH_STATE_VAL = r"(?:true|false|True|False|None|nullptr|(?:std::)?nullopt)"
_BRANCH_STATE_ITEM = rf"{_BRANCH_STATE_LHS}={_BRANCH_STATE_VAL}(?:[/|]{_BRANCH_STATE_VAL})?"
_BRANCH_STATE_LABEL_RE = re.compile(
    rf"^{_BRANCH_STATE_ITEM}(?:,[ \t]*{_BRANCH_STATE_ITEM})*$"
)
_CLI_COMMAND_PREFIX_RE = re.compile(
    r"^(?:git|ctest|cmake|make|ninja|python3?|pytest|bash|sh|clang|gcc|g\+\+|valgrind|ruff|mypy)\s+",
    re.IGNORECASE,
)
_FILE_LIKE_CODE_RE = re.compile(
    r"(?:^|/)[A-Za-z0-9_.-]+\.(?:cpp|cc|cxx|c|h|hpp|hh|py|md|mk|cmake|sh|yml|yaml|json|toml|patch|in|txt|ts|js)\b",
    re.IGNORECASE,
)
_CPP_T_ATOM = r"[A-Za-z0-9_:, \t*&+./\[\]-]*"
_CPP_T_INNER = rf"{_CPP_T_ATOM}(?:\({_CPP_T_ATOM}\){_CPP_T_ATOM})*"
_CPP_T1 = rf"<{_CPP_T_INNER}>"
_CPP_T2 = rf"<{_CPP_T_INNER}(?:{_CPP_T1}{_CPP_T_INNER})*>"
_CPP_T3 = rf"<{_CPP_T_INNER}(?:{_CPP_T2}{_CPP_T_INNER})*>"
_CPP_T4 = rf"<{_CPP_T_INNER}(?:{_CPP_T3}{_CPP_T_INNER})*>"
_CPP_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
_CPP_P1 = r"\([^();]*\)"
_CPP_P2 = rf"\([^();]*(?:{_CPP_P1}[^();]*)*\)"
_CPP_BALANCED_PARENS = rf"\([^();]*(?:{_CPP_P2}[^();]*)*\)"
_CPP_MACRO_P1 = r"\([^()]*\)"
_CPP_MACRO_PARENS = rf"\([^()]*(?:{_CPP_MACRO_P1}[^()]*)*\)"
_CPP_B1 = r"\{[^{}]*\}"
_CPP_B2 = rf"\{{[^{{}}]*(?:{_CPP_B1}[^{{}}]*)*\}}"
_CPP_TYPE_UNIT = (
    rf"(?:decltype\([^();]*\)|(?:::)?{_CPP_IDENT}(?:{_CPP_T4})?(?:::{_CPP_IDENT}(?:{_CPP_T4})?)*)"
)
_CPP_RET_TYPE = (
    rf"(?:{_CPP_TYPE_UNIT}(?:[ \t]*[*&]+)?[ \t]+)*"
    rf"{_CPP_TYPE_UNIT}(?:[*&]+[ \t]+|[ \t]+[*&]+|[ \t]+)"
)
_CPP_OPERATOR_NAME = (
    r"operator[ \t]*(?:"
    r'\(\)|\[\]|->\*?|<<=?|>>=?|&&|\|\||\+\+|--|[+\-*/%^&|~!=<>]=?|,|""[ \t]*'
    rf"{_CPP_IDENT}"
    rf"|(?:new|delete)(?:[ \t]*\[\])?|[ \t]+{_CPP_TYPE_UNIT}"
    r")"
)
_CPP_SCOPE_PREFIX = rf"(?:{_CPP_IDENT}(?:{_CPP_T4})?::)*"
_CPP_CAST_GUARD = r"(?!(?:static|dynamic|reinterpret|const)_cast\b)"
_CPP_FUNC_NAME = (
    rf"{_CPP_SCOPE_PREFIX}{_CPP_CAST_GUARD}"
    rf"(?:{_CPP_OPERATOR_NAME}|{_CPP_IDENT}(?:{_CPP_T4})?)"
)
_CPP_DTOR_NAME = rf"{_CPP_SCOPE_PREFIX}~{_CPP_IDENT}"
_CPP_QUAL_CTOR_NAME = (
    rf"{_CPP_SCOPE_PREFIX}(?P<ctor>{_CPP_IDENT})(?:{_CPP_T4})?::(?P=ctor)"
)
_CPP_CONV_OP_NAME = rf"{_CPP_SCOPE_PREFIX}{_CPP_OPERATOR_NAME}"
_CPP_DECL_PREFIX = (
    rf"(?:template[ \t]*{_CPP_T4}[ \t]*)?"
    r"(?:\[\[[^\]]*\]\][ \t]*)*"
    r'(?:(?:inline|static|virtual|constexpr|consteval|explicit|friend|constinit|extern(?:[ \t]+"C(?:\+\+)?")?)[ \t]+)*'
)
_CPP_NON_DECL_KW = (
    r"(?:if|else|while|for|switch|catch|return|co_return|co_await|co_yield|"
    r"throw|case|default|do|goto|delete|new|using|typedef|sizeof|alignof|"
    r"static_assert|assert|Assume|Assert|requires)\b"
)
_CPP_NON_DECL_START_RE = re.compile(rf"^[ \t]*{_CPP_NON_DECL_KW}")
_CPP_QUAL_ITEMS = (
    r"(?:[ \t]*(?:"
    r"(?:const|volatile|override|final|try)\b"
    rf"|noexcept\b(?:[ \t]*{_CPP_BALANCED_PARENS})?"
    rf"|[A-Z][A-Z0-9_]{{2,}}\b(?:[ \t]*{_CPP_BALANCED_PARENS})?"
    r"|(?<!&)&&?(?!&)"
    r"|\[\[[^\]]*\]\]"
    r"))*"
)
_CPP_TRAILING_TAIL = (
    rf"{_CPP_QUAL_ITEMS}"
    r"(?:"
    rf"[ \t]*(?:->|requires\b)[^{{;]*(?:{_CPP_B2}[ \t]*|\{{[ \t]*)?$"
    rf"|[ \t]*:(?!:)[^;{{}}]*(?:{_CPP_B2}[^;{{}}]*)*(?:\{{[ \t]*)?$"
    rf"|[ \t]*(?:{_CPP_B2}[ \t]*|\{{[ \t]*)?$"
    r")"
)
_CPP_WRAPPED_PARAMS_TAIL = r"\((?:[ \t]*|(?:[^(),;]*(?:\([^();]*\)[^(),;]*)*,)+[ \t]*)$"
_CPP_COMPLETE_PARAMS_TAIL = rf"{_CPP_BALANCED_PARENS}{_CPP_TRAILING_TAIL}"
_CPP_INLINE_CTOR_TAIL = (
    rf"{_CPP_BALANCED_PARENS}"
    rf"(?:[ \t]*(?:(?:const|volatile)\b|noexcept\b(?:[ \t]*{_CPP_BALANCED_PARENS})?|[A-Z][A-Z0-9_]{{2,}}\b(?:[ \t]*{_CPP_BALANCED_PARENS})?))*"
    r"(?:"
    rf"[ \t]*:(?!:)[^;{{}}]*(?:{_CPP_B2}[^;{{}}]*)*(?:\{{[ \t]*)?$"
    rf"|[ \t]*(?:{_CPP_B2}[ \t]*|\{{[ \t]*)$"
    r")"
)
_CPP_ALLCAPS_MACRO_GUARD = r"(?![A-Z][A-Z0-9_]{2,}\b)"
_BOOST_TEST_SUITE_RE = re.compile(
    rf"^[ \t]*(?P<name>BOOST_(?:AUTO|FIXTURE)_TEST_SUITE\b[ \t]*{_CPP_MACRO_PARENS})"
)
_BOOST_TEST_SUITE_END_RE = re.compile(r"^[ \t]*BOOST_AUTO_TEST_SUITE_END\b")
_BOOST_OR_FUZZ_CASE_RE = re.compile(
    rf"^[ \t]*(?P<macro>BOOST_(?:AUTO|FIXTURE)_TEST_CASE|FUZZ_TARGET(?:_INIT)?)\b[ \t]*(?P<params>{_CPP_MACRO_PARENS})"
)
_PY_DEF_RE = re.compile(rf"^[ \t]*(?:async[ \t]+)?def[ \t]+(?P<name>{_CPP_IDENT})\b")
_PY_CLASS_RE = re.compile(rf"^[ \t]*class[ \t]+(?P<name>{_CPP_IDENT})\b")
_CPP_CONTAINER_TAIL = (
    rf"(?:[ \t]*:(?!:)[^{{;]*(?:{_CPP_B2}[ \t]*;?|\{{[ \t]*)?$"
    rf"|[ \t]*(?:{_CPP_B2}[ \t]*;?|\{{[ \t]*)?$)"
)
_CPP_CONTAINER_RE = re.compile(
    rf"^[ \t]*(?:template[ \t]*{_CPP_T4}[ \t]*)?"
    r"(?:class|struct|(?:inline[ \t]+)?namespace|enum(?:[ \t]+(?:class|struct))?)[ \t]+"
    r"(?:\[\[[^\]]*\]\][ \t]*)*"
    r"(?:[A-Z][A-Z0-9_]{2,}[ \t]+(?=(?!final\b)(?:::)?[A-Za-z_]))*"
    rf"(?P<name>(?:::)?{_CPP_IDENT}(?:::{_CPP_IDENT})*)(?:{_CPP_T4})?"
    r"(?:[ \t]+final\b)?"
    rf"{_CPP_CONTAINER_TAIL}"
)
_CPP_FUNC_DECL_RE = re.compile(
    rf"^[ \t]*(?!{_CPP_NON_DECL_KW}){_CPP_DECL_PREFIX}"
    rf"(?:{_CPP_RET_TYPE}(?P<fname>{_CPP_FUNC_NAME})"
    rf"|(?P<dtor>{_CPP_DTOR_NAME})"
    rf"|(?P<qctor>{_CPP_QUAL_CTOR_NAME})"
    rf"|(?P<convop>{_CPP_CONV_OP_NAME})"
    r")"
    rf"[ \t]*(?P<params>{_CPP_COMPLETE_PARAMS_TAIL}|{_CPP_WRAPPED_PARAMS_TAIL})"
)
_CPP_EXPLICIT_CTOR_RE = re.compile(
    rf"^[ \t]*(?!{_CPP_NON_DECL_KW})(?:template[ \t]*{_CPP_T4}[ \t]*)?"
    r"(?:\[\[[^\]]*\]\][ \t]*)*"
    r"(?:(?:inline|constexpr|consteval)[ \t]+)*"
    r"explicit[ \t]+"
    rf"(?P<name>{_CPP_IDENT})[ \t]*(?P<params>{_CPP_COMPLETE_PARAMS_TAIL}|{_CPP_WRAPPED_PARAMS_TAIL})"
)
_CPP_UNQUAL_CTOR_RE = re.compile(
    rf"^[ \t]*(?!{_CPP_NON_DECL_KW})(?:template[ \t]*{_CPP_T4}[ \t]*)?"
    r"(?:\[\[[^\]]*\]\][ \t]*)*"
    r"(?:(?:inline|constexpr|consteval|explicit)[ \t]+)*"
    rf"{_CPP_ALLCAPS_MACRO_GUARD}(?P<name>{_CPP_IDENT})[ \t]*(?P<params>{_CPP_INLINE_CTOR_TAIL})"
)
_CPP_SPLIT_METHOD_RE = re.compile(
    rf"^[ \t]*(?!{_CPP_NON_DECL_KW})"
    rf"(?P<name>(?:{_CPP_IDENT}(?:{_CPP_T4})?::)+(?:{_CPP_OPERATOR_NAME}|{_CPP_IDENT}(?:{_CPP_T4})?)"
    rf"|{_CPP_CAST_GUARD}{_CPP_ALLCAPS_MACRO_GUARD}(?:{_CPP_OPERATOR_NAME}|{_CPP_IDENT}(?:{_CPP_T4})?))"
    rf"[ \t]*(?P<params>{_CPP_COMPLETE_PARAMS_TAIL}|{_CPP_WRAPPED_PARAMS_TAIL})"
)
_CPP_STANDALONE_RET_TYPE_RE = re.compile(
    rf"^[ \t]*(?!{_CPP_NON_DECL_KW}){_CPP_DECL_PREFIX}"
    rf"(?:{_CPP_TYPE_UNIT}(?:[ \t]*[*&]+)?[ \t]+)*"
    rf"{_CPP_TYPE_UNIT}(?:[ \t]*[*&]+)?[ \t]*$"
)
_CPP_EXTS: tuple[str, ...] = (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx")
_DECL_HEADER_RE = re.compile(
    r"^[ \t]*(?:"
    r"BOOST_(?:AUTO|FIXTURE)_TEST_(?:CASE|SUITE)\b"
    r"|FUZZ_TARGET(?:_INIT)?\b"
    r"|(?:async[ \t]+)?def[ \t]+[A-Za-z_]"
    rf"|class[ \t]+{_CPP_IDENT}[ \t]*(?:\([^)]*\))?[ \t]*:"
    rf"|(?:template[ \t]*{_CPP_T4}[ \t]*)?"
    r"(?:class|struct|(?:inline[ \t]+)?namespace|enum(?:[ \t]+(?:class|struct))?)[ \t]+"
    r"(?:\[\[[^\]]*\]\][ \t]*)*"
    r"(?:[A-Z][A-Z0-9_]{2,}[ \t]+(?=(?!final\b)(?:::)?[A-Za-z_]))*"
    rf"(?:::)?{_CPP_IDENT}(?:::{_CPP_IDENT})*(?:{_CPP_T4})?"
    rf"(?:[ \t]+final\b)?{_CPP_CONTAINER_TAIL}"
    rf"|(?!{_CPP_NON_DECL_KW}){_CPP_DECL_PREFIX}"
    rf"(?:{_CPP_RET_TYPE}{_CPP_FUNC_NAME}|{_CPP_DTOR_NAME}|{_CPP_QUAL_CTOR_NAME}|{_CPP_CONV_OP_NAME})"
    rf"[ \t]*(?:{_CPP_COMPLETE_PARAMS_TAIL}|{_CPP_WRAPPED_PARAMS_TAIL})"
    rf"|(?!{_CPP_NON_DECL_KW})(?:template[ \t]*{_CPP_T4}[ \t]*)?(?:\[\[[^\]]*\]\][ \t]*)*"
    rf"(?:(?:inline|constexpr|consteval)[ \t]+)*explicit[ \t]+{_CPP_IDENT}[ \t]*"
    rf"(?:{_CPP_COMPLETE_PARAMS_TAIL}|{_CPP_WRAPPED_PARAMS_TAIL})"
    rf"|(?!{_CPP_NON_DECL_KW})(?:template[ \t]*{_CPP_T4}[ \t]*)?(?:\[\[[^\]]*\]\][ \t]*)*"
    rf"(?:(?:inline|constexpr|consteval|explicit)[ \t]+)*{_CPP_ALLCAPS_MACRO_GUARD}{_CPP_IDENT}[ \t]*{_CPP_INLINE_CTOR_TAIL}"
    r")"
)
_DIFF_FILE_HEADER_RE = re.compile(r"^diff --git a/(.+?) b/(.+?)$")
_DIFF_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

_STOPWORD_IDENTIFIERS: frozenset[str] = frozenset(
    {
        "true",
        "false",
        "null",
        "nullptr",
        "none",
        "self",
        "this",
        "const",
        "auto",
        "void",
        "bool",
        "char",
        "int",
        "long",
        "short",
        "float",
        "double",
        "unsigned",
        "signed",
        "size_t",
        "uint8_t",
        "uint16_t",
        "uint32_t",
        "uint64_t",
        "int8_t",
        "int16_t",
        "int32_t",
        "int64_t",
        "std",
        "string",
        "string_view",
        "vector",
        "map",
        "set",
        "list",
        "dict",
        "tuple",
        "optional",
        "unique_ptr",
        "shared_ptr",
        "make_unique",
        "make_shared",
        "return",
        "class",
        "struct",
        "enum",
        "namespace",
        "public",
        "private",
        "protected",
        "static",
        "inline",
        "virtual",
        "override",
        "final",
        "constexpr",
        "noexcept",
        "explicit",
        "typename",
        "template",
        "operator",
        "using",
        "typedef",
        "sizeof",
        "assert",
        "try",
        "catch",
        "throw",
        "except",
        "raise",
        "import",
        "from",
        "def",
        "async",
        "await",
        "yield",
        "pass",
        "break",
        "continue",
        "while",
        "for",
        "else",
        "elif",
        "with",
        "lambda",
        "not",
        "and",
        "or",
        "bug",
        "risk",
        "nit",
        "follow_up",
        "help_wanted",
        "routine",
        "code_reading",
        "dynamic_repro",
        "mutation_survivor",
        "repro_verified",
        "head",
        "base",
        "master",
        "main",
        "diff",
        "test",
        "tests",
        "line",
        "lines",
        "file",
        "files",
        "todo",
        "note",
        "warn",
        "warning",
        "info",
        "debug",
        "error",
        "fail",
        "skip",
        "skipped",
        "timeout",
        "asan",
        "ubsan",
        "tsan",
        "lsan",
        "json",
        "http",
        "https",
        "html",
        "utf8",
        "ascii",
        "cmake",
    }
)


@dataclass(frozen=True, slots=True)
class CitationIssue:
    """Single deterministic citation error or symbol-line drift detected in a review draft."""

    kind: Literal[
        "path_traversal",
        "missing_file",
        "invalid_range",
        "out_of_bounds",
        "blank_or_brace_line",
        "symbol_mismatch",
    ]
    rel_path: str
    start_line: int
    end_line: int
    raw_citation: str
    detail: str
    cited_snippet: str = ""
    suggested_lines: tuple[int, ...] = ()
    suggested_snippet: str = ""


@dataclass(frozen=True, slots=True)
class _Anchor:
    text: str
    is_literal: bool


@dataclass(frozen=True, slots=True)
class _BoundAnchorGroup:
    anchors: tuple[_Anchor, ...]
    is_outer_context: bool = False


@dataclass(frozen=True, slots=True)
class _DeclHeaderInfo:
    kind: Literal["cpp_func", "cpp_container", "boost_suite", "py_block"]
    decl_name: str
    header_line: int
    body_open_line: int
    body_open_col: int
    is_closed_inline: bool


@dataclass(frozen=True, slots=True)
class _ParsedCitation:
    rel_path: str
    start_line: int
    end_line: int
    spans: tuple[tuple[int, int], ...]
    raw_citation: str
    anchor_groups: tuple[_BoundAnchorGroup, ...]
    is_refutation: bool
    is_removal: bool
    is_proposed_fix: bool
    is_blank_line_note: bool = False


def _resolve_repo_read_mode(
    repo_root: Path | None,
    head_sha: str,
) -> Literal["disk", "git_show", "skip"]:
    if repo_root is None:
        return "skip"
    try:
        if not repo_root.is_dir():
            return "skip"
    except OSError:
        return "skip"

    clean_sha = (head_sha or "").strip()
    if not clean_sha:
        return "disk"
    if not _GIT_SHA_RE.fullmatch(clean_sha):
        return "skip"

    try:
        head_proc = run_git(["rev-parse", "HEAD"], cwd=repo_root, check=False, timeout_s=10.0)
    except (OSError, subprocess.SubprocessError):
        return "skip"

    if head_proc.returncode != 0:
        return "skip"

    current_head = head_proc.stdout.strip().lower()
    target_sha = clean_sha.lower()
    if current_head and (
        current_head == target_sha
        or current_head.startswith(target_sha)
        or target_sha.startswith(current_head)
    ):
        return "disk"

    try:
        cat_proc = run_git(
            ["cat-file", "-e", f"{clean_sha}^{{commit}}"],
            cwd=repo_root,
            check=False,
            timeout_s=10.0,
        )
    except (OSError, subprocess.SubprocessError):
        return "skip"

    return "git_show" if cat_proc.returncode == 0 else "skip"


def _load_repo_file_lines(
    rel_path: str,
    *,
    repo_root: Path,
    read_mode: Literal["disk", "git_show"],
    head_sha: str,
) -> tuple[list[str] | None, bool, bool]:
    """Return (lines_or_none, escaped_root, too_large)."""
    if read_mode == "disk":
        try:
            resolved_root = repo_root.resolve()
            raw_candidate = resolved_root / rel_path
            if is_symlink_or_reparse(raw_candidate):
                return None, True, False
            candidate = raw_candidate.resolve()
            if not candidate.is_relative_to(resolved_root):
                return None, True, False
            if not candidate.is_file():
                return None, False, False
            if candidate.stat().st_size > _MAX_CITED_FILE_BYTES:
                return None, False, True
            text = candidate.read_text(encoding="utf-8", errors="replace")
            return text.splitlines(), False, False
        except OSError:
            return None, False, False

    try:
        proc = run_git(
            ["show", f"{head_sha.strip()}:{rel_path}"],
            cwd=repo_root,
            check=False,
            timeout_s=15.0,
        )
    except (OSError, subprocess.SubprocessError):
        return None, False, False
    if proc.returncode != 0:
        return None, False, False
    if len(proc.stdout.encode("utf-8", errors="replace")) > _MAX_CITED_FILE_BYTES:
        return None, False, True
    return proc.stdout.splitlines(), False, False


def _parse_diff_removals(diff_text: str) -> tuple[set[str], dict[str, list[tuple[int, str]]]]:
    """Extract deleted file paths and (approx_new_line, removed_line) entries from a unified diff."""
    deleted_files: set[str] = set()
    removed_lines: dict[str, list[tuple[int, str]]] = {}
    if not diff_text:
        return deleted_files, removed_lines

    cur_old_path = ""
    cur_new_path = ""
    in_hunk = False
    old_rem = 0
    new_rem = 0
    new_line = 0

    for raw_line in diff_text.splitlines():
        m_hdr = _DIFF_FILE_HEADER_RE.match(raw_line)
        if m_hdr is not None:
            cur_old_path = m_hdr.group(1)
            cur_new_path = m_hdr.group(2)
            in_hunk = False
            continue
        if not in_hunk:
            if raw_line == "+++ /dev/null" and cur_old_path:
                deleted_files.add(cur_old_path)
                continue
            m_hunk = _DIFF_HUNK_RE.match(raw_line)
            if m_hunk is not None:
                old_rem = int(m_hunk.group(2)) if m_hunk.group(2) is not None else 1
                new_line = int(m_hunk.group(3))
                new_rem = int(m_hunk.group(4)) if m_hunk.group(4) is not None else 1
                in_hunk = old_rem > 0 or new_rem > 0
            continue

        if raw_line.startswith(" ") and old_rem > 0 and new_rem > 0:
            new_line += 1
            old_rem -= 1
            new_rem -= 1
        elif raw_line.startswith("+") and new_rem > 0:
            new_line += 1
            new_rem -= 1
        elif raw_line.startswith("-") and old_rem > 0:
            target_path = cur_new_path or cur_old_path
            if target_path:
                removed_lines.setdefault(target_path, []).append((new_line, raw_line[1:]))
            old_rem -= 1
        elif raw_line.startswith("\\"):
            pass
        else:
            in_hunk = False

        if old_rem <= 0 and new_rem <= 0:
            in_hunk = False

    return deleted_files, removed_lines


def _is_distinctive_identifier(token: str) -> bool:
    """Return True for code-specific identifiers (CamelCase, snake_case, C-prefixed types)."""
    if len(token) < 4:
        return False
    low = token.lower()
    if low in _STOPWORD_IDENTIFIERS:
        return False
    if "_" in token:
        # Require at least one letter and avoid leading/trailing-only underscores like __x
        stripped = token.strip("_")
        if len(stripped) < 4 or stripped.lower() in _STOPWORD_IDENTIFIERS:
            return False
        return "_" in stripped or any(ch.isupper() for ch in stripped)
    if re.search(r"[a-z][A-Z]", token):
        return True
    if re.match(r"^[A-Z]{2,}[a-z]{2,}", token):
        return True
    return False


def _find_inline_code_spans(text: str) -> list[tuple[int, int, str]]:
    """Extract CommonMark single- or multi-backtick inline code spans in O(N) time."""
    if "`" not in text:
        return []
    runs: list[tuple[int, int]] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "`":
            j = i + 1
            while j < n and text[j] == "`":
                j += 1
            runs.append((i, j - i))
            i = j
        else:
            i += 1
    by_len: dict[int, list[int]] = {}
    for r_idx, (_, r_len) in enumerate(runs):
        by_len.setdefault(r_len, []).append(r_idx)
    pos_ptr: dict[int, int] = {r_len: 0 for r_len in by_len}
    spans: list[tuple[int, int, str]] = []
    r_idx = 0
    num_runs = len(runs)
    while r_idx < num_runs:
        start, k = runs[r_idx]
        idx_list = by_len[k]
        ptr = pos_ptr[k]
        while ptr < len(idx_list) and idx_list[ptr] <= r_idx:
            ptr += 1
        pos_ptr[k] = ptr
        if ptr < len(idx_list):
            close_r_idx = idx_list[ptr]
            close_start, _ = runs[close_r_idx]
            inner = text[start + k : close_start]
            if "\r" not in inner and "\n" not in inner:
                spans.append((start, close_start + k, inner))
                pos_ptr[k] = ptr + 1
                r_idx = close_r_idx + 1
                continue
        r_idx += 1
    return spans


def _find_qualifier_char_mask(code: str) -> list[bool]:
    """Mark characters belonging to C++ scope qualifiers (including nested `<...>` templates) before `::`."""
    n = len(code)
    mask = [False] * n
    pos = code.find("::")
    while pos != -1:
        k = pos - 1
        while k >= 0 and code[k] in (" ", "\t"):
            k -= 1
        if k >= 0 and code[k] == ">":
            depth = 1
            j = k - 1
            while j >= 0 and depth > 0:
                ch = code[j]
                if ch in (";", "{", "}", "\n", "\r", '"', "'"):
                    break
                if ch == ">":
                    depth += 1
                elif ch == "<":
                    depth -= 1
                j -= 1
            if depth == 0:
                # `j + 1` is the matching `<`; also include the preceding template identifier.
                ident_end = j
                while ident_end >= 0 and code[ident_end] in (" ", "\t"):
                    ident_end -= 1
                ident_start = ident_end
                while ident_start >= 0 and (code[ident_start].isalnum() or code[ident_start] == "_"):
                    ident_start -= 1
                q_start = ident_start + 1 if ident_start < ident_end else j + 1
                for idx in range(q_start, pos):
                    mask[idx] = True
        elif k >= 0 and (code[k].isalnum() or code[k] == "_"):
            ident_start = k
            while ident_start >= 0 and (code[ident_start].isalnum() or code[ident_start] == "_"):
                ident_start -= 1
            for idx in range(ident_start + 1, pos):
                mask[idx] = True
        pos = code.find("::", pos + 2)
    return mask


def _is_std_qualifier_prefix(prefix: str) -> bool:
    """Return True if a `::` / `::~` prefix directly names the C++ `std` namespace."""
    qual_tail = (prefix[:-3] if prefix.endswith("::~") else prefix[:-2]).rstrip(" \t")
    if qual_tail == "std":
        return True
    if qual_tail.endswith("std") and len(qual_tail) >= 4:
        prev = qual_tail[-4]
        return not (prev.isalnum() or prev == "_")
    return False


def _extract_anchors_from_code_span(raw_code: str) -> tuple[_Anchor, ...]:
    """Extract verifiable code symbol and quoted string anchors from a single inline code span."""
    code = raw_code.strip()
    if not code or len(code) > 120:
        return ()
    # Skip spans that are themselves citations, file paths, shell commands, bracketed lists/tuples,
    # or standalone branch/parameter-state labels (e.g. `handover_reconsider=true`, `rbf=None`).
    if _CITATION_RE.search(code):
        return ()
    if _CLI_COMMAND_PREFIX_RE.match(code):
        return ()
    if "/" in code and _FILE_LIKE_CODE_RE.search(code):
        return ()
    if code.startswith(("[", "(")) and code.endswith(("]", ")")):
        return ()
    if _BRANCH_STATE_LABEL_RE.fullmatch(code):
        return ()

    non_qualifier: list[_Anchor] = []
    qualifiers: list[_Anchor] = []
    seen_non_qual: set[tuple[str, bool]] = set()
    seen_qual: set[tuple[str, bool]] = set()

    # 1. Quoted string literals inside code expressions, e.g. SoftSetBoolArg("-listenonion", false)
    for m_lit in _QUOTED_LITERAL_RE.finditer(code):
        lit_full = m_lit.group(0)
        lit_inner = m_lit.group(2)
        if any(ch.isalnum() for ch in lit_inner) and (lit_full, True) not in seen_non_qual:
            seen_non_qual.add((lit_full, True))
            non_qualifier.append(_Anchor(text=lit_full, is_literal=True))

    # 2. Distinctive identifiers, explicit function calls `foo()`, and qualified members `Class::Method`
    if _FILE_LIKE_CODE_RE.fullmatch(code):
        return tuple(non_qualifier)

    qualifier_mask = _find_qualifier_char_mask(code)
    for m_id in _IDENTIFIER_RE.finditer(code):
        ident = m_id.group(0)
        low = ident.lower()
        is_qualifier = qualifier_mask[m_id.start()]
        is_explicit_call = (
            len(ident) >= 4
            and low not in _STOPWORD_IDENTIFIERS
            and code[m_id.end() :].lstrip().startswith("(")
        )
        prefix = code[: m_id.start()]
        is_qualified_member = (
            not is_qualifier
            and len(ident) >= 4
            and low not in _STOPWORD_IDENTIFIERS
            and (prefix.endswith("::") or prefix.endswith("::~"))
            and (ident[0].isupper() or not _is_std_qualifier_prefix(prefix))
        )
        if not (_is_distinctive_identifier(ident) or is_explicit_call or is_qualified_member):
            continue

        key = (ident, False)
        if is_qualifier:
            if key not in seen_non_qual and key not in seen_qual:
                seen_qual.add(key)
                qualifiers.append(_Anchor(text=ident, is_literal=False))
        else:
            if key not in seen_non_qual:
                seen_non_qual.add(key)
                non_qualifier.append(_Anchor(text=ident, is_literal=False))

    # For qualified names like `PSBTInput::Serialize` or `Foo<PSBTInput>::Serialize`, prefer the
    # target member/method anchor(s) so class/template qualifiers cannot falsely mismatch or mask drift.
    if non_qualifier:
        return tuple(non_qualifier)
    return tuple(qualifiers)


def _extract_right_paren_anchors(
    line: str,
    code_spans: list[tuple[int, int, str]],
    cit_end: int,
    next_cit_start: int,
) -> tuple[_Anchor, ...]:
    """Extract anchors from an immediate right-side parenthesized symbol `path:line` ([in|inside] `Sym`)."""
    for sp_start, sp_end, raw_code in code_spans:
        if sp_start < cit_end:
            continue
        if sp_end > next_cit_start:
            break
        between_right = line[cit_end:sp_start]
        if (
            _RIGHT_PAREN_BIND_RE.fullmatch(between_right) is not None
            and _AFTER_PAREN_SYM_RE.match(line[sp_end:]) is not None
        ):
            return _extract_anchors_from_code_span(raw_code)
        break
    return ()


def _collect_left_symbol_list(
    line: str,
    left_spans: list[tuple[int, int, str]],
    end_idx: int,
    *,
    group_size: int,
) -> tuple[tuple[_Anchor, ...], int]:
    """Collect a single bound code span or contiguous conjunction-joined symbol list ending at `end_idx`.

    Returns `(anchors, first_span_idx)`. If a multi-citation or alternative (`or`/`/`/`,`) symbol list
    contains an unanchorable member, returns `((), end_idx)` so the remaining symbol(s) are not falsely
    enforced against all citations.
    """
    first_anchors = _extract_anchors_from_code_span(left_spans[end_idx][2])
    if not first_anchors:
        return (), end_idx

    combined: list[_Anchor] = list(first_anchors)
    seen: set[tuple[str, bool]] = {(a.text, a.is_literal) for a in combined}
    first_idx = end_idx
    idx = end_idx - 1
    while idx >= 0:
        sep = line[left_spans[idx][1] : left_spans[idx + 1][0]]
        if _SYM_LIST_SEP_RE.fullmatch(sep) is None:
            break
        cand_anchors = _extract_anchors_from_code_span(left_spans[idx][2])
        if not cand_anchors:
            if group_size > 1 or _SYM_ALT_SEP_RE.search(sep) is not None:
                return (), end_idx
            first_idx = idx
            idx -= 1
            continue
        for anchor in cand_anchors:
            key = (anchor.text, anchor.is_literal)
            if key not in seen:
                seen.add(key)
                combined.append(anchor)
        first_idx = idx
        idx -= 1

    return tuple(combined), first_idx


def _bind_immediate_anchor_groups(
    line: str,
    code_spans: list[tuple[int, int, str]],
    grp_start: int,
    grp_end: int,
    *,
    prev_grp_end: int,
    next_grp_start: int,
    group_size: int = 1,
) -> tuple[_BoundAnchorGroup, ...]:
    """Extract symbol anchors ONLY from immediately adjacent code spans via strict syntactic bindings.

    Whitelisted bindings (no prose sweeping across commas, colons, clauses, or unrelated parentheticals):
    - `` `Sym` (`path:line`) `` / `` `Sym` (at|in|see `path:line`) ``
    - `` `Sym` [is [actually]] at|in `path:line` ``
    - 2-hop `` `Inner` in|inside `Outer` `` directly preceding a matched left binding
    - `` `path:line` ([in|inside] `Sym`) `` (single-citation groups only)
    """
    left_spans: list[tuple[int, int, str]] = []
    for sp_start, sp_end, raw_code in code_spans:
        if sp_start < grp_end and sp_end > grp_start:
            continue
        if sp_start >= prev_grp_end and sp_end <= grp_start:
            left_spans.append((sp_start, sp_end, raw_code))

    groups_out: list[_BoundAnchorGroup] = []

    # 1. Left-side immediate syntactic bindings
    if left_spans:
        _, l1_end, _ = left_spans[-1]
        between_left = line[l1_end:grp_start]
        left_bound = (
            _LEFT_PAREN_BIND_RE.fullmatch(between_left) is not None
            and _AFTER_PAREN_CIT_RE.match(line[grp_end:]) is not None
        ) or _LEFT_PREP_BIND_RE.fullmatch(between_left) is not None
        if left_bound:
            l1_anchors, l1_first_idx = _collect_left_symbol_list(
                line,
                left_spans,
                len(left_spans) - 1,
                group_size=group_size,
            )
            if l1_anchors:
                # Strict 2-hop "`Inner` in|inside `Outer` (`path:line`)" pattern
                l2_anchors: tuple[_Anchor, ...] = ()
                if l1_first_idx >= 1:
                    prev_span_end = left_spans[l1_first_idx - 1][1]
                    cur_span_start = left_spans[l1_first_idx][0]
                    if _INNER_IN_OUTER_RE.fullmatch(line[prev_span_end:cur_span_start]) is not None:
                        l2_anchors, _ = _collect_left_symbol_list(
                            line,
                            left_spans,
                            l1_first_idx - 1,
                            group_size=group_size,
                        )
                if l2_anchors:
                    groups_out.append(_BoundAnchorGroup(anchors=l2_anchors, is_outer_context=False))
                    groups_out.append(_BoundAnchorGroup(anchors=l1_anchors, is_outer_context=True))
                else:
                    groups_out.append(_BoundAnchorGroup(anchors=l1_anchors, is_outer_context=False))

    # 2. Right-side immediate parenthesized binding: `path:line` ([in|inside] `Sym`)
    if group_size == 1:
        r1_anchors = _extract_right_paren_anchors(line, code_spans, grp_end, next_grp_start)
        if r1_anchors:
            groups_out.append(_BoundAnchorGroup(anchors=r1_anchors, is_outer_context=False))

    return tuple(groups_out)


def _parse_citation_spans(match: re.Match[str]) -> tuple[tuple[int, int], ...]:
    colon_spec = match.group("colon_spec")
    if colon_spec:
        out: list[tuple[int, int]] = []
        for part in colon_spec.split(","):
            seg = part.strip()
            if not seg:
                continue
            pieces = re.split(r"[-–]", seg, maxsplit=1)
            s_ln = int(pieces[0])
            e_ln = int(pieces[1]) if len(pieces) == 2 else s_ln
            out.append((s_ln, e_ln))
        return tuple(out)
    hash_start = match.group("hash_start")
    hash_end = match.group("hash_end")
    if hash_start is not None:
        s_ln = int(hash_start)
        e_ln = int(hash_end) if hash_end is not None else s_ln
        return ((s_ln, e_ln),)
    return ()


def _is_inside_url(line: str, pos: int) -> bool:
    """Return True if index `pos` sits inside an unspaced URL token (http://, https://, file://)."""
    left = pos
    while left > 0 and not line[left - 1].isspace() and line[left - 1] not in ("(", "[", "<", "`", '"', "'"):
        left -= 1
    prefix = line[left:pos].lower()
    return "://" in prefix


def _strip_html_comments_preserving_lines(text: str) -> str:
    """Replace HTML comments with spaces while keeping line breaks intact."""
    return re.sub(r"<!--.*?-->", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.DOTALL)


def _citation_group_bounds(line: str, grp_matches: list[re.Match[str]]) -> tuple[int, int]:
    """Return [start, end) of a citation group on `line`, including immediately enclosing backticks."""
    g_s = grp_matches[0].start()
    g_e = grp_matches[-1].end()
    while g_s > 0 and line[g_s - 1] == "`":
        g_s -= 1
    while g_e < len(line) and line[g_e] == "`":
        g_e += 1
    return g_s, g_e


def _has_blank_line_cue(text: str) -> bool:
    """Return True if `text` affirmatively mentions a blank/empty line (ignoring negations)."""
    for m in _BLANK_LINE_CUE_RE.finditer(text):
        prefix = text[max(0, m.start() - 32) : m.start()]
        if _BLANK_LINE_NEG_PREFIX_RE.search(prefix) is None:
            return True
    return False


def _split_inter_citation_gap(gap: str) -> tuple[str, str]:
    """Split an unpunctuated inter-citation gap into `(right_for_prev, left_for_next)`."""
    strong = list(_INTER_CIT_STRONG_BREAK_RE.finditer(gap))
    if strong:
        left_cut = (
            strong[0].end()
            if gap[: strong[0].start()].strip() == ""
            else strong[-1].end()
        )
        return gap[: strong[0].start()], gap[left_cut:]

    and_matches = list(_INTER_CIT_AND_BREAK_RE.finditer(gap))
    if and_matches:
        clause_and = [
            m
            for m in and_matches
            if not (
                _INTER_CIT_AND_BLANK_NP_RE.match(gap[m.end() :]) is not None
                and _INTER_CIT_TRAILING_PREP_RE.search(gap[m.end() :]) is None
            )
        ]
        if clause_and:
            left_cut = (
                clause_and[0].end()
                if gap[: clause_and[0].start()].strip() == ""
                else clause_and[-1].end()
            )
            return gap[: clause_and[0].start()], gap[left_cut:]

    # Top-level comma fallback (outside parentheses)
    depth = 0
    commas: list[int] = []
    for idx, ch in enumerate(gap):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            commas.append(idx)
    if commas:
        right_for_prev = gap[: commas[0]]
        left_for_next = (
            gap[commas[0] + 1 :]
            if gap[: commas[0]].strip() == ""
            else gap[commas[-1] + 1 :]
        )
        return right_for_prev, left_for_next

    return gap, gap


def _compute_blank_line_note_flags(line: str, matches: list[re.Match[str]]) -> list[bool]:
    """Compute per-citation `is_blank_line_note` flags with coordinated-list sharing and gap isolation."""
    n = len(matches)
    m_bounds = [_citation_group_bounds(line, [m]) for m in matches]

    hard_left: list[int] = []
    hard_right: list[int] = []
    for i in range(n):
        m_start, m_end = m_bounds[i]
        left_limit = m_bounds[i - 1][1] if i > 0 else 0
        right_limit = m_bounds[i + 1][0] if i + 1 < n else len(line)

        left_raw = line[left_limit:m_start]
        last_sep = None
        for m_sep in _CLAUSE_SPLIT_RE.finditer(left_raw):
            last_sep = m_sep
        hard_left.append(left_limit + (last_sep.end() if last_sep is not None else 0))

        right_raw = line[m_end:right_limit]
        first_sep = _CLAUSE_SPLIT_RE.search(right_raw)
        hard_right.append(m_end + (first_sep.start() if first_sep is not None else len(right_raw)))

    # Group contiguous coordinated citation lists (e.g. `(a:2, b:4)`, `(e.g. a:2, b:4)`,
    # `a:2, b:4, and c:2`, `a:2 and b:4 are blank lines`) without merging independent clauses
    # like `Logic at a:2, and b:4 is a blank line` or `Logic at a:2 and b:4 is a blank line`.
    runs: list[tuple[int, int]] = []
    run_start = 0
    while run_start < n:
        left_prefix = line[hard_left[run_start] : m_bounds[run_start][0]]
        in_open_paren = left_prefix.rfind("(") > left_prefix.rfind(")")
        run_end = run_start
        saw_comma = False
        all_or_alt = True

        while run_end + 1 < n:
            between = line[m_bounds[run_end][1] : m_bounds[run_end + 1][0]]
            is_tight = _BLANK_LIST_TIGHT_RE.fullmatch(between) is not None
            is_comma = _BLANK_LIST_COMMA_RE.fullmatch(between) is not None
            if not (is_tight or is_comma):
                break
            if (
                not in_open_paren
                and not saw_comma
                and _BLANK_LIST_COMMA_AND_RE.fullmatch(between) is not None
            ):
                break
            if is_comma:
                saw_comma = True
            if _BLANK_LIST_OR_ALT_RE.search(between) is None:
                all_or_alt = False
            run_end += 1

        if run_end > run_start:
            right_tail = line[m_bounds[run_end][1] : hard_right[run_end]]
            if run_end + 1 < n and hard_right[run_end] == m_bounds[run_end + 1][0]:
                right_tail, _ = _split_inter_citation_gap(right_tail)
            closes_paren = in_open_paren and right_tail.lstrip(" \t*_").startswith(")")
            if not (
                closes_paren
                or all_or_alt
                or _BLANK_LIST_RIGHT_CONT_RE.match(right_tail) is not None
            ):
                runs.append((run_start, run_start))
                run_start += 1
                continue

        runs.append((run_start, run_end))
        run_start = run_end + 1

    flags = [False] * n
    for r_start, r_end in runs:
        left_slice = line[hard_left[r_start] : m_bounds[r_start][0]]
        if r_start > 0 and hard_left[r_start] == m_bounds[r_start - 1][1]:
            _, left_slice = _split_inter_citation_gap(left_slice)

        right_slice = line[m_bounds[r_end][1] : hard_right[r_end]]
        if r_end + 1 < n and hard_right[r_end] == m_bounds[r_end + 1][0]:
            right_slice, _ = _split_inter_citation_gap(right_slice)

        is_note = _has_blank_line_cue(left_slice) or _has_blank_line_cue(right_slice)
        for idx in range(r_start, r_end + 1):
            flags[idx] = is_note

    return flags


def _extract_citations_with_context(review_markdown: str) -> list[_ParsedCitation]:
    """Scan review Markdown (including <details>, excluding code fences & HTML comments) for citations."""
    if not review_markdown:
        return []

    cleaned = _strip_html_comments_preserving_lines(review_markdown)
    parsed: list[_ParsedCitation] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_quote_depth = 0
    in_stats_details = False

    for line in cleaned.splitlines():
        if in_fence:
            if fence_quote_depth > 0:
                leading_quotes = re.match(r"^[ \t]*(?:>[ \t]?)*", line)
                cur_depth = leading_quotes.group(0).count(">") if leading_quotes else 0
                if cur_depth < fence_quote_depth:
                    in_fence = False
                    fence_char = ""
                    fence_len = 0
                    fence_quote_depth = 0
            if in_fence:
                m_close = _BLOCKQUOTE_FENCE_RE.match(line)
                if (
                    m_close is not None
                    and m_close.group(1).count(">") == fence_quote_depth
                    and m_close.group(2)[0] == fence_char
                    and len(m_close.group(2)) >= fence_len
                    and line[m_close.end() :].strip() == ""
                ):
                    in_fence = False
                    fence_char = ""
                    fence_len = 0
                    fence_quote_depth = 0
                continue

        m_open = _BLOCKQUOTE_FENCE_RE.match(line)
        if m_open is not None:
            marker = m_open.group(2)
            trailing = line[m_open.end() :]
            if not (marker[0] == "`" and "`" in trailing):
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                fence_quote_depth = m_open.group(1).count(">")
                continue

        if "Token Usage & Review Stats" in line:
            in_stats_details = True
            continue
        if in_stats_details:
            if "</details>" in line.lower():
                in_stats_details = False
            continue

        matches = [m for m in _CITATION_RE.finditer(line) if not _is_inside_url(line, m.start())]
        if not matches:
            continue

        # Parse inline code spans once on the full line so backtick pairs are never split.
        line_code_spans = _find_inline_code_spans(line)

        # Group contiguous same-file citations separated only by tight inline conjunctions
        # ("and", "or", "/", "&") or comma-lists inside `(`...`)` (e.g. "`Sym` (`file:10`, `file:20`)"),
        # unless the trailing citation has its own right-parenthesized `(`Sym`)` binding.
        groups: list[list[re.Match[str]]] = []
        for m_idx, match in enumerate(matches):
            if groups:
                prev = groups[-1][-1]
                between = line[prev.end() : match.start()]
                if prev.group("path") == match.group("path"):
                    _, m_end = _citation_group_bounds(line, [match])
                    next_m_start = (
                        _citation_group_bounds(line, [matches[m_idx + 1]])[0]
                        if m_idx + 1 < len(matches)
                        else len(line)
                    )
                    has_own_right_bind = bool(
                        _extract_right_paren_anchors(line, line_code_spans, m_end, next_m_start)
                    )
                    if not has_own_right_bind:
                        if _TIGHT_CONJ_RE.fullmatch(between):
                            groups[-1].append(match)
                            continue
                        if _COMMA_CONJ_RE.fullmatch(between):
                            first_start, _ = _citation_group_bounds(line, groups[-1])
                            if _OPEN_PAREN_CIT_PREFIX_RE.search(line[:first_start]):
                                groups[-1].append(match)
                                continue
            groups.append([match])

        grp_bounds = [_citation_group_bounds(line, g) for g in groups]
        clause_bounds: list[tuple[int, int]] = []
        for g_idx in range(len(groups)):
            grp_start, grp_end = grp_bounds[g_idx]
            left_limit = grp_bounds[g_idx - 1][1] if g_idx > 0 else 0
            right_limit = grp_bounds[g_idx + 1][0] if g_idx + 1 < len(groups) else len(line)

            # Local sentence/table-cell slice used for removal, proposed-fix, and refutation cues.
            left_text = line[left_limit:grp_start]
            last_sep = None
            for m_sep in _CLAUSE_SPLIT_RE.finditer(left_text):
                last_sep = m_sep
            clause_start = left_limit + (last_sep.end() if last_sep is not None else 0)

            right_text = line[grp_end:right_limit]
            first_sep = _CLAUSE_SPLIT_RE.search(right_text)
            clause_end = grp_end + (first_sep.start() if first_sep is not None else len(right_text))
            clause_bounds.append((clause_start, clause_end))

        blank_note_flags = _compute_blank_line_note_flags(line, matches)
        match_index_by_id = {id(m): idx for idx, m in enumerate(matches)}

        prev_group_rel_path = ""
        prev_group_is_refutation = False
        prev_group_anchor_groups: tuple[_BoundAnchorGroup, ...] = ()
        for g_idx, grp in enumerate(groups):
            grp_start, grp_end = grp_bounds[g_idx]

            left_limit = grp_bounds[g_idx - 1][1] if g_idx > 0 else 0
            right_limit = grp_bounds[g_idx + 1][0] if g_idx + 1 < len(groups) else len(line)

            clause_start, clause_end = clause_bounds[g_idx]
            local_clause = line[clause_start:clause_end]

            anchor_groups = _bind_immediate_anchor_groups(
                line,
                line_code_spans,
                grp_start,
                grp_end,
                prev_grp_end=left_limit,
                next_grp_start=right_limit,
                group_size=len(grp),
            )

            rel_path_grp = grp[0].group("path")
            if (
                not anchor_groups
                and prev_group_is_refutation
                and prev_group_rel_path == rel_path_grp
                and prev_group_anchor_groups
                and _CORRECTION_ARROW_RE.fullmatch(line[left_limit:grp_start]) is not None
            ):
                anchor_groups = prev_group_anchor_groups

            same_file_other = any(
                other_g_idx != g_idx and other_grp[0].group("path") == rel_path_grp
                for other_g_idx, other_grp in enumerate(groups)
            )
            before_window = line[max(clause_start, grp_start - 50) : grp_start]
            after_window = line[grp_end : min(clause_end, grp_end + 45)]
            is_refutation = same_file_other and bool(
                _REFUTATION_BEFORE_RE.search(before_window)
                or _REFUTATION_AFTER_RE.search(after_window)
            )
            is_removal = bool(_REMOVAL_CUE_RE.search(local_clause))
            is_proposed_fix = bool(_PROPOSED_FIX_CUE_RE.search(local_clause))
            prev_group_rel_path = rel_path_grp
            prev_group_is_refutation = is_refutation
            prev_group_anchor_groups = anchor_groups

            for m in grp:
                rel_path = m.group("path")
                spans = _parse_citation_spans(m)
                if not spans:
                    continue
                start_line = spans[0][0]
                end_line = spans[0][1]
                parsed.append(
                    _ParsedCitation(
                        rel_path=rel_path,
                        start_line=start_line,
                        end_line=end_line,
                        spans=spans,
                        raw_citation=m.group(0),
                        anchor_groups=anchor_groups,
                        is_refutation=is_refutation,
                        is_removal=is_removal,
                        is_proposed_fix=is_proposed_fix,
                        is_blank_line_note=blank_note_flags[match_index_by_id[id(m)]],
                    )
                )

    return parsed


def _line_indent(line: str) -> int:
    expanded = line.expandtabs(4)
    return len(expanded) - len(expanded.lstrip(" "))


def _is_raw_string_start(text: str, idx: int) -> str | None:
    """If `text[idx:]` starts a C++11 raw string literal (`R"delim(`), return `delim`, else None."""
    n = len(text)
    if text[idx] != "R" or idx + 1 >= n or text[idx + 1] != '"':
        return None
    if idx > 0 and (text[idx - 1].isalnum() or text[idx - 1] == "_"):
        # Allow standard string literal prefixes: u8R", uR", UR", LR"
        if idx >= 2 and text[idx - 2 : idx] == "u8":
            if idx > 2 and (text[idx - 3].isalnum() or text[idx - 3] == "_"):
                return None
        elif text[idx - 1] in ("u", "U", "L"):
            if idx > 1 and (text[idx - 2].isalnum() or text[idx - 2] == "_"):
                return None
        else:
            return None
    paren_idx = text.find("(", idx + 2, min(n, idx + 19))
    if paren_idx == -1:
        return None
    delim = text[idx + 2 : paren_idx]
    if any(ch.isspace() or ch in ("\\", "(", ")", '"') for ch in delim):
        return None
    return delim


def _strip_cpp_line_comment(line: str) -> str:
    """Strip C++ `//...` comments and same-line `/* ... */` comments outside literals."""
    if "//" not in line and "/*" not in line:
        return line
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "/" and i + 1 < n:
            nxt = line[i + 1]
            if nxt == "/":
                break
            if nxt == "*":
                end = line.find("*/", i + 2)
                if end == -1:
                    break
                out.append(" " * (end + 2 - i))
                i = end + 2
                continue
        delim = _is_raw_string_start(line, i)
        if delim is not None:
            marker = f"){delim}\""
            start_body = i + 2 + len(delim) + 1
            end = line.find(marker, start_body)
            if end == -1:
                out.append(line[i:])
                break
            end_tok = end + len(marker)
            out.append(line[i:end_tok])
            i = end_tok
            continue
        if ch == '"':
            j = i + 1
            while j < n:
                if line[j] == "\\" and j + 1 < n:
                    j += 2
                elif line[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            out.append(line[i:j])
            i = j
            continue
        if ch.isdigit() and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")):
            j = i + 1
            while j < n and (line[j].isalnum() or line[j] in ("'", "_", ".")):
                j += 1
            out.append(line[i:j])
            i = j
            continue
        if ch == "'":
            j = i + 1
            while j < n:
                if line[j] == "\\" and j + 1 < n:
                    j += 2
                elif line[j] == "'":
                    j += 1
                    break
                else:
                    j += 1
            out.append(line[i:j])
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _iter_cpp_code_chars(
    text: str,
    start_col: int,
    in_block_comment: bool,
    raw_string_delim: str | None,
) -> tuple[list[tuple[int, str]], bool, str | None]:
    """Extract (col, char) code tokens on a C++ line, skipping comments, strings, chars, and digit separators."""
    tokens: list[tuple[int, str]] = []
    i = start_col
    n = len(text)
    while i < n:
        if in_block_comment:
            end = text.find("*/", i)
            if end == -1:
                break
            in_block_comment = False
            i = end + 2
            continue
        if raw_string_delim is not None:
            marker = f"){raw_string_delim}\""
            end = text.find(marker, i)
            if end == -1:
                break
            raw_string_delim = None
            i = end + len(marker)
            continue
        ch = text[i]
        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                break
            if nxt == "*":
                in_block_comment = True
                i += 2
                continue
        delim = _is_raw_string_start(text, i)
        if delim is not None:
            raw_string_delim = delim
            i = i + 2 + len(delim) + 1
            continue
        if ch == '"':
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            continue
        if ch.isdigit() and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            tokens.append((i, ch))
            i += 1
            while i < n and (text[i].isalnum() or text[i] in ("'", "_", ".")):
                i += 1
            continue
        if ch == "'":
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                elif text[i] == "'":
                    i += 1
                    break
                else:
                    i += 1
            continue
        tokens.append((i, ch))
        i += 1
    return tokens, in_block_comment, raw_string_delim


def _find_cpp_body_brace(
    file_lines: list[str],
    start_idx: int,
    start_col: int,
    *,
    is_container: bool,
    max_lookahead: int = 40,
) -> tuple[int, int, bool] | None:
    """Find the body-opening `{` for a C++ declaration starting at `(start_idx, start_col)`.

    Returns `(body_open_line_1based, body_open_col_0based, is_closed_inline)` or `None` if the
    declaration is a prototype/statement ending in `;` or fails to open a `{` block.
    """
    end_idx = min(len(file_lines), start_idx + max_lookahead)
    in_block_comment = False
    raw_string_delim: str | None = None
    in_params = not is_container
    params_paren_depth = 0
    params_brace_depth = 0
    in_init_list = False
    in_requires = False
    paren_depth = 0
    bracket_depth = 0
    skip_brace_depth = 0
    last_sig_char = ")" if not is_container else ""

    for line_idx in range(start_idx, end_idx):
        raw_line = file_lines[line_idx]
        if line_idx > start_idx and not in_block_comment and raw_string_delim is None:
            if raw_line.lstrip().startswith("#"):
                continue
        col0 = start_col if line_idx == start_idx else 0
        tokens, in_block_comment, raw_string_delim = _iter_cpp_code_chars(
            raw_line,
            col0,
            in_block_comment,
            raw_string_delim,
        )
        t_idx = 0
        num_tokens = len(tokens)
        while t_idx < num_tokens:
            col, ch = tokens[t_idx]
            if in_params:
                if ch == "(":
                    params_paren_depth += 1
                elif ch == ")":
                    params_paren_depth -= 1
                    if params_paren_depth == 0:
                        in_params = False
                        last_sig_char = ")"
                    elif params_paren_depth < 0:
                        return None
                elif ch == "{":
                    params_brace_depth += 1
                elif ch == "}":
                    params_brace_depth = max(0, params_brace_depth - 1)
                elif ch == ";" and params_brace_depth == 0:
                    return None
                t_idx += 1
                continue

            if skip_brace_depth > 0:
                if ch == "{":
                    skip_brace_depth += 1
                elif ch == "}":
                    skip_brace_depth -= 1
                    if skip_brace_depth == 0:
                        last_sig_char = "}"
                t_idx += 1
                continue

            if ch == "(":
                paren_depth += 1
                last_sig_char = "("
                t_idx += 1
                continue
            if ch == ")":
                if paren_depth == 0:
                    return None
                paren_depth -= 1
                last_sig_char = ")"
                t_idx += 1
                continue
            if ch == "[":
                if in_init_list and paren_depth == 0 and bracket_depth == 0:
                    return None
                bracket_depth += 1
                last_sig_char = "["
                t_idx += 1
                continue
            if ch == "]":
                if bracket_depth == 0:
                    return None
                bracket_depth -= 1
                last_sig_char = "]"
                t_idx += 1
                continue
            if paren_depth > 0 or bracket_depth > 0:
                t_idx += 1
                continue

            if ch == ";":
                return None
            if (
                not is_container
                and not in_init_list
                and ch == "r"
                and raw_line[col : col + 8] == "requires"
                and (col == 0 or not (raw_line[col - 1].isalnum() or raw_line[col - 1] == "_"))
                and (
                    col + 8 >= len(raw_line)
                    or not (raw_line[col + 8].isalnum() or raw_line[col + 8] == "_")
                )
            ):
                in_requires = True
            if (
                not is_container
                and ch == ":"
                and t_idx + 1 < num_tokens
                and tokens[t_idx + 1][1] == ":"
                and tokens[t_idx + 1][0] == col + 1
            ):
                last_sig_char = ":"
                t_idx += 2
                continue
            if not is_container and not in_requires and ch == ":":
                in_init_list = True
                last_sig_char = ":"
                t_idx += 1
                continue
            if ch == "{":
                if in_init_list and (last_sig_char.isalnum() or last_sig_char in ("_", ">")):
                    skip_brace_depth = 1
                    t_idx += 1
                    continue
                # Found body-opening `{`; check if it closes on this exact same line.
                depth = 1
                is_closed_inline = False
                for _, rem_ch in tokens[t_idx + 1 :]:
                    if rem_ch == "{":
                        depth += 1
                    elif rem_ch == "}":
                        depth -= 1
                        if depth == 0:
                            is_closed_inline = True
                            break
                return (line_idx + 1, col, is_closed_inline)
            if ch == "}":
                return None
            if not is_container and not in_init_list and not in_requires and ch in ("=", "?", "|"):
                return None
            if not ch.isspace():
                last_sig_char = ch
            t_idx += 1

    return None


def _find_python_header_end(
    file_lines: list[str],
    start_idx: int,
    max_lookahead: int = 25,
) -> tuple[int, bool] | None:
    """Find the `:` ending a Python `def`/`class` header. Returns `(open_line_1based, is_closed_inline)`."""
    end_idx = min(len(file_lines), start_idx + max_lookahead)
    depth = 0
    for line_idx in range(start_idx, end_idx):
        text = file_lines[line_idx]
        i = 0
        n = len(text)
        while i < n:
            ch = text[i]
            if ch == "#":
                break
            if ch in ("'", '"'):
                quote = ch
                if text[i : i + 3] == quote * 3:
                    end_q = text.find(quote * 3, i + 3)
                    if end_q == -1:
                        break
                    i = end_q + 3
                    continue
                i += 1
                while i < n:
                    if text[i] == "\\" and i + 1 < n:
                        i += 2
                    elif text[i] == quote:
                        i += 1
                        break
                    else:
                        i += 1
                continue
            if ch in ("(", "[", "{"):
                depth += 1
            elif ch in (")", "]", "}"):
                depth = max(0, depth - 1)
            elif ch == ":" and depth == 0:
                rest = text[i + 1 :]
                hash_idx = rest.find("#")
                if hash_idx != -1:
                    rest = rest[:hash_idx]
                return (line_idx + 1, bool(rest.strip()))
            i += 1
    return None


def _inspect_decl_header(
    file_lines: list[str],
    line_idx: int,
    rel_path: str,
) -> _DeclHeaderInfo | None:
    """Inspect whether `file_lines[line_idx]` starts a body-opening declaration header."""
    if line_idx < 0 or line_idx >= len(file_lines):
        return None
    raw_line = file_lines[line_idx]
    is_python_file = rel_path.endswith(".py")
    is_cpp_file = rel_path.endswith(_CPP_EXTS)

    if not is_cpp_file:
        m_py_def = _PY_DEF_RE.match(raw_line)
        if m_py_def is not None:
            py_end = _find_python_header_end(file_lines, line_idx)
            if py_end is None:
                return None
            return _DeclHeaderInfo(
                kind="py_block",
                decl_name=m_py_def.group("name"),
                header_line=line_idx + 1,
                body_open_line=py_end[0],
                body_open_col=-1,
                is_closed_inline=py_end[1],
            )

    if is_python_file:
        m_py_cls = _PY_CLASS_RE.match(raw_line)
        if m_py_cls is None:
            return None
        py_end = _find_python_header_end(file_lines, line_idx)
        if py_end is None:
            return None
        return _DeclHeaderInfo(
            kind="py_block",
            decl_name=m_py_cls.group("name"),
            header_line=line_idx + 1,
            body_open_line=py_end[0],
            body_open_col=-1,
            is_closed_inline=py_end[1],
        )

    cleaned = _strip_cpp_line_comment(raw_line)
    if not cleaned.strip():
        return None

    m_suite = _BOOST_TEST_SUITE_RE.match(cleaned)
    if m_suite is not None:
        return _DeclHeaderInfo(
            kind="boost_suite",
            decl_name=m_suite.group("name"),
            header_line=line_idx + 1,
            body_open_line=line_idx + 1,
            body_open_col=-1,
            is_closed_inline=False,
        )

    m_case = _BOOST_OR_FUZZ_CASE_RE.match(cleaned)
    if m_case is not None:
        brace_info = _find_cpp_body_brace(
            file_lines,
            line_idx,
            m_case.start("params"),
            is_container=False,
        )
        if brace_info is None:
            return None
        macro = m_case.group("macro")
        params_txt = m_case.group("params")
        first_arg = params_txt[1:-1].split(",", 1)[0].strip()
        case_decl_name = f"{macro}({first_arg})" if macro.startswith("FUZZ_TARGET") else f"{macro}{params_txt}"
        return _DeclHeaderInfo(
            kind="cpp_func",
            decl_name=case_decl_name,
            header_line=line_idx + 1,
            body_open_line=brace_info[0],
            body_open_col=brace_info[1],
            is_closed_inline=brace_info[2],
        )

    m_cont = _CPP_CONTAINER_RE.match(cleaned)
    if m_cont is not None:
        brace_info = _find_cpp_body_brace(
            file_lines,
            line_idx,
            m_cont.end("name"),
            is_container=True,
        )
        if brace_info is None:
            return None
        return _DeclHeaderInfo(
            kind="cpp_container",
            decl_name=m_cont.group("name"),
            header_line=line_idx + 1,
            body_open_line=brace_info[0],
            body_open_col=brace_info[1],
            is_closed_inline=brace_info[2],
        )

    if _CPP_NON_DECL_START_RE.match(cleaned):
        return None

    def _prev_nonblank_code_line() -> tuple[int, str]:
        p_idx = line_idx - 1
        while p_idx >= 0:
            p_clean = _strip_cpp_line_comment(file_lines[p_idx]).strip()
            if p_clean:
                return p_idx, p_clean
            p_idx -= 1
        return -1, ""

    decl_name = ""
    params_col = -1
    m_func = _CPP_FUNC_DECL_RE.match(cleaned)
    if m_func is not None:
        decl_name = (
            m_func.group("fname")
            or m_func.group("dtor")
            or m_func.group("qctor")
            or m_func.group("convop")
            or ""
        )
        params_col = m_func.start("params")
    else:
        m_exp = _CPP_EXPLICIT_CTOR_RE.match(cleaned)
        if m_exp is not None:
            decl_name = m_exp.group("name")
            params_col = m_exp.start("params")
        else:
            m_ctor = _CPP_UNQUAL_CTOR_RE.match(cleaned)
            if m_ctor is not None:
                _, prev_clean = _prev_nonblank_code_line()
                if not prev_clean.endswith((":", ",", "?")):
                    decl_name = m_ctor.group("name")
                    params_col = m_ctor.start("params")
            if not decl_name:
                m_split = _CPP_SPLIT_METHOD_RE.match(cleaned)
                if m_split is not None and line_idx > 0:
                    prev_idx, prev_clean = _prev_nonblank_code_line()
                    if (
                        prev_idx >= 0
                        and _line_indent(file_lines[prev_idx]) <= _line_indent(raw_line)
                        and _CPP_STANDALONE_RET_TYPE_RE.match(prev_clean)
                    ):
                        decl_name = m_split.group("name")
                        params_col = m_split.start("params")

    if not decl_name or params_col < 0:
        return None

    brace_info = _find_cpp_body_brace(
        file_lines,
        line_idx,
        params_col,
        is_container=False,
    )
    if brace_info is None:
        return None
    return _DeclHeaderInfo(
        kind="cpp_func",
        decl_name=decl_name,
        header_line=line_idx + 1,
        body_open_line=brace_info[0],
        body_open_col=brace_info[1],
        is_closed_inline=brace_info[2],
    )


def _advance_python_triple_quote_state(line: str, active_delim: str | None) -> str | None:
    """Update triple-quoted string state across a Python source line."""
    i = 0
    n = len(line)
    while i < n:
        if active_delim is not None:
            end = line.find(active_delim, i)
            if end == -1:
                return active_delim
            # Ensure closing delimiter is not escaped by an odd run of backslashes
            bs = 0
            k = end - 1
            while k >= i and line[k] == "\\":
                bs += 1
                k -= 1
            if bs % 2 == 1:
                i = end + 1
                continue
            active_delim = None
            i = end + 3
            continue
        ch = line[i]
        if ch == "#":
            break
        if ch in ("'", '"'):
            if line[i : i + 3] == ch * 3:
                active_delim = ch * 3
                i += 3
                continue
            i += 1
            while i < n:
                if line[i] == "\\" and i + 1 < n:
                    i += 2
                elif line[i] == ch:
                    i += 1
                    break
                else:
                    i += 1
            continue
        i += 1
    return active_delim


def _find_decl_block_end(
    file_lines: list[str],
    decl: _DeclHeaderInfo,
    rel_path: str,
    max_line: int,
) -> tuple[int, bool]:
    """Return `(end_line_1based, closed)` for `decl` capped at `max_line`."""
    cap = min(len(file_lines), max_line)
    if decl.is_closed_inline:
        return (min(cap, decl.body_open_line), decl.body_open_line <= cap)
    if decl.body_open_line >= cap:
        return (cap, False)

    if decl.kind == "boost_suite":
        decl_indent = _line_indent(file_lines[decl.header_line - 1])
        for ln in range(decl.header_line + 1, cap + 1):
            cleaned = _strip_cpp_line_comment(file_lines[ln - 1])
            if _BOOST_TEST_SUITE_END_RE.match(cleaned):
                return (ln, True)
            if _BOOST_TEST_SUITE_RE.match(cleaned) and _line_indent(file_lines[ln - 1]) <= decl_indent:
                return (ln - 1, True)
        return (cap, False)

    if decl.kind == "py_block":
        decl_indent = _line_indent(file_lines[decl.header_line - 1])
        triple_delim: str | None = None
        for ln in range(decl.body_open_line + 1, cap + 1):
            raw = file_lines[ln - 1]
            if triple_delim is None:
                stripped = raw.lstrip()
                if stripped and not stripped.startswith("#"):
                    if _line_indent(raw) <= decl_indent:
                        return (ln - 1, True)
            triple_delim = _advance_python_triple_quote_state(raw, triple_delim)
        return (cap, False)

    # Brace-delimited C++ function or container
    decl_indent = _line_indent(file_lines[decl.header_line - 1])
    depth = 0
    in_block_comment = False
    raw_string_delim: str | None = None
    for ln in range(decl.body_open_line, cap + 1):
        raw = file_lines[ln - 1]
        if (
            decl.kind == "cpp_func"
            and ln > decl.body_open_line
            and not in_block_comment
            and raw_string_delim is None
        ):
            stripped = raw.lstrip()
            if (
                stripped
                and not stripped.startswith(("#", "//", "/*", "{", "}"))
                and _line_indent(raw) <= decl_indent
            ):
                if _BOOST_TEST_SUITE_END_RE.match(_strip_cpp_line_comment(raw)):
                    return (ln - 1, True)
                other = _inspect_decl_header(file_lines, ln - 1, rel_path)
                if other is not None and other.kind in ("cpp_func", "cpp_container", "boost_suite"):
                    return (ln - 1, True)

        col0 = decl.body_open_col if ln == decl.body_open_line else 0
        tokens, in_block_comment, raw_string_delim = _iter_cpp_code_chars(
            raw,
            col0,
            in_block_comment,
            raw_string_delim,
        )
        for _, ch in tokens:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return (ln, True)
    return (cap, False)


def _decl_encloses_line(
    file_lines: list[str],
    decl: _DeclHeaderInfo,
    target_line: int,
    rel_path: str,
) -> Literal["enclosed", "off_by_one", "not_enclosed"]:
    """Check whether `decl` truly encloses `target_line` (1-based)."""
    if target_line <= decl.header_line:
        return "not_enclosed"

    if decl.kind in ("cpp_func", "cpp_container"):
        if target_line <= decl.body_open_line:
            first_cited_stripped = _strip_cpp_line_comment(file_lines[target_line - 1]).strip()
            if first_cited_stripped in ("{", "{}", "{ }", "const", "noexcept", "override", "final"):
                return "off_by_one"
            return "enclosed"
        if decl.is_closed_inline:
            return "not_enclosed"

        block_end, block_closed = _find_decl_block_end(file_lines, decl, rel_path, target_line)
        if block_end < target_line:
            return "not_enclosed"
        # Only reject bare `}` / `};` when `decl` itself actually closed on `target_line`
        # (not an inner block's `}` while `decl` is still open).
        if block_closed and block_end == target_line:
            first_cited_stripped = _strip_cpp_line_comment(file_lines[target_line - 1]).strip()
            if first_cited_stripped in ("}", "};"):
                return "not_enclosed"
        return "enclosed"

    if decl.kind == "boost_suite":
        block_end, block_closed = _find_decl_block_end(file_lines, decl, rel_path, target_line)
        if block_end < target_line:
            return "not_enclosed"
        if (
            block_closed
            and block_end == target_line
            and _BOOST_TEST_SUITE_END_RE.match(_strip_cpp_line_comment(file_lines[target_line - 1]))
        ):
            return "not_enclosed"
        return "enclosed"

    # Python `def` / `class`
    if target_line <= decl.body_open_line:
        return "enclosed"
    if decl.is_closed_inline:
        return "not_enclosed"
    block_end, _ = _find_decl_block_end(file_lines, decl, rel_path, target_line)
    return "enclosed" if block_end >= target_line else "not_enclosed"


def _has_enclosing_declaration(
    file_lines: list[str],
    anchor: _Anchor,
    match_lines: list[int],
    spans: tuple[tuple[int, int], ...],
    rel_path: str,
) -> bool:
    """Return True if any occurrence in `match_lines` is a declaration header naming `anchor` that encloses a cited span."""
    if anchor.is_literal:
        return False
    for s_ln, _e_ln in spans:
        for cand_ln in reversed(match_lines):
            if cand_ln >= s_ln:
                continue
            decl_info = _inspect_decl_header(file_lines, cand_ln - 1, rel_path)
            if decl_info is None:
                continue
            if not _anchor_matches_line(anchor, decl_info.decl_name):
                continue
            status = _decl_encloses_line(file_lines, decl_info, s_ln, rel_path)
            if status == "off_by_one":
                break
            if status == "enclosed":
                return True
    return False


def _anchor_matches_line(anchor: _Anchor, line_text: str) -> bool:
    if anchor.is_literal:
        return anchor.text in line_text
    return (
        re.search(
            rf"(?<![A-Za-z0-9_]){re.escape(anchor.text)}(?![A-Za-z0-9_])",
            line_text,
        )
        is not None
    )


def _format_snippet(file_lines: list[str], start_line: int, end_line: int, *, max_lines: int = 4) -> str:
    lo = max(1, start_line)
    hi = min(len(file_lines), end_line)
    if lo > hi:
        return ""
    total = hi - lo + 1
    out: list[str] = []
    if total <= max_lines:
        indices = list(range(lo, hi + 1))
    else:
        head_n = max(1, max_lines - 1)
        indices = list(range(lo, lo + head_n)) + [hi]
    prev_idx = 0
    for idx in indices:
        if prev_idx and idx > prev_idx + 1:
            out.append("    ...")
        raw = file_lines[idx - 1].rstrip("\r\n")
        if len(raw) > _MAX_SNIPPET_LINE_CHARS:
            raw = raw[: _MAX_SNIPPET_LINE_CHARS - 3] + "..."
        out.append(f"  {idx}: {raw}")
        prev_idx = idx
    return "\n".join(out)


def verify_review_citations(
    review_markdown: str,
    *,
    repo_root: Path | None,
    head_sha: str = "",
    diff_text: str = "",
) -> list[CitationIssue]:
    """Deterministically verify file existence, line bounds, blank/brace targets, and bound symbol fidelity.

    Checks citations both outside and inside `<details>` (excluding fenced code blocks,
    HTML comments, and the stats table). Designed for near-zero false positives:
    - Files deleted by the PR diff are not flagged as missing.
    - Single-line citations pointing to blank or bare-brace lines (`{`, `}`, `};`) are flagged
      deterministically (skipping refutations, removals, multi-line/multi-span citations, and
      explicit blank/empty-line notes).
    - `symbol_mismatch` uses a strict immediate-binding whitelist (never sweeping wide English prose).
    - Enclosing function/class names above a cited body line are not flagged as drifted
      (except an off-by-1 citation landing on a bare `{` directly below the signature).
    - Test/function header citations describing symbols inside their body are accepted.
    - Explicit refutations of an auditor's wrong line paired with the corrected citation
      on the same line are skipped.
    """
    citations = _extract_citations_with_context(review_markdown)
    if not citations:
        return []

    read_mode = _resolve_repo_read_mode(repo_root, head_sha)
    deleted_files, removed_by_file = _parse_diff_removals(diff_text)
    file_cache: dict[str, tuple[list[str] | None, bool, bool]] = {}

    issues: list[CitationIssue] = []
    seen_keys: set[tuple[str, str, int, int]] = set()

    def _add_issue(issue: CitationIssue) -> None:
        key = (issue.kind, issue.rel_path, issue.start_line, issue.end_line)
        if key not in seen_keys:
            seen_keys.add(key)
            issues.append(issue)

    for cit in citations:
        if cit.is_refutation:
            continue

        posix_parts = PurePosixPath(cit.rel_path).parts
        if ".." in posix_parts or cit.rel_path.startswith("/"):
            _add_issue(
                CitationIssue(
                    kind="path_traversal",
                    rel_path=cit.rel_path,
                    start_line=cit.start_line,
                    end_line=cit.end_line,
                    raw_citation=cit.raw_citation,
                    detail=f"Citation path `{cit.raw_citation}` contains path traversal.",
                )
            )
            continue

        invalid_span = next(((s_ln, e_ln) for s_ln, e_ln in cit.spans if s_ln < 1 or e_ln < s_ln), None)
        if invalid_span is not None:
            bad_s, bad_e = invalid_span
            _add_issue(
                CitationIssue(
                    kind="invalid_range",
                    rel_path=cit.rel_path,
                    start_line=bad_s,
                    end_line=bad_e,
                    raw_citation=cit.raw_citation,
                    detail=(
                        f"Citation `{cit.raw_citation}` has an invalid line range "
                        f"({bad_s}..{bad_e})."
                    ),
                )
            )
            continue

        if read_mode == "skip" or repo_root is None:
            continue

        if cit.rel_path not in file_cache:
            file_cache[cit.rel_path] = _load_repo_file_lines(
                cit.rel_path,
                repo_root=repo_root,
                read_mode=read_mode,
                head_sha=head_sha,
            )
        file_lines, escaped_root, too_large = file_cache[cit.rel_path]

        if escaped_root:
            _add_issue(
                CitationIssue(
                    kind="path_traversal",
                    rel_path=cit.rel_path,
                    start_line=cit.start_line,
                    end_line=cit.end_line,
                    raw_citation=cit.raw_citation,
                    detail=f"Citation `{cit.raw_citation}` escapes the repository root.",
                )
            )
            continue

        if too_large:
            continue

        if file_lines is None:
            if cit.rel_path in deleted_files:
                continue
            _add_issue(
                CitationIssue(
                    kind="missing_file",
                    rel_path=cit.rel_path,
                    start_line=cit.start_line,
                    end_line=cit.end_line,
                    raw_citation=cit.raw_citation,
                    detail=f"Cited file `{cit.rel_path}` does not exist at the reviewed commit.",
                )
            )
            continue

        total_lines = len(file_lines)
        oob_span = next(((s_ln, e_ln) for s_ln, e_ln in cit.spans if s_ln > total_lines or e_ln > total_lines), None)
        if oob_span is not None:
            bad_s, bad_e = oob_span
            _add_issue(
                CitationIssue(
                    kind="out_of_bounds",
                    rel_path=cit.rel_path,
                    start_line=bad_s,
                    end_line=bad_e,
                    raw_citation=cit.raw_citation,
                    detail=(
                        f"Citation `{cit.raw_citation}` is out of bounds "
                        f"(`{cit.rel_path}` has {total_lines} lines)."
                    ),
                )
            )
            continue

        emitted_symbol_mismatch = False
        if cit.anchor_groups and not cit.is_proposed_fix:
            cited_slice: list[str] = []
            for s_ln, e_ln in cit.spans:
                cited_slice.extend(file_lines[s_ln - 1 : e_ln])

            # In a 2-hop "`Inner` in|inside `Outer` (`path:line`)" binding, citing the Outer
            # function/class header directly (so Outer matches on the cited line itself) is valid.
            outer_direct_match = any(
                grp.is_outer_context
                and any(
                    _anchor_matches_line(anchor, ln_text)
                    for anchor in grp.anchors
                    for ln_text in cited_slice
                )
                for grp in cit.anchor_groups
            )

            if not outer_direct_match:
                decl_body_slice: list[str] | None = None
                nearby_removed: list[str] | None = None
                mismatched_anchors: list[tuple[int, int, int, _Anchor]] = []
                seen_mismatch_keys: set[tuple[str, bool]] = set()

                for grp in cit.anchor_groups:
                    # 1. Direct match on cited line(s)
                    if any(
                        _anchor_matches_line(anchor, ln_text)
                        for anchor in grp.anchors
                        for ln_text in cited_slice
                    ):
                        continue

                    # 2. Single-line declaration header citing a symbol used inside that block/test body
                    if decl_body_slice is None:
                        decl_body_slice = []
                        for s_ln, e_ln in cit.spans:
                            if s_ln == e_ln:
                                decl_info = _inspect_decl_header(file_lines, s_ln - 1, cit.rel_path)
                                if decl_info is not None:
                                    body_end, _ = _find_decl_block_end(
                                        file_lines,
                                        decl_info,
                                        cit.rel_path,
                                        min(total_lines, s_ln + 60),
                                    )
                                    if body_end > s_ln:
                                        decl_body_slice.extend(file_lines[s_ln:body_end])
                    if decl_body_slice and any(
                        _anchor_matches_line(anchor, ln_text)
                        for anchor in grp.anchors
                        for ln_text in decl_body_slice
                    ):
                        continue

                    # 3. Removed symbol in the diff hunk covering this citation
                    if cit.is_removal and cit.rel_path in removed_by_file:
                        if nearby_removed is None:
                            nearby_removed = [
                                text
                                for approx_ln, text in removed_by_file[cit.rel_path]
                                if any(s_ln - 15 <= approx_ln <= e_ln + 15 for s_ln, e_ln in cit.spans)
                            ]
                        if any(
                            _anchor_matches_line(anchor, rem_text)
                            for anchor in grp.anchors
                            for rem_text in nearby_removed
                        ):
                            continue

                    # 4. Check enclosing declarations or drift elsewhere in this exact file
                    grp_enclosed = False
                    grp_mismatches: list[tuple[int, int, int, _Anchor]] = []
                    for anchor in grp.anchors:
                        match_lines = [
                            idx + 1
                            for idx, ln_text in enumerate(file_lines)
                            if _anchor_matches_line(anchor, ln_text)
                        ]
                        if not match_lines:
                            continue

                        # Exempt enclosing function/class/namespace declaration headers above the cited body line,
                        # EXCEPT an off-by-1 citation that starts on a bare opening brace directly under the signature.
                        if _has_enclosing_declaration(
                            file_lines,
                            anchor,
                            match_lines,
                            cit.spans,
                            cit.rel_path,
                        ):
                            grp_enclosed = True
                            break

                        dist, nearest = min(
                            (
                                min(
                                    0
                                    if s_ln <= ln <= e_ln
                                    else min(abs(ln - s_ln), abs(ln - e_ln))
                                    for s_ln, e_ln in cit.spans
                                ),
                                ln,
                            )
                            for ln in match_lines
                        )
                        grp_mismatches.append((dist, len(match_lines), nearest, anchor))

                    if not grp_enclosed:
                        for item in grp_mismatches:
                            mkey = (item[3].text, item[3].is_literal)
                            if mkey not in seen_mismatch_keys:
                                seen_mismatch_keys.add(mkey)
                                mismatched_anchors.append(item)

                if mismatched_anchors:
                    # Prioritize most specific (rarest + nearest) drifted anchors
                    mismatched_anchors.sort(key=lambda item: (item[0] > 200, item[1], item[0]))
                    best_dist, _, best_line, _ = mismatched_anchors[0]
                    anchor_labels = ", ".join(f"`{item[3].text}`" for item in mismatched_anchors[:3])
                    suggested_lines = tuple(dict.fromkeys(item[2] for item in mismatched_anchors[:3]))

                    cited_snippet = _format_snippet(file_lines, cit.start_line, cit.end_line, max_lines=4)
                    suggested_snippet = _format_snippet(
                        file_lines,
                        max(1, best_line - 1),
                        min(total_lines, best_line + 1),
                        max_lines=3,
                    )
                    _add_issue(
                        CitationIssue(
                            kind="symbol_mismatch",
                            rel_path=cit.rel_path,
                            start_line=cit.start_line,
                            end_line=cit.end_line,
                            raw_citation=cit.raw_citation,
                            detail=(
                                f"Citation `{cit.raw_citation}` does not contain {anchor_labels} "
                                f"(nearest match in `{cit.rel_path}` is at line {best_line}, off by {best_dist} line(s))."
                            ),
                            cited_snippet=cited_snippet,
                            suggested_lines=suggested_lines,
                            suggested_snippet=suggested_snippet,
                        )
                    )
                    emitted_symbol_mismatch = True

        # Deterministic zero-NLP check: truly single-line citation pointing to a blank or bare-brace line
        if not emitted_symbol_mismatch and not cit.is_removal and len(cit.spans) == 1:
            s_ln, e_ln = cit.spans[0]
            if s_ln == e_ln:
                bad_tok = file_lines[s_ln - 1].strip()
                if bad_tok in _BARE_BRACE_LINES and not (bad_tok == "" and cit.is_blank_line_note):
                    if bad_tok == "":
                        detail = (
                            f"Citation `{cit.raw_citation}` points to a blank line "
                            f"(line {s_ln} of `{cit.rel_path}` is empty)."
                        )
                    else:
                        detail = (
                            f"Citation `{cit.raw_citation}` points to a bare brace line "
                            f"(`{bad_tok}` at line {s_ln} of `{cit.rel_path}`)."
                        )
                    _add_issue(
                        CitationIssue(
                            kind="blank_or_brace_line",
                            rel_path=cit.rel_path,
                            start_line=s_ln,
                            end_line=s_ln,
                            raw_citation=cit.raw_citation,
                            detail=detail,
                            cited_snippet=_format_snippet(
                                file_lines,
                                max(1, s_ln - 1),
                                min(total_lines, s_ln + 1),
                                max_lines=3,
                            ),
                        )
                    )

    return issues


def format_citation_mismatches_for_repair(
    issues: list[CitationIssue],
    *,
    max_issues: int = _MAX_ISSUES_IN_REPORT,
) -> str:
    """Render deterministic citation mismatches and ground-truth snippets for a 1-turn Judge repair."""
    if not issues:
        return ""

    blocks: list[str] = []
    shown = issues[: max(1, max_issues)]
    for idx, issue in enumerate(shown, start=1):
        lines = [f"{idx}. [{issue.kind}] {issue.detail}"]
        if issue.cited_snippet:
            lines.append("   Actual code at cited line(s):")
            lines.append(issue.cited_snippet)
        if issue.suggested_snippet:
            loc = ", ".join(str(n) for n in issue.suggested_lines)
            lines.append(f"   Nearest match in `{issue.rel_path}` (line {loc}):")
            lines.append(issue.suggested_snippet)
        blocks.append("\n".join(lines))

    if len(issues) > len(shown):
        blocks.append(f"... (+{len(issues) - len(shown)} more citation mismatch(es) omitted)")

    return "\n\n".join(blocks)


_MISMATCH_SYMBOL_RE = re.compile(r"does not contain `([^`]+)`")


def format_citation_issues_compact(
    issues: list[CitationIssue],
    *,
    max_items: int = 8,
) -> str:
    """Format a compact single-line summary of citation issues for logs and cycle_events."""
    if not issues:
        return ""
    cap = max(1, int(max_items))
    parts: list[str] = []
    for issue in issues[:cap]:
        tag: str = issue.kind
        if issue.kind == "symbol_mismatch":
            sym_m = _MISMATCH_SYMBOL_RE.search(issue.detail)
            sym_part = f":{sym_m.group(1)}" if sym_m else ""
            line_part = f"->L{issue.suggested_lines[0]}" if issue.suggested_lines else ""
            tag = f"{issue.kind}{sym_part}{line_part}"
        parts.append(f"{issue.raw_citation}({tag})")
    summary = ", ".join(parts)
    if len(issues) > cap:
        summary += f" (+{len(issues) - cap} more)"
    return summary
