#!/usr/bin/env python3
"""Cross-platform quality gate for LogSentry.

Runs:
1. Ruff linter (`python -m ruff check .`) if ruff is installed in the active Python environment.
2. Pytest unit test suite (`python -m pytest -q`) if `tests/` exists.
3. Smoke-check imports of core modules and bytecode compilation of `app.py`.

Exits with 0 only when all active checks pass, otherwise 1.
"""

from __future__ import annotations

import contextlib
import importlib
import importlib.util
import py_compile
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent

SMOKE_MODULES: tuple[str, ...] = (
    "core.drain",
    "core.parser",
    "core.mitre",
    "core.detector",
    "core.database",
    "core.evaluator",
    "core.stream",
    "core.responder",
    "core.reporter",
    "generator.log_generator",
)

COMPILE_ONLY_FILES: tuple[str, ...] = ("app.py",)


def _configure_utf8_streams() -> None:
    """Ensure UTF-8 output on Windows and Linux consoles."""
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            with contextlib.suppress(OSError, ValueError):
                stream.reconfigure(encoding="utf-8", errors="replace")


def _run_subprocess(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    """Run a subprocess in ROOT_DIR with UTF-8 decoding."""
    return subprocess.run(
        cmd,
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def check_ruff() -> bool:
    """Run ruff if installed; otherwise print a warning and pass."""
    if importlib.util.find_spec("ruff") is None:
        print("[WARN] ruff: not installed in current Python environment — skipping lint check.")
        return True

    result = _run_subprocess([sys.executable, "-m", "ruff", "check", "."])
    if result.returncode == 0:
        print("[PASS] ruff: no lint errors found.")
        return True

    print("[FAIL] ruff: lint issues detected.")
    if result.stdout.strip():
        print(result.stdout.strip())
    if result.stderr.strip():
        print(result.stderr.strip())
    return False


def check_pytest() -> bool:
    """Run pytest if the tests directory exists."""
    tests_dir = ROOT_DIR / "tests"
    if not tests_dir.is_dir():
        print("[WARN] pytest: tests/ directory not found — skipping unit tests.")
        return True

    if importlib.util.find_spec("pytest") is None:
        print("[FAIL] pytest: tests/ exists, but pytest is not installed in current Python environment.")
        return False

    result = _run_subprocess([sys.executable, "-m", "pytest", "-q"])
    if result.returncode == 0:
        summary = result.stdout.strip().splitlines()[-1] if result.stdout.strip() else "ok"
        print(f"[PASS] pytest: {summary}")
        return True

    print("[FAIL] pytest: unit tests failed.")
    if result.stdout.strip():
        print(result.stdout.strip())
    if result.stderr.strip():
        print(result.stderr.strip())
    return False


def check_smoke_imports() -> bool:
    """Verify core module imports and syntax compilation of entrypoints."""
    if str(ROOT_DIR) not in sys.path:
        sys.path.insert(0, str(ROOT_DIR))

    errors: list[str] = []

    for mod_name in SMOKE_MODULES:
        try:
            importlib.import_module(mod_name)
        except Exception as exc:  # noqa: BLE001 - smoke-check must report any import/compile failure
            errors.append(f"import {mod_name}: {type(exc).__name__}: {exc}")

    for rel_path in COMPILE_ONLY_FILES:
        file_path = ROOT_DIR / rel_path
        if not file_path.is_file():
            errors.append(f"compile {rel_path}: file not found")
            continue
        try:
            py_compile.compile(str(file_path), doraise=True)
        except Exception as exc:  # noqa: BLE001 - smoke-check must report any import/compile failure
            errors.append(f"compile {rel_path}: {type(exc).__name__}: {exc}")

    if not errors:
        checked = ", ".join((*SMOKE_MODULES, *COMPILE_ONLY_FILES))
        print(f"[PASS] smoke-import: verified ({checked})")
        return True

    print("[FAIL] smoke-import: module import or syntax check failed.")
    for err in errors:
        print(f"  - {err}")
    return False


def main() -> int:
    _configure_utf8_streams()
    print(f"=== LogSentry Quality Gate ({ROOT_DIR}) ===")

    checks = (
        check_ruff(),
        check_pytest(),
        check_smoke_imports(),
    )

    if all(checks):
        print("=== GATE RESULT: [PASS] (exit 0) ===")
        return 0

    print("=== GATE RESULT: [FAIL] (exit 1) ===")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
