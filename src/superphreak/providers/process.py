"""Owned fixed-vector subprocess execution with hard deadlines and output byte caps."""

from __future__ import annotations

import errno
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from superphreak.domain.errors import ErrorCategory, SuperPhreakError

DEFAULT_MAX_OUTPUT_BYTES = 8 * 1024 * 1024  # 8 MiB


@dataclass(frozen=True)
class CommandResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int
    stdout_bytes: int
    stderr_bytes: int


CommandRunner = Callable[..., CommandResult]


def resolve_binary(
    name: str,
    *,
    env_var: str | None = None,
) -> tuple[str | None, str]:
    """Resolve an external binary from explicit env override or PATH without installing anything."""
    if env_var:
        override = os.environ.get(env_var, "").strip()
        if override:
            p = Path(override)
            if p.exists() and p.is_file():
                return str(p), f"env:{env_var}"
            return None, f"env:{env_var}:missing"
    found = shutil.which(name)
    if found:
        return found, "PATH"
    return None, "not_found"


def run_fixed_command(
    argv: list[str],
    *,
    operation: str,
    timeout_s: float = 30.0,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    input_bytes: bytes | None = None,
) -> CommandResult:
    """Execute a fixed argument vector (shell=False) with strict deadline and byte bounds."""
    if not argv or not all(isinstance(a, str) for a in argv):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=operation,
            message="Command argv must be a non-empty list of strings.",
        )
    started = time.monotonic()
    run_env = ({**os.environ, **env} if env else None)
    try:
        completed = subprocess.run(
            argv,
            shell=False,
            cwd=str(cwd) if cwd else None,
            env=run_env,
            input=input_bytes,
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )
    except OSError as exc:
        if getattr(exc, "winerror", None) == 206 or exc.errno in {errno.ENAMETOOLONG, errno.E2BIG}:
            raise SuperPhreakError(
                category=ErrorCategory.RESOURCE_CONSTRAINT,
                operation=operation,
                message=f"Command line exceeded OS argument length limit while invoking '{argv[0]}': {exc}",
            ) from exc
        if isinstance(exc, FileNotFoundError):
            raise SuperPhreakError(
                category=ErrorCategory.CAPABILITY_UNAVAILABLE,
                operation=operation,
                message=f"Required binary not found: {argv[0]}",
                remediation=f"Install '{argv[0]}' on PATH or configure its explicit environment override.",
            ) from exc
        raise SuperPhreakError(
            category=ErrorCategory.UNREADABLE_OUTPUT,
            operation=operation,
            message=f"OS error invoking '{argv[0]}': {exc}",
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise SuperPhreakError(
            category=ErrorCategory.PROVIDER_TIMEOUT,
            operation=operation,
            message=f"Command timed out after {int(timeout_s * 1000)} ms.",
            retryable=True,
            details={"timeout_ms": int(timeout_s * 1000), "binary": argv[0]},
        ) from exc

    duration_ms = int((time.monotonic() - started) * 1000)
    out_bytes = completed.stdout or b""
    err_bytes = completed.stderr or b""
    if len(out_bytes) > max_output_bytes or len(err_bytes) > max_output_bytes:
        raise SuperPhreakError(
            category=ErrorCategory.RESOURCE_CONSTRAINT,
            operation=operation,
            message=f"Command output exceeded {max_output_bytes} byte capture allowance.",
            details={
                "stdout_bytes": len(out_bytes),
                "stderr_bytes": len(err_bytes),
                "limit_bytes": max_output_bytes,
            },
        )

    return CommandResult(
        argv=list(argv),
        returncode=completed.returncode,
        stdout=out_bytes.decode("utf-8", errors="replace"),
        stderr=err_bytes.decode("utf-8", errors="replace"),
        duration_ms=duration_ms,
        stdout_bytes=len(out_bytes),
        stderr_bytes=len(err_bytes),
    )
