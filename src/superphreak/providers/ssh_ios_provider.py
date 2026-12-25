"""Fixed-vector OpenSSH provider for already-jailbroken iOS devices (rootless /var/jb, roothide, & rootful /)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.providers.process import CommandRunner, resolve_binary, run_fixed_command

# Strict SSH target: user@host or user@host:port (never leading '-', no whitespace/control/shell metachars).
_SSH_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}\Z")
_SSH_HOST_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252}[A-Za-z0-9])?|\[[0-9A-Fa-f:]+\])\Z"
)
_JB_ROOT_RE = re.compile(r"^(?:/|/var/jb|/var/containers/Bundle/Application/\.jbroot-[A-Za-z0-9._-]{4,64})\Z")
_JB_SAFE_DYLIB_DIR_RE = re.compile(
    r"^(?:/var/jb|/var/containers/Bundle/Application/\.jbroot-[A-Za-z0-9._-]{4,64})?/(?:Library/MobileSubstrate/DynamicLibraries|usr/lib/TweakInject)\Z"
)


def parse_ssh_target(target: str, op: str = "ssh_ios.target") -> tuple[str, str, int | None]:
    """Validate and split `user@host[:port]` cleanly, rejecting SSH option smuggling or control bytes."""
    if not isinstance(target, str) or not target:
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=op,
            message="SSH target must be a non-empty string like 'mobile@192.168.1.42' or 'root@127.0.0.1:2222'.",
        )
    if any(ch in target for ch in ("\x00", "\r", "\n", " ", "\t")) or target.startswith("-"):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=op,
            message=f"Unsafe SSH target '{target!r}'.",
        )
    if "@" not in target:
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=op,
            message=f"SSH target '{target!r}' must include an explicit username (e.g. 'mobile@192.168.1.42' or 'root@127.0.0.1:2222').",
        )
    user, hostport = target.split("@", 1)
    if not _SSH_USER_RE.match(user):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=op,
            message=f"Invalid SSH username '{user!r}'.",
        )
    port: int | None = None
    if hostport.startswith("["):
        if "]:" in hostport:
            host, raw_p = hostport.rsplit(":", 1)
            if not raw_p.isdigit() or not (1 <= int(raw_p) <= 65535):
                raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, op, f"Invalid SSH port '{raw_p!r}'.")
            port = int(raw_p)
        else:
            host = hostport
    elif ":" in hostport:
        host, raw_p = hostport.rsplit(":", 1)
        if not raw_p.isdigit() or not (1 <= int(raw_p) <= 65535):
            raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, op, f"Invalid SSH port '{raw_p!r}'.")
        port = int(raw_p)
    else:
        host = hostport
    if not _SSH_HOST_RE.match(host) or host.startswith("-"):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=op,
            message=f"Invalid SSH hostname or IP '{host!r}'.",
        )
    return user, host, port


def validate_ssh_target(target: str, op: str = "ssh_ios.target") -> str:
    """Validate and return canonical `user@host` or `user@host:port`."""
    user, host, port = parse_ssh_target(target, op)
    return f"{user}@{host}:{port}" if port is not None else f"{user}@{host}"


def validate_jb_root(jb_root: str, op: str = "ssh_ios.jb_root") -> str:
    """Validate a detected or provided jailbreak root prefix."""
    if not isinstance(jb_root, str) or not _JB_ROOT_RE.match(jb_root) or ".." in jb_root:
        raise SuperPhreakError(
            category=ErrorCategory.PATH_SAFETY_VIOLATION,
            operation=op,
            message=f"Refusing unexpected jailbreak root path '{jb_root!r}'.",
        )
    return jb_root


def posix_sh_quote(value: str, op: str = "ssh_ios.quote") -> str:
    """POSIX-single-quote an argument for remote iOS Bourne/zsh/bash shells."""
    if any(ch in value for ch in ("\x00", "\r", "\n")):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=op,
            message="Refusing control/newline bytes inside remote iOS shell argument.",
        )
    return "'" + value.replace("'", "'\\''") + "'"


def build_ssh_argv(
    target: str,
    remote_cmd: str,
    *,
    ssh_binary: str = "ssh",
    port: int | None = None,
    identity_file: str | Path | None = None,
    connect_timeout_s: int = 10,
    strict_host_key: bool = False,
) -> list[str]:
    """Construct a fixed-vector OpenSSH argv (BatchMode=yes, explicit `--`, zero password flags)."""
    user, host, embedded_port = parse_ssh_target(target, "ssh_ios.build_argv")
    eff_port = port if port is not None else (embedded_port if embedded_port is not None else 22)
    if isinstance(eff_port, bool) or not isinstance(eff_port, int) or not (1 <= eff_port <= 65535):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="ssh_ios.build_argv",
            message=f"SSH port must be 1..65535, got '{eff_port!r}'.",
        )
    if any(ch in remote_cmd for ch in ("\x00", "\r", "\n")):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="ssh_ios.build_argv",
            message="Refusing NUL/newline inside remote SSH command string.",
        )
    argv: list[str] = [
        ssh_binary,
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={max(2, min(30, int(connect_timeout_s)))}",
        "-o",
        f"StrictHostKeyChecking={'yes' if strict_host_key else 'accept-new'}",
        "-p",
        str(eff_port),
    ]
    if identity_file is not None:
        id_str = str(identity_file)
        if not id_str.strip() or any(ch in id_str for ch in ("\x00", "\r", "\n")):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="ssh_ios.build_argv",
                message="Invalid SSH identity file path.",
            )
        argv.extend(["-i", id_str])
    argv.extend(["--", f"{user}@{host}", remote_cmd])
    return argv


class SshIosProvider:
    """Bounded OpenSSH bridge for already-jailbroken iPhones & iPads (rootless /var/jb, roothide, & rootful /)."""

    def __init__(
        self,
        *,
        ssh_path: str | None = None,
        runner: CommandRunner = run_fixed_command,
    ) -> None:
        self._explicit_path = ssh_path
        self._runner = runner

    def resolve(self) -> tuple[str, str]:
        if self._explicit_path:
            return self._explicit_path, "explicit"
        path, source = resolve_binary("ssh", env_var="SUPERPHREAK_SSH_PATH")
        if path:
            return path, source
        raise SuperPhreakError(
            category=ErrorCategory.CAPABILITY_UNAVAILABLE,
            operation="ssh_ios.resolve",
            message="OpenSSH `ssh` client was not found on PATH or SUPERPHREAK_SSH_PATH.",
            remediation="Install OpenSSH Client (built into Windows 10/11 Optional Features, macOS, and Linux).",
        )

    def inspect_client(self) -> dict[str, Any]:
        try:
            binary, source = self.resolve()
        except SuperPhreakError as exc:
            return {
                "available": False,
                "binary_path": None,
                "path_source": "not_found",
                "version": None,
                "error": exc.message,
                "remediation": exc.remediation,
            }
        res = self._runner([binary, "-V"], operation="ssh_ios.inspect_client", timeout_s=8.0)
        # OpenSSH writes version to stderr
        ver = (res.stderr or res.stdout).splitlines()[0].strip() if (res.stderr or res.stdout).strip() else None
        return {
            "available": res.returncode == 0,
            "binary_path": binary,
            "path_source": source,
            "version": ver,
            "returncode": res.returncode,
        }

    def run_remote(
        self,
        target: str,
        remote_cmd: str,
        *,
        operation: str,
        port: int | None = None,
        identity_file: str | Path | None = None,
        timeout_s: float = 30.0,
        allow_nonzero: bool = False,
        input_bytes: bytes | None = None,
    ) -> tuple[int, str, str]:
        binary, _ = self.resolve()
        argv = build_ssh_argv(
            target,
            remote_cmd,
            ssh_binary=binary,
            port=port,
            identity_file=identity_file,
        )
        run_kw: dict[str, Any] = {"operation": operation, "timeout_s": timeout_s}
        if input_bytes is not None:
            run_kw["input_bytes"] = input_bytes
        res = self._runner(argv, **run_kw)
        if res.returncode != 0 and not allow_nonzero:
            err_low = (res.stderr or res.stdout).lower()
            if "permission denied" in err_low or "publickey" in err_low:
                raise SuperPhreakError(
                    category=ErrorCategory.DEVICE_UNAUTHORIZED,
                    operation=operation,
                    message=f"SSH key authentication failed for '{target}'.",
                    remediation="Copy your SSH public key to ~/.ssh/authorized_keys on the device or pass `--key <path>` (SuperPhreak uses key-based BatchMode SSH and never stores passwords).",
                )
            if "connection refused" in err_low or "timed out" in err_low or "could not resolve" in err_low:
                raise SuperPhreakError(
                    category=ErrorCategory.DEVICE_NOT_FOUND,
                    operation=operation,
                    message=f"Could not reach jailbroken iOS SSH endpoint '{target}': {res.stderr.strip() or res.stdout.strip()}",
                    remediation="Verify OpenSSH is enabled on the device (or start a USB tunnel via `superphreak ios-jb tunnel <UDID>`).",
                )
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation=operation,
                message=f"Remote SSH command failed ({res.returncode}): {res.stderr.strip() or res.stdout.strip()}",
                details={"returncode": res.returncode},
            )
        return res.returncode, res.stdout, res.stderr

    def probe_topology(
        self,
        target: str,
        *,
        port: int | None = None,
        identity_file: str | Path | None = None,
    ) -> dict[str, Any]:
        """Auto-detect rootless (/var/jb), roothide (.jbroot-*), or rootful (/) jailbreak layout, bootstrap, and injector."""
        probe_cmd = (
            "sh -c '"
            "if [ -d /var/jb/usr/bin ]; then P=/var/jb; echo JB_ROOT=/var/jb; echo JB_MODE=rootless; "
            "else R=\"\"; for d in /var/containers/Bundle/Application/.jbroot-*; do if [ -d \"$d\" ]; then R=\"$d\"; break; fi; done; "
            "if [ -n \"$R\" ]; then P=\"$R\"; echo JB_ROOT=\"$R\"; echo JB_MODE=roothide; "
            "else P=\"\"; echo JB_ROOT=/; echo JB_MODE=rootful; fi; fi; "
            "if [ -n \"$P\" ]; then PATH=\"$P/usr/bin:$P/bin:$P/usr/sbin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH\"; "
            "else PATH=\"/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH\"; fi; export PATH; "
            "echo UNAME=$(uname -srm); "
            "if command -v sw_vers >/dev/null 2>&1; then echo IOS_VER=$(sw_vers -productVersion); fi; "
            "if [ -d \"$P/Library/MobileSubstrate/DynamicLibraries\" ]; then echo DYLIB_DIR=\"$P/Library/MobileSubstrate/DynamicLibraries\"; "
            "elif [ -d \"$P/usr/lib/TweakInject\" ]; then echo DYLIB_DIR=\"$P/usr/lib/TweakInject\"; fi; "
            "if [ -f \"$P/.procursus_strapped\" ]; then echo BOOTSTRAP=procursus; "
            "elif [ -f \"$P/.installed_unc0ver\" ]; then echo BOOTSTRAP=elucubratus; else echo BOOTSTRAP=unknown; fi; "
            "if [ -f \"$P/usr/lib/libellekit.dylib\" ] || [ -d \"$P/Library/Frameworks/CydiaSubstrate.framework\" ]; then echo INJECTOR=ellekit; "
            "elif [ -f \"$P/usr/lib/libhooker.dylib\" ]; then echo INJECTOR=libhooker; "
            "elif [ -f \"$P/usr/lib/libsubstitute.dylib\" ]; then echo INJECTOR=substitute; "
            "elif [ -f \"$P/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate\" ]; then echo INJECTOR=substrate; "
            "else echo INJECTOR=none; fi; "
            "for bin in dpkg-query apt-get sbreload uicache launchctl plutil; do "
            "if command -v $bin >/dev/null 2>&1 || [ -x \"$P/usr/bin/$bin\" ] || [ -x \"$P/bin/$bin\" ]; then echo HAS_$bin=1; else echo HAS_$bin=0; fi; "
            "done; "
            "if [ -f /var/mobile/Library/Preferences/com.opa334.choicyprefs.plist ]; then echo HAS_CHOICY=1; else echo HAS_CHOICY=0; fi"
            "'"
        )
        _, out, _ = self.run_remote(
            target,
            probe_cmd,
            operation="ssh_ios.probe_topology",
            port=port,
            identity_file=identity_file,
            timeout_s=20.0,
        )
        kv: dict[str, str] = {}
        for line in out.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()

        raw_root = kv.get("JB_ROOT", "/var/jb")
        jb_root = validate_jb_root(raw_root, "ssh_ios.probe_topology")
        prefix = "" if jb_root == "/" else jb_root
        dylib_dir = kv.get("DYLIB_DIR") or f"{prefix}/Library/MobileSubstrate/DynamicLibraries"
        if ".." in dylib_dir or not _JB_SAFE_DYLIB_DIR_RE.match(dylib_dir):
            raise SuperPhreakError(
                category=ErrorCategory.PATH_SAFETY_VIOLATION,
                operation="ssh_ios.probe_topology",
                message=f"Refusing unexpected remote dylib directory '{dylib_dir!r}'.",
            )

        return {
            "target": validate_ssh_target(target, "ssh_ios.probe_topology"),
            "jb_root": jb_root,
            "prefix": prefix,
            "mode": kv.get("JB_MODE", "unknown"),
            "bootstrap": kv.get("BOOTSTRAP", "unknown"),
            "injector": kv.get("INJECTOR", "unknown"),
            "dylib_dir": dylib_dir,
            "ios_version": kv.get("IOS_VER") or None,
            "uname": kv.get("UNAME") or None,
            "has_dpkg": kv.get("HAS_dpkg-query") == "1",
            "has_apt": kv.get("HAS_apt-get") == "1",
            "has_sbreload": kv.get("HAS_sbreload") == "1",
            "has_uicache": kv.get("HAS_uicache") == "1",
            "has_launchctl": kv.get("HAS_launchctl") == "1",
            "has_plutil": kv.get("HAS_plutil") == "1",
            "has_choicy": kv.get("HAS_CHOICY") == "1",
        }
