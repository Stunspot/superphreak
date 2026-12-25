"""Comprehensive end-to-end & adversarial tests for Jailbroken iOS support (v0.3.0: rootless, roothide & rootful, Brick Guard, APT cascade guard, stdin streaming, Undo, MCP, PS 5.1 AST)."""

from __future__ import annotations

import base64
import json
import plistlib
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest

from superphreak.application.remediate import undo_transaction
from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.models import DeviceOS, PlannedAction
from superphreak.engines.ios_jb_muscle import IosJailbreakMuscle
from superphreak.ledger.store import EvidenceLedger
from superphreak.ledger.transactions import prepare_transaction_artifacts
from superphreak.mcp_server.catalog import handle_tool_call
from superphreak.providers.process import CommandResult, run_fixed_command
from superphreak.providers.ssh_ios_provider import (
    SshIosProvider,
    build_ssh_argv,
    parse_ssh_target,
)


def _ok(argv: list[str], stdout: str = "", stderr: str = "", rc: int = 0) -> CommandResult:
    ob = stdout.encode("utf-8")
    eb = stderr.encode("utf-8")
    return CommandResult(
        argv=argv, returncode=rc, stdout=stdout, stderr=stderr, duration_ms=5, stdout_bytes=len(ob), stderr_bytes=len(eb)
    )


class _StatefulFakeJailbrokenIos:
    """Stateful fake jailbroken iPhone over fixed-vector OpenSSH supporting rootless (/var/jb), roothide (.jbroot-*), and rootful (/)."""

    def __init__(self, *, mode: str = "rootless") -> None:
        self.mode = mode
        if mode == "rootless":
            self.jb_root = "/var/jb"
            self.prefix = "/var/jb"
        elif mode == "roothide":
            self.jb_root = "/var/containers/Bundle/Application/.jbroot-A1B2C3D4"
            self.prefix = self.jb_root
        else:
            self.jb_root = "/"
            self.prefix = ""
        self.dylib_dir = f"{self.prefix}/Library/MobileSubstrate/DynamicLibraries"
        self.hosts_path = f"{self.prefix}/etc/hosts" if self.prefix else "/etc/hosts"
        self.tweaks: dict[str, bool] = {"BuggyDock": True, "SnowBoard": True, "OldDisabled": False}
        self.tweak_plists: dict[str, dict[str, Any]] = {
            "BuggyDock": {"Filter": {"Bundles": ["com.apple.springboard"]}},
            "SnowBoard": {"Filter": {"Bundles": ["com.apple.UIKit", "com.apple.springboard"]}},
        }
        self.packages: dict[str, tuple[str, str]] = {
            "dpkg": ("1.22.0", "Packaging"),
            "openssh-server": ("9.6", "Networking"),
            "ellekit": ("1.1.2", "Tweaks"),
            "libssh2-1": ("1.11.0", "Libs"),
            "com.example.shared-lib": ("1.0.0", "Libs"),
            "com.example.dependent-tweak": ("2.0.0", "Tweaks"),
            "com.example.old-tweak": ("1.0.4", "Tweaks"),
            "com.example.fail-tweak": ("0.9.0", "Tweaks"),
        }
        self.fail_remove_pkg: str | None = "com.example.fail-tweak"
        self.fail_sim_pkg: str | None = None
        self.fail_respring: bool = False
        self.disabled_daemons: set[str] = set()
        self.hosts_content: str = "127.0.0.1 localhost\n192.168.1.10 nas.lan\n"
        self.choicy_plist: dict[str, Any] | None = {
            "appSettings": {"com.existing.bank": {"tweakInjectionDisabled": True}}
        }
        self.choicy_backups: dict[str, bytes] = {}
        self.apt_debs_cleaned = False
        self.crashes_cleaned = False
        self.app_caches_cleaned: list[str] = []
        self.power_events: list[str] = []
        self.remote_cmds_seen: list[str] = []
        self.apt_remove_y_called: list[str] = []

    def runner(self, argv: list[str], **kwargs: Any) -> CommandResult:
        if argv[1:] == ["-V"]:
            return _ok(argv, "", "OpenSSH_9.5p1, OpenSSL 3.1.4\n")
        remote = argv[-1]
        input_bytes: bytes | None = kwargs.get("input_bytes")
        self.remote_cmds_seen.append(remote)

        # Topology probe
        if "JB_ROOT=" in remote and "JB_MODE=" in remote:
            lines = [
                f"JB_ROOT={self.jb_root}",
                f"JB_MODE={self.mode}",
                "UNAME=Darwin 23.0.0 iPhone15,2",
                "IOS_VER=16.5",
                f"DYLIB_DIR={self.dylib_dir}",
                f"BOOTSTRAP={'procursus' if self.mode != 'rootful' else 'elucubratus'}",
                f"INJECTOR={'ellekit' if self.mode != 'rootful' else 'substrate'}",
                "HAS_dpkg-query=1",
                "HAS_apt-get=1",
                "HAS_sbreload=1",
                "HAS_uicache=1",
                "HAS_launchctl=1",
                "HAS_plutil=1",
                f"HAS_CHOICY={'1' if self.choicy_plist is not None else '0'}",
            ]
            return _ok(argv, "\n".join(lines) + "\n")

        # List dylib dir
        if f"ls -1 '{self.dylib_dir}'" in remote:
            out_lines: list[str] = []
            for name, en in sorted(self.tweaks.items()):
                out_lines.append(f"{name}.dylib" if en else f"{name}.dylib.disabled")
                if name in self.tweak_plists:
                    out_lines.append(f"{name}.plist")
            return _ok(argv, "\n".join(out_lines) + "\n")

        # Read tweak plist via base64
        if "base64 < '" in remote and ".plist'" in remote and "choicyprefs" not in remote:
            for name, pl in self.tweak_plists.items():
                if f"/{name}.plist'" in remote:
                    raw = plistlib.dumps(pl, fmt=plistlib.FMT_BINARY)
                    return _ok(argv, base64.b64encode(raw).decode("ascii") + "\n")
            return _ok(argv, "")

        # Rename tweak (.dylib <-> .dylib.disabled)
        if "mv -f '" in remote and ".dylib" in remote:
            m = re.search(r"mv -f '([^']+)' '([^']+)'", remote)
            assert m is not None
            src, dst = m.group(1), m.group(2)
            base = Path(src).name.replace(".dylib.disabled", "").replace(".dylib", "")
            if base not in self.tweaks:
                return _ok(argv, "", "No such file", rc=1)
            self.tweaks[base] = dst.endswith(".dylib")
            return _ok(argv, "OK\n")

        # CrashReporter listing & .ips file content
        if "ls -1t /var/mobile/Library/Logs/CrashReporter" in remote:
            return _ok(argv, "SpringBoard-2026-04-01.ips\nnotes.txt\n")
        if "cat '/var/mobile/Library/Logs/CrashReporter/SpringBoard-2026-04-01.ips'" in remote:
            hdr = json.dumps({"app_name": "SpringBoard", "bug_type": "309"})
            body = json.dumps(
                {
                    "procName": "SpringBoard",
                    "exception": {"signal": "SIGSEGV"},
                    "faultingThread": 0,
                    "usedImages": [
                        {"name": "SpringBoard", "path": "/System/Library/CoreServices/SpringBoard.app/SpringBoard"},
                        {"name": "BuggyDock.dylib", "path": f"{self.dylib_dir}/BuggyDock.dylib"},
                        {"name": "SnowBoard.dylib", "path": f"{self.dylib_dir}/SnowBoard.dylib"},
                    ],
                    "threads": [
                        {"frames": [{"imageIndex": 1, "imageOffset": 4096}, {"imageIndex": 0, "imageOffset": 12}]}
                    ],
                }
            )
            return _ok(argv, hdr + "\n" + body + "\n")

        # dpkg-query
        if "dpkg-query" in remote:
            if "\\t" in remote:
                lines = [f"{p}\t{v}\tinstall ok installed\t{s}" for p, (v, s) in sorted(self.packages.items())]
            else:
                lines = sorted(self.packages.keys())
            return _ok(argv, "\n".join(lines) + "\n")

        # B6: apt-get -s remove (transitive simulation, fail-closed on rc!=0, and safe collateral cascade!)
        if "apt-get -s remove" in remote:
            m = re.search(r"apt-get -s remove '([^']+)'", remote)
            assert m is not None
            pkg = m.group(1)
            if self.fail_sim_pkg and pkg == self.fail_sim_pkg:
                return _ok(
                    argv,
                    f"Remv {pkg} [1.0.0]\nRemv openssh-server [9.6]\n",
                    "E: Could not get lock /var/lib/dpkg/lock-frontend\n",
                    rc=100,
                )
            if pkg == "libssh2-1":
                return _ok(argv, "Remv libssh2-1 [1.11.0]\nRemv openssh-server [9.6]\n")
            if pkg == "com.example.shared-lib":
                return _ok(argv, "Remv com.example.shared-lib [1.0.0]\nRemv com.example.dependent-tweak [2.0.0]\n")
            return _ok(argv, f"Remv {pkg} [1.0.0]\n")

        # apt-get remove -y / install -y / upgrade
        if "apt-get remove -y" in remote:
            m = re.search(r"apt-get remove -y '([^']+)'", remote)
            assert m is not None
            pkg = m.group(1)
            self.apt_remove_y_called.append(pkg)
            if pkg == self.fail_remove_pkg:
                return _ok(argv, "", "E: Sub-process dpkg returned error", rc=100)
            self.packages.pop(pkg, None)
            if pkg == "com.example.shared-lib":
                self.packages.pop("com.example.dependent-tweak", None)
            return _ok(argv, f"Removing {pkg} ...\n")

        if "apt-get install -y" in remote:
            m = re.search(r"apt-get install -y '([^']+)'", remote)
            assert m is not None
            pkg = m.group(1)
            self.packages[pkg] = ("1.0.4", "Tweaks")
            return _ok(argv, f"Setting up {pkg} ...\n")

        if "apt-get -s upgrade" in remote or "apt-get -y upgrade" in remote:
            return _ok(argv, "Reading package lists...\nInst com.example.old-tweak [1.0.4] (1.0.5 Chariz)\n")

        # APT repos (zsh-safe find!)
        if "/etc/apt/sources.list.d" in remote and "find" in remote:
            return _ok(
                argv,
                "Types: deb\nURIs: https://repo.chariz.com/\nSuites: ./\n\n"
                "deb http://legacy.example/repo ./\n"
                "deb https://repo.chariz.com/ ./\n",
            )

        # Disk usage
        if "df -k " in remote:
            return _ok(argv, "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/disk1s1 1000000 500000 500000 50% /private/var\n")

        # LaunchDaemons list & toggle
        if "launchctl list" in remote:
            return _ok(
                argv,
                "PID\tStatus\tLabel\n"
                "120\t0\tcom.apple.SpringBoard\n"
                "121\t0\tcom.apple.springboard\n"
                "211\t0\tcom.apple.analyticsd\n"
                "305\t0\tcom.apple.cloudd\n",
            )
        if "launchctl disable " in remote:
            m = re.search(r"launchctl disable 'system/([^']+)'", remote)
            assert m is not None
            self.disabled_daemons.add(m.group(1))
            return _ok(argv, "")
        if "launchctl enable " in remote:
            m = re.search(r"launchctl enable 'system/([^']+)'", remote)
            assert m is not None
            self.disabled_daemons.discard(m.group(1))
            return _ok(argv, "")

        # Hosts test / read / stdin write / sed undo
        if "test -w /etc/hosts" in remote:
            return _ok(argv, "", "", rc=1 if self.prefix else 0)
        if f"cat '{self.hosts_path}'" in remote:
            return _ok(argv, self.hosts_content)
        if ".superphreak.tmp" in remote and "hosts" in remote:
            assert input_bytes is not None, "Hosts payload must be streamed via stdin input_bytes, never argv!"
            self.hosts_content = input_bytes.decode("utf-8")
            return _ok(argv, "OK\n")
        if "sed '/^# >>> SUPERPHREAK BLOCKLIST START$/" in remote:
            kept, inside = [], False
            for ln in self.hosts_content.splitlines():
                if ln.strip() == "# >>> SUPERPHREAK BLOCKLIST START":
                    inside = True
                    continue
                if ln.strip() == "# <<< SUPERPHREAK BLOCKLIST END":
                    inside = False
                    continue
                if not inside:
                    kept.append(ln)
            self.hosts_content = "\n".join(kept) + "\n"
            return _ok(argv, "OK\n")

        # Choicy plist read / per-tx backup / stdin write / restore / rm
        if "choicyprefs.plist" in remote:
            if "base64 < " in remote:
                if self.choicy_plist is None:
                    return _ok(argv, "")
                return _ok(argv, base64.b64encode(plistlib.dumps(self.choicy_plist, fmt=plistlib.FMT_BINARY)).decode("ascii") + "\n")
            if "cp -p " in remote:
                m = re.search(r"cp -p '[^']+' '([^']+)'", remote)
                assert m is not None and self.choicy_plist is not None
                self.choicy_backups[m.group(1)] = plistlib.dumps(self.choicy_plist, fmt=plistlib.FMT_BINARY)
                return _ok(argv, "")
            if "cat > " in remote and ".tmp'" in remote:
                assert input_bytes is not None, "Choicy plist must be streamed via stdin input_bytes!"
                self.choicy_plist = plistlib.loads(input_bytes)
                return _ok(argv, "OK\n")
            if "rm -f " in remote:
                self.choicy_plist = None
                return _ok(argv, "OK\n")
            if "mv -f " in remote and ".bak'" in remote:
                m = re.search(r"mv -f '([^']+\.bak)'", remote)
                assert m is not None
                bak_key = m.group(1)
                if bak_key not in self.choicy_backups:
                    return _ok(argv, "NO_BACKUP\n")
                self.choicy_plist = plistlib.loads(self.choicy_backups.pop(bak_key))
                return _ok(argv, "OK\n")

        # Clean probes & deletes (zsh-safe find!)
        if "var/cache/apt/archives" in remote and "du -ks" in remote:
            return _ok(argv, f"24576\t{self.prefix}/var/cache/apt/archives\n")
        if "CrashReporter" in remote and "du -ks" in remote:
            return _ok(argv, "8192\t/var/mobile/Library/Logs/CrashReporter\n")
        if "find /var/mobile/Containers/Data/Application" in remote and "du -ks" in remote:
            return _ok(
                argv,
                "51200\t/var/mobile/Containers/Data/Application/11111111-2222-3333-4444-555555555555/Library/Caches\n"
                "99999\t/var/mobile/Media/DCIM\n",  # Non-allowlisted path MUST be ignored!
            )
        if "find /var/mobile/Library/Preferences" in remote:
            return _ok(argv, "/var/mobile/Library/Preferences/com.apple.springboard.plist\n/var/mobile/Library/Preferences/com.old.tweak.plist\n")
        if "find " in remote and "-name '*.deb'" in remote:
            self.apt_debs_cleaned = True
            return _ok(argv, "")
        if "find " in remote and "-name '*.ips'" in remote:
            self.crashes_cleaned = True
            return _ok(argv, "")
        if "find '/var/mobile/Containers/Data/Application/" in remote:
            m = re.search(r"find '([^']+)'", remote)
            assert m is not None
            self.app_caches_cleaned.append(m.group(1))
            return _ok(argv, "")

        # Power actions
        if "sbreload" in remote:
            if self.fail_respring:
                return _ok(argv, "", "sbreload: command not found; killall: not found", rc=127)
            self.power_events.append("respring")
            return _ok(argv, "")
        if "uicache" in remote:
            self.power_events.append("uicache")
            return _ok(argv, "")
        if "launchctl reboot userspace" in remote:
            self.power_events.append("userspace_reboot")
            return _ok(argv, "")

        raise AssertionError(f"Unhandled SSH remote command: {remote!r}")


# =============================================================================
# TESTS
# =============================================================================


def test_ssh_target_argv_injection_and_winerror206_classification(monkeypatch: pytest.MonkeyPatch) -> None:
    assert parse_ssh_target("mobile@192.168.1.42") == ("mobile", "192.168.1.42", None)
    assert parse_ssh_target("root@127.0.0.1:2222") == ("root", "127.0.0.1", 2222)
    assert parse_ssh_target("root@[::1]:2222") == ("root", "[::1]", 2222)

    for bad in (
        "",
        "192.168.1.42",
        "-oProxyCommand=pwn@127.0.0.1",
        "root@-oProxyCommand=pwn",
        "root@127.0.0.1;id",
        "root@127.0.0.1\nid",
        "root@127.0.0.1:0",
        "root@127.0.0.1:70000",
    ):
        with pytest.raises(SuperPhreakError) as e:
            parse_ssh_target(bad)
        assert e.value.category == ErrorCategory.INVALID_REQUEST

    argv = build_ssh_argv("root@127.0.0.1:2222", "uname -a", identity_file="/keys/id_ed25519")
    assert "BatchMode=yes" in argv
    assert "-p" in argv and argv[argv.index("-p") + 1] == "2222"
    assert "--" in argv and argv[argv.index("--") + 1] == "root@127.0.0.1"

    with pytest.raises(SuperPhreakError):
        build_ssh_argv("root@127.0.0.1", "echo ok\nid")
    with pytest.raises(SuperPhreakError):
        build_ssh_argv("root@127.0.0.1", "uname", port=True)

    # B4: WinError 206 must map to RESOURCE_CONSTRAINT, NEVER CAPABILITY_UNAVAILABLE ("Required binary not found")!
    def fake_run_206(*_: Any, **__: Any) -> Any:
        exc = FileNotFoundError(2, "The filename or extension is too long")
        exc.winerror = 206  # type: ignore[attr-defined]
        raise exc

    monkeypatch.setattr(subprocess, "run", fake_run_206)
    with pytest.raises(SuperPhreakError) as e206:
        run_fixed_command(["ssh", "x"], operation="test.206")
    assert e206.value.category == ErrorCategory.RESOURCE_CONSTRAINT


def test_jb_rootless_audit_tweaks_respring_custody_crash_triage_and_undo(tmp_path: Path) -> None:
    fake = _StatefulFakeJailbrokenIos(mode="rootless")
    ssh = SshIosProvider(ssh_path="ssh", runner=fake.runner)
    ledger = EvidenceLedger(tmp_path / "jb_state")
    jb = IosJailbreakMuscle(ssh=ssh, ledger=ledger)
    target = "root@127.0.0.1:2222"

    # 1. Topology & audit (verifies zsh-safe find in audit_apt_repos!)
    aud = jb.audit_jb_device(target)
    nr = aud.normalized_result
    assert nr["topology"]["mode"] == "rootless"
    assert nr["topology"]["jb_root"] == "/var/jb"
    assert nr["topology"]["injector"] == "ellekit"
    assert "http://legacy.example/repo" in nr["apt_repos"]["insecure_http_repos"]
    assert "https://repo.chariz.com" in nr["apt_repos"]["duplicate_repos"]
    assert not any("/*.list" in c for c in fake.remote_cmds_seen)

    # 2. Tweak inventory with binary plist Filter.Bundles decoding
    tw = jb.list_tweaks(target)
    by_name = {t["name"]: t for t in tw.normalized_result["tweaks"]}
    assert by_name["SnowBoard"]["injects_all_uikit_apps"] is True
    assert by_name["BuggyDock"]["filter_bundles"] == ["com.apple.springboard"]

    # 3. Crash-to-Tweak Blame Leaderboard
    cr = jb.triage_crashing_tweaks(target)
    lb = cr.normalized_result["blame_leaderboard"]
    assert lb[0]["tweak"] == "BuggyDock"
    assert lb[0]["faulting_thread_hits"] == 1
    assert lb[1]["tweak"] == "SnowBoard"
    assert lb[1]["faulting_thread_hits"] == 0 and lb[1]["loaded_only_hits"] == 1

    # 4. Brick Guard refuses disabling ElleKit core injector
    with pytest.raises(SuperPhreakError) as inj_err:
        jb.toggle_tweak(target, "ElleKit", enabled=False)
    assert inj_err.value.category == ErrorCategory.BRICK_GUARD_BLOCKED

    # 5. B1 regression: respring failure AFTER rename MUST still persist ledger transaction & return tx_id!
    fake.fail_respring = True
    dis = jb.toggle_tweak(target, "BuggyDock", enabled=False, respring=True)
    assert fake.tweaks["BuggyDock"] is False
    assert dis.coverage.value == "partial"
    assert dis.normalized_result["respring"]["failed"] is True
    tx_id = dis.normalized_result["tx_id"]
    assert ledger.get_transaction(tx_id)["status"] == "completed"
    undo_sh = Path(dis.normalized_result["undo_artifacts"]["undo_sh"]).read_text(encoding="utf-8")
    assert "-p 2222" in undo_sh and "BuggyDock.dylib" in undo_sh

    rb = undo_transaction(tx_id, ssh_ios=ssh, ledger=ledger)
    assert rb.normalized_result["status"] == "rolled_back"
    assert fake.tweaks["BuggyDock"] is True


def test_jb_dpkg_cascade_brick_guard_partial_failure_daemons_and_setup_backup(tmp_path: Path) -> None:
    fake = _StatefulFakeJailbrokenIos(mode="rootless")
    ssh = SshIosProvider(ssh_path="ssh", runner=fake.runner)
    ledger = EvidenceLedger(tmp_path / "jb_pkg_state")
    jb = IosJailbreakMuscle(ssh=ssh, ledger=ledger)
    target = "root@127.0.0.1:2222"

    # Direct Brick Guard blocks essential bootstrap & SSH recovery packages
    with pytest.raises(SuperPhreakError) as bg:
        jb.remove_dpkg_packages(target, ["ellekit", "openssh-server"], dry_run=False)
    assert bg.value.category == ErrorCategory.BRICK_GUARD_BLOCKED

    # B6 regression: removing shared library `libssh2-1` whose `apt-get -s remove` cascades to `openssh-server` MUST be blocked!
    with pytest.raises(SuperPhreakError) as casc_err:
        jb.remove_dpkg_packages(target, ["libssh2-1"], dry_run=False)
    assert casc_err.value.category == ErrorCategory.BRICK_GUARD_BLOCKED
    assert "openssh-server" in casc_err.value.message
    assert "libssh2-1" not in fake.apt_remove_y_called

    # Partial failure with skip_blocked=True: skips ellekit & cascade-blocked libssh2-1, removes old-tweak, catches fail-tweak!
    rem = jb.remove_dpkg_packages(
        target, ["ellekit", "libssh2-1", "com.example.old-tweak", "com.example.fail-tweak"], skip_blocked=True, dry_run=False
    )
    assert rem.normalized_result["status"] == "partial_failure"
    assert rem.normalized_result["removed_count"] == 1
    assert rem.normalized_result["failed_count"] == 1
    assert rem.normalized_result["skipped_blocked_count"] == 2
    assert "com.example.old-tweak" not in fake.packages
    p_sh = Path(rem.normalized_result["undo_artifacts"]["undo_sh"]).read_text(encoding="utf-8")
    assert "com.example.old-tweak" in p_sh and "com.example.fail-tweak" not in p_sh

    rb_pkg = undo_transaction(rem.normalized_result["tx_id"], ssh_ios=ssh, ledger=ledger)
    assert rb_pkg.normalized_result["status"] == "rolled_back"
    assert "com.example.old-tweak" in fake.packages

    # Upgrade dry-run & backup export
    upg = jb.upgrade_dpkg_packages(target, dry_run=True)
    assert upg.normalized_result["upgradable_packages"] == ["com.example.old-tweak"]

    bkp_out = tmp_path / "my_jb_setup.json"
    bkp = jb.backup_tweak_setup(target, output_path=bkp_out)
    assert bkp_out.exists()
    assert json.loads(bkp_out.read_text(encoding="utf-8"))["topology"]["mode"] == "rootless"
    assert bkp.normalized_result["package_count"] >= 4

    # LaunchDaemons: case-insensitive Brick Guard blocks springboard & capability-protected cloudd, allows analyticsd with Undo!
    dm = jb.list_daemons(target)
    assert "com.apple.analyticsd" in dm.normalized_result["safe_optional_present"]

    with pytest.raises(SuperPhreakError) as sb_err:
        jb.toggle_daemon(target, "com.apple.springboard", enabled=False)
    assert sb_err.value.category == ErrorCategory.BRICK_GUARD_BLOCKED

    with pytest.raises(SuperPhreakError) as ic_err:
        jb.toggle_daemon(target, "com.apple.cloudd", enabled=False, declared_capabilities=["icloud_sync"])
    assert ic_err.value.category == ErrorCategory.BRICK_GUARD_BLOCKED

    td = jb.toggle_daemon(target, "com.apple.analyticsd", enabled=False)
    assert "com.apple.analyticsd" in fake.disabled_daemons
    rb_dm = undo_transaction(td.normalized_result["tx_id"], ssh_ios=ssh, ledger=ledger)
    assert rb_dm.normalized_result["status"] == "rolled_back"
    assert "com.apple.analyticsd" not in fake.disabled_daemons


def test_jb_roothide_and_rootful_clean_large_hosts_choicy_rollbacks_and_power(tmp_path: Path) -> None:
    # 1. B5 regression: Roothide (.jbroot-*) topology, hosts write, and Undo work end-to-end!
    fake_rh = _StatefulFakeJailbrokenIos(mode="roothide")
    ssh_rh = SshIosProvider(ssh_path="ssh", runner=fake_rh.runner)
    ledger_rh = EvidenceLedger(tmp_path / "jb_roothide_state")
    jb_rh = IosJailbreakMuscle(ssh=ssh_rh, ledger=ledger_rh)
    t_rh = "root@127.0.0.1:2222"

    aud_rh = jb_rh.audit_jb_device(t_rh)
    assert aud_rh.normalized_result["topology"]["mode"] == "roothide"
    assert aud_rh.normalized_result["topology"]["bootstrap"] == "procursus"
    assert aud_rh.normalized_result["topology"]["injector"] == "ellekit"
    assert aud_rh.normalized_result["topology"]["has_dpkg"] is True

    # B4 regression: 2,000-domain list streamed via stdin (write argv stays <1KB, never ~90KB!) on roothide hosts path
    many_domains = [f"t{i}.tracker-feed.example" for i in range(2000)]
    hs_rh = jb_rh.manage_hosts_blocker(t_rh, action="apply", extra_domains=many_domains)
    assert hs_rh.normalized_result["hosts_path"] == "/var/containers/Bundle/Application/.jbroot-A1B2C3D4/etc/hosts"
    assert hs_rh.normalized_result["domains_written"] >= 2000
    hosts_write_cmds = [c for c in fake_rh.remote_cmds_seen if ".superphreak.tmp" in c]
    assert len(hosts_write_cmds) == 1 and len(hosts_write_cmds[0]) < 1000
    assert "0.0.0.0 t1999.tracker-feed.example" in fake_rh.hosts_content

    rb_rh = undo_transaction(hs_rh.normalized_result["tx_id"], ssh_ios=ssh_rh, ledger=ledger_rh)
    assert rb_rh.normalized_result["status"] == "rolled_back"
    assert "t1999.tracker-feed.example" not in fake_rh.hosts_content
    assert "192.168.1.10 nas.lan" in fake_rh.hosts_content

    # N4: malformed extra_domains raises INVALID_REQUEST rather than silently dropping
    with pytest.raises(SuperPhreakError) as bad_dom_err:
        jb_rh.manage_hosts_blocker(t_rh, action="apply", extra_domains=["not a host;id"])
    assert bad_dom_err.value.category == ErrorCategory.INVALID_REQUEST

    # 2. Rootful parity + zsh-safe clean + B2 Choicy (no prior plist, sequential toggles, corrupt entry)
    fake = _StatefulFakeJailbrokenIos(mode="rootful")
    ssh = SshIosProvider(ssh_path="ssh", runner=fake.runner)
    ledger = EvidenceLedger(tmp_path / "jb_rootful_state")
    jb = IosJailbreakMuscle(ssh=ssh, ledger=ledger)
    target = "root@192.168.1.50"

    aud = jb.audit_jb_device(target)
    assert aud.normalized_result["topology"]["mode"] == "rootful"
    assert aud.normalized_result["topology"]["jb_root"] == "/"

    dry_cl = jb.deep_clean_jb(target, include_app_caches=True, dry_run=True)
    assert len(dry_cl.normalized_result["top_app_caches"]) == 1
    assert "com.old.tweak.plist" in dry_cl.normalized_result["non_apple_preference_plists_sample"]

    exe_cl = jb.deep_clean_jb(target, include_app_caches=True, dry_run=False)
    assert exe_cl.normalized_result["cleaned_count"] == 3
    assert fake.apt_debs_cleaned and fake.crashes_cleaned
    assert fake.app_caches_cleaned == [
        "/var/mobile/Containers/Data/Application/11111111-2222-3333-4444-555555555555/Library/Caches"
    ]
    assert not any("/*.deb" in c or "/*.ips" in c for c in fake.remote_cmds_seen)

    # B2 regression 1: Choicy toggle when NO prior plist existed -> undo removes created plist cleanly!
    fake.choicy_plist = None
    ch_new = jb.audit_or_toggle_choicy(target, disable_injection_for="com.bank.fresh")
    assert fake.choicy_plist is not None
    assert "rm -f" in Path(ch_new.normalized_result["undo_artifacts"]["undo_sh"]).read_text(encoding="utf-8")
    rb_new = undo_transaction(ch_new.normalized_result["tx_id"], ssh_ios=ssh, ledger=ledger)
    assert rb_new.normalized_result["status"] == "rolled_back"
    assert fake.choicy_plist is None

    # B2 regression 2: Sequential Choicy toggles preserve per-tx backups & undo cleanly in reverse order!
    fake.choicy_plist = {"appSettings": {"com.existing.bank": {"tweakInjectionDisabled": True}}}
    tx1 = jb.audit_or_toggle_choicy(target, disable_injection_for="com.bank.a")
    tx2 = jb.audit_or_toggle_choicy(target, disable_injection_for="com.bank.b")
    assert "com.bank.a" in fake.choicy_plist["appSettings"] and "com.bank.b" in fake.choicy_plist["appSettings"]
    rb2 = undo_transaction(tx2.normalized_result["tx_id"], ssh_ios=ssh, ledger=ledger)
    assert rb2.normalized_result["status"] == "rolled_back"
    assert "com.bank.a" in fake.choicy_plist["appSettings"] and "com.bank.b" not in fake.choicy_plist["appSettings"]
    rb1 = undo_transaction(tx1.normalized_result["tx_id"], ssh_ios=ssh, ledger=ledger)
    assert rb1.normalized_result["status"] == "rolled_back"
    assert "com.bank.a" not in fake.choicy_plist["appSettings"]
    assert "com.existing.bank" in fake.choicy_plist["appSettings"]

    # B2 regression 3: Corrupt non-dict Choicy appSettings entry raises clean SuperPhreakError(UNREADABLE_OUTPUT)
    fake.choicy_plist = {"appSettings": {"com.bank.corrupt": "not-a-dict"}}
    with pytest.raises(SuperPhreakError) as corrupt_ch:
        jb.audit_or_toggle_choicy(target, disable_injection_for="com.bank.corrupt")
    assert corrupt_ch.value.category == ErrorCategory.UNREADABLE_OUTPUT

    # Power utilities
    jb.power_action(target, "uicache")
    jb.power_action(target, "userspace_reboot")
    assert fake.power_events == ["uicache", "userspace_reboot"]


def test_jb_all_15_mcp_tools_and_ps51_undo_ast(tmp_path: Path) -> None:
    fake = _StatefulFakeJailbrokenIos(mode="rootless")
    fake.fail_remove_pkg = None
    ssh = SshIosProvider(ssh_path="ssh", runner=fake.runner)
    ledger = EvidenceLedger(tmp_path / "jb_mcp_state")
    target = "root@127.0.0.1:2222"

    # N3 regression: boolean limit rejected cleanly via MCP
    bad_lim = handle_tool_call("ios_jb_crash_triage", {"target": target, "limit": True}, ledger=ledger, ssh_ios=ssh)
    assert bad_lim["ok"] is False and bad_lim["error"]["category"] == "invalid_request"

    calls: list[tuple[str, dict[str, Any]]] = [
        ("ios_jb_audit_device", {"target": target}),
        ("ios_jb_list_tweaks", {"target": target}),
        ("ios_jb_toggle_tweak", {"target": target, "dylib_name": "BuggyDock", "enabled": False}),
        ("ios_jb_crash_triage", {"target": target, "limit": 10}),
        ("ios_jb_list_packages", {"target": target}),
        ("ios_jb_remove_packages", {"target": target, "packages": ["com.example.old-tweak"], "dry_run": True}),
        ("ios_jb_upgrade_packages", {"target": target, "dry_run": True}),
        ("ios_jb_audit_repos", {"target": target}),
        ("ios_jb_backup_setup", {"target": target}),
        ("ios_jb_list_daemons", {"target": target}),
        ("ios_jb_toggle_daemon", {"target": target, "label": "com.apple.analyticsd", "enabled": False}),
        ("ios_jb_deep_clean", {"target": target, "dry_run": True}),
        ("ios_jb_hosts_blocker", {"target": target, "action": "audit"}),
        ("ios_jb_choicy", {"target": target}),
        ("ios_jb_power_action", {"target": target, "action": "uicache"}),
    ]
    assert len(calls) == 15
    for name, args in calls:
        out = handle_tool_call(name, args, ledger=ledger, ssh_ios=ssh)
        assert out.get("ok") is not False, f"MCP tool {name} failed: {out}"

    # Verify standalone undo.ps1 containing ALL ios_jb revert kinds (including both Choicy modes & roothide hosts) parses with 0 errors in PS 5.1!
    arts = prepare_transaction_artifacts(
        tx_id="tx-iosjbps51ast",
        device_id=target,
        os_kind=DeviceOS.IOS_JB,
        actions=[
            PlannedAction("j1", DeviceOS.IOS_JB, "jb_toggle_tweak", "BuggyDock", {}, "jb_toggle_tweak", {"enabled": True, "dylib_dir": "/var/jb/Library/MobileSubstrate/DynamicLibraries", "prefix": "/var/jb"}),
            PlannedAction("j2", DeviceOS.IOS_JB, "jb_disable_daemon", "com.apple.analyticsd", {}, "jb_toggle_daemon", {"enabled": True, "prefix": "/var/jb"}),
            PlannedAction("j3", DeviceOS.IOS_JB, "jb_remove_dpkg", "com.example.old-tweak", {}, "jb_install_dpkg", {"prefix": "/var/jb"}),
            PlannedAction("j4", DeviceOS.IOS_JB, "jb_update_hosts", "/var/containers/Bundle/Application/.jbroot-A1B2C3D4/etc/hosts", {}, "jb_restore_hosts", {"hosts_path": "/var/containers/Bundle/Application/.jbroot-A1B2C3D4/etc/hosts", "prefix": "/var/containers/Bundle/Application/.jbroot-A1B2C3D4"}),
            PlannedAction("j5", DeviceOS.IOS_JB, "jb_choicy_toggle", "com.chase.mobile", {}, "jb_restore_choicy", {"existed_before": True, "backup_path": "/var/mobile/Library/Preferences/com.opa334.choicyprefs.plist.superphreak.tx-abc123.bak", "prefix": "/var/jb"}),
            PlannedAction("j6", DeviceOS.IOS_JB, "jb_choicy_toggle", "com.bank.fresh", {}, "jb_restore_choicy", {"existed_before": False, "prefix": "/var/jb"}),
        ],
        transactions_root=tmp_path / "ps51_tx",
    )
    ps1_path = arts["undo_ps1"]
    check = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            f"$e=$null; [System.Management.Automation.Language.Parser]::ParseFile('{ps1_path}',[ref]$null,[ref]$e) | Out-Null; if ($e.Count -gt 0) {{ $e | Out-String; exit 1 }} else {{ 'JB_PS51_AST_OK' }}",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "JB_PS51_AST_OK" in check.stdout


def test_cutoff7_fail_closed_apt_cascade_collateral_undo_path_prefix_and_strict_mcp(tmp_path: Path) -> None:
    """Regressions for Cutoff #7 Blockers #1, #2, #3 and polish items."""
    from superphreak.engines.tools_manager import ToolsManager

    # --- Blocker #1a: Fail-closed when `apt-get -s remove` exits non-zero (never bypasses Brick Guard!) ---
    fake = _StatefulFakeJailbrokenIos(mode="roothide")
    fake.fail_sim_pkg = "com.example.old-tweak"
    ssh = SshIosProvider(ssh_path="ssh", runner=fake.runner)
    ledger = EvidenceLedger(tmp_path / "cutoff7_jb_state")
    jb = IosJailbreakMuscle(ssh=ssh, ledger=ledger)
    target = "root@127.0.0.1:2222"

    dry_fail = jb.remove_dpkg_packages(target, ["com.example.old-tweak"], dry_run=True)
    assert dry_fail.normalized_result["passed"] is False
    cb = dry_fail.normalized_result["transitive_cascade_blocked"]
    assert len(cb) == 1 and cb[0]["simulation_failed"] is True and cb[0]["returncode"] == 100

    with pytest.raises(SuperPhreakError) as fc_err:
        jb.remove_dpkg_packages(target, ["com.example.old-tweak"], dry_run=False)
    assert fc_err.value.category == ErrorCategory.BRICK_GUARD_BLOCKED
    assert fake.apt_remove_y_called == []

    # --- Blocker #1b: Safe collateral transitive removals disclosed in dry-run AND restored on Undo ---
    fake.fail_sim_pkg = None
    dry_col = jb.remove_dpkg_packages(target, ["com.example.shared-lib"], dry_run=True)
    assert dry_col.normalized_result["passed"] is True
    assert dry_col.normalized_result["simulated_transitive_removals"] == {
        "com.example.shared-lib": ["com.example.dependent-tweak"]
    }
    live_col = jb.remove_dpkg_packages(target, ["com.example.shared-lib"], dry_run=False)
    assert live_col.normalized_result["collateral_removed"] == ["com.example.dependent-tweak"]
    assert "com.example.shared-lib" not in fake.packages
    assert "com.example.dependent-tweak" not in fake.packages
    rb_col = undo_transaction(live_col.normalized_result["tx_id"], ssh_ios=ssh, ledger=ledger)
    assert rb_col.normalized_result["status"] == "rolled_back"
    assert "com.example.shared-lib" in fake.packages
    assert "com.example.dependent-tweak" in fake.packages

    # --- Blocker #2 + Polish #2/#3: EVERY post-topology SSH command carries PATH=, probe exports PATH, case-insensitive list_daemons, extra_domains=False rejected ---
    jb.audit_jb_device(target)
    jb.list_tweaks(target)
    jb.triage_crashing_tweaks(target, limit=5)
    dm = jb.list_daemons(target)
    lower_sb = [d for d in dm.normalized_result["daemons"] if d["label"] == "com.apple.springboard"]
    assert len(lower_sb) == 1 and lower_sb[0]["brick_guard_tier"] == "boot_critical_blocked"
    jb.audit_or_toggle_choicy(target, disable_injection_for="com.chase.mobile")
    with pytest.raises(SuperPhreakError) as false_dom:
        jb.manage_hosts_blocker(target, action="apply", extra_domains=False)  # type: ignore[arg-type]
    assert false_dom.value.category == ErrorCategory.INVALID_REQUEST

    topo_cmds = [c for c in fake.remote_cmds_seen if "JB_ROOT=" in c]
    assert len(topo_cmds) >= 1 and all("export PATH;" in c for c in topo_cmds)
    post_topo_cmds = [c for c in fake.remote_cmds_seen if "JB_ROOT=" not in c]
    assert len(post_topo_cmds) >= 10
    for cmd in post_topo_cmds:
        assert "PATH=" in cmd, f"Remote command missing PATH= prefix: {cmd}"
    choicy_writes = [c for c in post_topo_cmds if "chown" in c and "choicyprefs" in c]
    assert choicy_writes and "id -u" in choicy_writes[0] and "$(id -u)" not in choicy_writes[0]

    # --- Blocker #3: Strict bool-for-int, bool-for-str, dict-in-SQLite, non-string paths, & no premature MVT mkdir ---
    int_bool_cases = [
        ("android_scan_trackers", {"serial": "SER1", "limit": True}),
        ("android_find_dormant_apps", {"serial": "SER1", "inactive_days": True}),
        ("android_audit_supply_chain", {"serial": "SER1", "limit": False}),
        ("ios_sniff_live_trackers", {"udid": "00008130-0011223344556677", "duration_s": True}),
        ("ios_jb_crash_triage", {"target": target, "limit": True}),
        ("ios_jb_audit_device", {"target": target, "port": True}),
        ("list_evidence", {"limit": True}),
        ("inspect_evidence_view", {"evidence_id": "ev-1", "offset": True}),
        ("inspect_evidence_view", {"evidence_id": "ev-1", "limit": False}),
        ("list_transactions", {"limit": True}),
    ]
    for tool_name, payload in int_bool_cases:
        res = handle_tool_call(tool_name, payload, ledger=ledger, ssh_ios=ssh)
        assert res.get("ok") is False and res["error"]["category"] == "invalid_request", f"{tool_name} accepted bool int: {res}"

    # String "false" rejected on mutating boolean flags (never silently coerced to True!)
    str_bool_cases = [
        ("android_debloat_batch", {"serial": "SER1", "dry_run": "false"}),
        ("ios_forge_sovereignty_profile", {"install_to_device": "false"}),
        ("ios_jb_toggle_tweak", {"target": target, "dylib_name": "BuggyDock", "enabled": "false"}),
        ("ios_jb_remove_packages", {"target": target, "packages": ["com.example.old-tweak"], "dry_run": "false"}),
    ]
    for tool_name, payload in str_bool_cases:
        res = handle_tool_call(tool_name, payload, ledger=ledger, ssh_ios=ssh)
        assert res.get("ok") is False and res["error"]["category"] == "invalid_request", f"{tool_name} coerced string bool: {res}"

    # Dict/list in list_evidence(operation=...) must NOT raise sqlite3.ProgrammingError
    bad_op = handle_tool_call("list_evidence", {"operation": {"bad": 1}}, ledger=ledger)
    assert bad_op["ok"] is False and bad_op["error"]["category"] == "invalid_request"

    # Non-string output_path must NOT coerce to Path("True") / write files!
    bad_path = handle_tool_call(
        "generate_ios_dns_profile", {"preset": "mullvad-adblock", "output_path": True}, ledger=ledger
    )
    assert bad_path["ok"] is False and bad_path["error"]["category"] == "invalid_request"

    # ToolsManager.run_mvt_scan must NOT mkdir before validating os_kind / mvt binary, and must wrap file-colliding output_dir cleanly
    uncreated_dir = tmp_path / "should_not_exist_mvt_dir"
    bad_mvt_os = handle_tool_call(
        "tools_run_mvt", {"os": "invalid_os", "output_dir": str(uncreated_dir)}, ledger=ledger
    )
    assert bad_mvt_os["ok"] is False and bad_mvt_os["error"]["category"] == "invalid_request"
    assert not uncreated_dir.exists()

    tm_no_bin = ToolsManager(ledger=ledger)
    tm_no_bin.resolve_managed_binary = lambda _name: None  # type: ignore[method-assign]
    no_bin_mvt = handle_tool_call(
        "tools_run_mvt",
        {"os": "android", "output_dir": str(uncreated_dir)},
        ledger=ledger,
        tools_mgr=tm_no_bin,
    )
    assert no_bin_mvt["ok"] is False and no_bin_mvt["error"]["category"] == "capability_unavailable"
    assert not uncreated_dir.exists()

    blocking_file = tmp_path / "already_a_file"
    blocking_file.write_text("hi", encoding="utf-8")
    file_collide_mvt = handle_tool_call(
        "tools_run_mvt",
        {"os": "android", "output_dir": str(blocking_file)},
        ledger=ledger,
        tools_mgr=tm_no_bin,
    )
    assert file_collide_mvt["ok"] is False and file_collide_mvt["error"]["category"] == "invalid_request"
