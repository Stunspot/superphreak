"""Real binary and format tests for Tier-0 pure-stdlib parsers (APK, iOS report, .mobileconfig, PCAP/PKTAP, .ips, backup, feeds)."""

from __future__ import annotations

import json
import plistlib
import sqlite3
import struct
import zipfile
from pathlib import Path

from superphreak.parsers.apk_static import inspect_apk_static
from superphreak.parsers.feeds import FeedRegistry
from superphreak.parsers.ios_backup import inspect_ios_backup
from superphreak.parsers.ios_ips import inspect_ios_ips
from superphreak.parsers.ios_mobileconfig import (
    build_dns_mobileconfig,
    inspect_mobileconfig,
    write_dns_mobileconfig,
)
from superphreak.parsers.ios_privacy_report import audit_ios_privacy_report
from superphreak.parsers.pcap_dns import inspect_pcap_trackers


def _encode_uleb128(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _build_synthetic_dex(descriptors: list[str]) -> bytes:
    """Build a valid minimal Dalvik DEX binary with string_ids, type_ids, and class_defs."""
    header_size = 112
    str_count = len(descriptors)
    string_ids_off = header_size
    type_ids_off = string_ids_off + str_count * 4
    class_defs_off = type_ids_off + str_count * 4
    data_off = class_defs_off + str_count * 32

    str_data = bytearray()
    str_offsets: list[int] = []
    for s in descriptors:
        str_offsets.append(data_off + len(str_data))
        raw = s.encode("utf-8")
        str_data.extend(_encode_uleb128(len(s)))
        str_data.extend(raw)
        str_data.append(0)

    total_len = data_off + len(str_data)
    buf = bytearray(total_len)
    buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", buf, 32, total_len)
    struct.pack_into("<I", buf, 36, header_size)
    struct.pack_into("<I", buf, 40, 0x12345678)
    struct.pack_into("<II", buf, 56, str_count, string_ids_off)
    struct.pack_into("<II", buf, 64, str_count, type_ids_off)
    struct.pack_into("<II", buf, 96, str_count, class_defs_off)

    for i, off in enumerate(str_offsets):
        struct.pack_into("<I", buf, string_ids_off + i * 4, off)
        struct.pack_into("<I", buf, type_ids_off + i * 4, i)
        struct.pack_into("<I", buf, class_defs_off + i * 32, i)

    buf[data_off:] = str_data
    return bytes(buf)


def _build_synthetic_axml() -> bytes:
    """Build a valid binary Android AXML manifest with package, risky permissions, debuggable, and exported service."""
    strings = [
        "manifest",
        "package",
        "com.example.chattyspy",
        "versionName",
        "2.4.1",
        "uses-permission",
        "name",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        "application",
        "debuggable",
        "usesCleartextTraffic",
        "service",
        "exported",
        ".BgCollectorService",
    ]
    idx = {s: i for i, s in enumerate(strings)}

    # Build UTF-16LE StringPool chunk
    offsets = []
    pool_blob = bytearray()
    for s in strings:
        offsets.append(len(pool_blob))
        u16 = s.encode("utf-16-le")
        pool_blob.extend(struct.pack("<H", len(s)))
        pool_blob.extend(u16)
        pool_blob.extend(b"\x00\x00")
    while len(pool_blob) % 4:
        pool_blob.append(0)

    strings_start = 28 + len(strings) * 4
    sp_size = strings_start + len(pool_blob)
    sp = bytearray(struct.pack("<HHIIIIIII", 0x0001, 28, sp_size, len(strings), 0, 0, strings_start, 0, 0)[:28])
    for off in offsets:
        sp.extend(struct.pack("<I", off))
    sp.extend(pool_blob)

    def _start_elem(tag: str, attrs: list[tuple[str, int, int]]) -> bytes:
        # attrs: (attr_name, val_type, val_data)
        attr_bytes = bytearray()
        for aname, vtype, vdata in attrs:
            raw_idx = vdata if vtype == 0x03 else -1
            attr_bytes.extend(struct.pack("<iiiHBBi", -1, idx[aname], raw_idx, 8, 0, vtype, vdata))
        csize = 36 + len(attr_bytes)
        hdr = struct.pack(
            "<HHIIIiiHHHHHH",
            0x0102,
            16,
            csize,
            1,
            0xFFFFFFFF,
            -1,
            idx[tag],
            20,
            20,
            len(attrs),
            0,
            0,
            0,
        )
        return hdr + bytes(attr_bytes)

    elements = (
        _start_elem("manifest", [("package", 0x03, idx["com.example.chattyspy"]), ("versionName", 0x03, idx["2.4.1"])])
        + _start_elem("uses-permission", [("name", 0x03, idx["android.permission.BIND_ACCESSIBILITY_SERVICE"])])
        + _start_elem("uses-permission", [("name", 0x03, idx["android.permission.ACCESS_BACKGROUND_LOCATION"])])
        + _start_elem("application", [("debuggable", 0x12, -1), ("usesCleartextTraffic", 0x12, -1)])
        + _start_elem("service", [("name", 0x03, idx[".BgCollectorService"]), ("exported", 0x12, -1)])
    )
    body = bytes(sp) + elements
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def _inject_apk_v2_signing_block(zip_bytes: bytes) -> bytes:
    """Insert a syntactically valid APK Signing Block v2 right before the ZIP Central Directory."""
    eocd_pos = zip_bytes.rfind(b"PK\x05\x06")
    cd_size, cd_offset = struct.unpack_from("<II", zip_bytes, eocd_pos + 12)
    payload = b"FAKE-X509-DER-CERT-BYTES"
    pair = struct.pack("<QI", 4 + len(payload), 0x7109871A) + payload
    block_size = len(pair) + 8 + 16  # size excludes initial uint64 header
    sig_block = struct.pack("<Q", block_size) + pair + struct.pack("<Q", block_size) + b"APK Sig Block 42"

    before_cd = zip_bytes[:cd_offset]
    cd_and_eocd = bytearray(zip_bytes[cd_offset:])
    new_cd_offset = cd_offset + len(sig_block)
    rel_eocd = eocd_pos - cd_offset
    struct.pack_into("<I", cd_and_eocd, rel_eocd + 16, new_cd_offset)
    return before_cd + sig_block + bytes(cd_and_eocd)


def test_apk_static_axml_dex_trackers_and_v2_sig(tmp_path: Path) -> None:
    apk_path = tmp_path / "chatty.apk"
    dex = _build_synthetic_dex(
        [
            "Lcom/example/chattyspy/MainActivity;",
            "Lcom/appsflyer/AppsFlyerLib;",
            "Lcom/facebook/appevents/AppEventsLogger;",
        ]
    )
    axml = _build_synthetic_axml()
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", axml)
        zf.writestr("classes.dex", dex)
        zf.writestr("META-INF/CERT.RSA", b"v1-sig-placeholder")
        zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF")

    apk_path.write_bytes(_inject_apk_v2_signing_block(apk_path.read_bytes()))
    rec = inspect_apk_static(apk_path)
    res = rec.normalized_result
    assert res["manifest_format"] == "binary_axml"
    assert res["package_id"] == "com.example.chattyspy"
    assert res["version_name"] == "2.4.1"
    assert res["tracker_count"] == 2
    assert {t["tracker_name"] for t in res["trackers"]} == {"AppsFlyer", "Meta App Events"}
    assert "v1" in res["signing"]["schemes_present"]
    assert "v2" in res["signing"]["schemes_present"]
    assert len(res["risky_permissions"]) == 2
    assert any("debuggable=true" in f for f in res["security_flags"])
    assert res["exported_components"] == [{"kind": "service", "name": ".BgCollectorService"}]
    assert res["native_abis"] == ["arm64-v8a"]


def test_ios_privacy_report_tracks_domains_tcc_sensors_and_malformed_lines(tmp_path: Path) -> None:
    ndjson = tmp_path / "App_Privacy_Report_v4.ndjson"
    lines = [
        json.dumps(
            {
                "type": "networkActivity",
                "bundleID": "com.burbn.instagram",
                "domain": "graph.instagram.com",
                "domainOwner": "Meta Platforms, Inc.",
                "domainType": 1,
                "initiatedType": "AppInitiated",
                "hits": 42,
                "firstTimeStamp": "2026-12-20T08:00:00Z",
                "timeStamp": "2026-12-24T10:00:00Z",
            }
        ),
        json.dumps(
            {
                "type": "networkActivity",
                "bundleID": "com.example.shop",
                "domain": "launches.appsflyer.com",
                "domainOwner": "AppsFlyer",
                "domainType": 2,
                "initiatedType": "AppInitiated",
                "hits": 9,
                "firstTimeStamp": "2026-12-21T08:00:00Z",
                "timeStamp": "2026-12-24T09:00:00Z",
            }
        ),
        json.dumps(
            {
                "type": "access",
                "accessor": {"identifier": "com.burbn.instagram", "identifierType": "bundleID"},
                "tccService": "kTCCServiceAddressBook",
                "timestamp": "2026-12-23T12:00:00Z",
            }
        ),
        "{not valid json",
    ]
    ndjson.write_text("\n".join(lines) + "\n", encoding="utf-8")
    rec = audit_ios_privacy_report(ndjson)
    assert rec.coverage.value == "partial"
    res = rec.normalized_result
    assert res["tracker_domain_count"] == 2
    assert len(res["unparsed_lines"]) == 1
    assert res["sensor_accesses"][0]["sensor"] == "Contacts"
    assert res["apps"][0]["bundle_id"] == "com.burbn.instagram"
    assert res["apps"][0]["app_initiated_tracker_hits"] == 42


def test_ios_mobileconfig_generate_and_risk_inspection(tmp_path: Path) -> None:
    out_file = tmp_path / "mullvad.mobileconfig"
    rec = write_dns_mobileconfig(out_file, preset="mullvad-adblock", excluded_ssids=["HotelWiFi"])
    assert out_file.exists()
    assert rec.normalized_result["profile_id"] == "com.superphreak.dns.mullvad_adblock"

    insp = inspect_mobileconfig(out_file)
    assert insp.normalized_result["risk_flags"] == []
    assert insp.normalized_result["payloads"][0]["payload_type"] == "com.apple.dnsSettings.managed"

    # NextDNS deterministic profile check
    xml_bytes, meta = build_dns_mobileconfig(nextdns_id="a1b2c3")
    assert b"https://dns.nextdns.io/a1b2c3" in xml_bytes
    assert meta["profile_id"] == "com.superphreak.dns.nextdns.a1b2c3"

    # Malicious Root CA + MDM profile detection
    risky_path = tmp_path / "sketchy.mobileconfig"
    risky_plist = {
        "PayloadIdentifier": "com.evil.mdm",
        "PayloadDisplayName": "Free WiFi Helper",
        "PayloadType": "Configuration",
        "PayloadVersion": 1,
        "PayloadUUID": "11111111-1111-1111-1111-111111111111",
        "PayloadContent": [
            {"PayloadType": "com.apple.security.root", "PayloadIdentifier": "com.evil.rootca"},
            {"PayloadType": "com.apple.mdm", "PayloadIdentifier": "com.evil.enroll"},
        ],
    }
    risky_path.write_bytes(plistlib.dumps(risky_plist))
    risky_insp = inspect_mobileconfig(risky_path)
    assert len(risky_insp.normalized_result["risk_flags"]) == 2


def _build_eth_ipv4_udp_dns(domain: str) -> bytes:
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    dns = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
    udp = struct.pack("!HHHH", 54321, 53, 8 + len(dns), 0) + dns
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, b"\x0a\x00\x00\x02", b"\x01\x01\x01\x01")
    eth = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", 0x0800)
    return eth + ip + udp


def _build_eth_ipv4_tcp_tls_sni(hostname: str) -> bytes:
    h = hostname.encode("ascii")
    sni_ext_data = struct.pack("!HBH", len(h) + 3, 0, len(h)) + h
    exts = struct.pack("!HH", 0x0000, len(sni_ext_data)) + sni_ext_data
    client_hello_body = (
        b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00"
        + struct.pack("!H", len(exts)) + exts
    )
    hs = b"\x01" + len(client_hello_body).to_bytes(3, "big") + client_hello_body
    tls = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
    tcp = struct.pack("!HHIIBBHHH", 51234, 443, 1, 0, 0x50, 0x18, 65535, 0, 0) + tls
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 2, 0, 64, 6, 0, b"\x0a\x00\x00\x02", b"\x9d\xf0\x01\x01")
    eth = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", 0x0800)
    return eth + ip + tcp


def _wrap_apple_pktap(inner_eth: bytes, *, pid: int, comm: str) -> bytes:
    hdr = bytearray(108)
    struct.pack_into("<III", hdr, 0, 108, 0, 1)  # pth_length=108, inner_dlt=DLT_EN10MB(1)
    struct.pack_into("<i", hdr, 52, pid)
    comm_b = comm.encode("utf-8")[:19]
    hdr[56 : 56 + len(comm_b)] = comm_b
    return bytes(hdr) + inner_eth


def test_pcap_apple_pktap_dns_and_tls_sni_attribution(tmp_path: Path) -> None:
    pcap_path = tmp_path / "ios-live.pcap"
    f1 = _wrap_apple_pktap(_build_eth_ipv4_udp_dns("launches.appsflyer.com"), pid=301, comm="ShopApp")
    f2 = _wrap_apple_pktap(_build_eth_ipv4_tcp_tls_sni("graph.instagram.com"), pid=412, comm="Instagram")

    buf = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 149))  # DLT_PKTAP
    for frame in (f1, f2):
        buf.extend(struct.pack("<IIII", 1700000000, 0, len(frame), len(frame)))
        buf.extend(frame)
    pcap_path.write_bytes(bytes(buf))

    rec = inspect_pcap_trackers(pcap_path)
    res = rec.normalized_result
    assert res["capture_format"] == "pcap"
    assert res["pktap_attributed_packets"] == 2
    assert res["tracker_host_count"] == 2
    by_host = {h["hostname"]: h for h in res["tracker_hosts"]}
    assert by_host["launches.appsflyer.com"]["dns_queries"] == 1
    assert by_host["launches.appsflyer.com"]["processes"] == ["ShopApp (pid=301)"]
    assert by_host["graph.instagram.com"]["tls_sni_handshakes"] == 1
    assert by_host["graph.instagram.com"]["processes"] == ["Instagram (pid=412)"]


def test_ios_ips_and_backup_and_custom_feeds(tmp_path: Path) -> None:
    # .ips 309 vs 288
    ips309 = tmp_path / "crash.ips"
    ips309.write_text(
        json.dumps({"app_name": "Safari", "bug_type": "309", "bundleID": "com.apple.mobilesafari"})
        + "\n"
        + json.dumps({"procName": "MobileSafari", "pid": 88, "exception": {"type": "EXC_BAD_ACCESS", "signal": "SIGSEGV"}}),
        encoding="utf-8",
    )
    r309 = inspect_ios_ips(ips309)
    assert r309.coverage.value == "complete"
    assert r309.normalized_result["crash"]["exception_signal"] == "SIGSEGV"

    ips288 = tmp_path / "stackshot.ips"
    ips288.write_text(json.dumps({"app_name": "kernel", "bug_type": "288"}) + "\n{}", encoding="utf-8")
    r288 = inspect_ios_ips(ips288)
    assert r288.coverage.value == "partial"
    assert r288.normalized_result["crash"] is None

    # Local unencrypted iOS backup
    bkp = tmp_path / "ios_backup"
    bkp.mkdir()
    (bkp / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "Device Name": "Sam's iPhone",
                "Product Type": "iPhone17,1",
                "Product Version": "18.3",
                "Installed Applications": ["com.burbn.instagram", "org.whispersystems.signal"],
            }
        )
    )
    (bkp / "Manifest.plist").write_bytes(plistlib.dumps({"IsEncrypted": False}))
    conn = sqlite3.connect(str(bkp / "Manifest.db"))
    conn.execute("CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INT)")
    conn.execute("INSERT INTO Files VALUES ('a', 'HomeDomain', 'Library/TCC/TCC.db', 1)")
    conn.execute("INSERT INTO Files VALUES ('b', 'AppDomain-com.burbn.instagram', 'Documents/cache.bin', 1)")
    conn.commit()
    conn.close()

    rbkp = inspect_ios_backup(bkp)
    assert rbkp.coverage.value == "complete"
    assert rbkp.normalized_result["installed_app_count"] == 2
    assert "HomeDomain:Library/TCC/TCC.db" in rbkp.normalized_result["key_artifacts_present"]

    # Encrypted backup honesty check
    (bkp / "Manifest.plist").write_bytes(plistlib.dumps({"IsEncrypted": True}))
    rbkp_enc = inspect_ios_backup(bkp)
    assert rbkp_enc.coverage.value == "partial"
    assert rbkp_enc.normalized_result["is_encrypted"] is True

    # Pluggable external feed import
    uad_src = tmp_path / "uad_sample.json"
    uad_src.write_text(
        json.dumps({"com.oem.custombloat": {"removal": "Recommended", "description": "OEM promo daemon"}}),
        encoding="utf-8",
    )
    dom_src = tmp_path / "hosts.txt"
    dom_src.write_text("0.0.0.0 spy-metrics.example.org\n", encoding="utf-8")
    reg = FeedRegistry(feeds_dir=tmp_path / "feeds")
    reg.import_local_feed(name="uad-sample", kind="uad_json", source_path=uad_src, upstream_license="GPL-3.0")
    reg.import_local_feed(name="custom-hosts", kind="domain_list", source_path=dom_src, upstream_license="CC0")
    reloaded = FeedRegistry(feeds_dir=tmp_path / "feeds")
    reloaded.load_external_feeds()
    assert reloaded.classify_bloat("com.oem.custombloat")["tier"] == "recommended"
    assert reloaded.match_domain("sub.spy-metrics.example.org")["source"] == "custom-hosts"
