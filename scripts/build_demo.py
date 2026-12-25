#!/usr/bin/env python3
"""Build the zero-install static GitHub Pages Interactive Playground at docs/index.html."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from superphreak import __version__
from superphreak.deck.signal_graph import build_sample_signal_graph
from superphreak.domain.brick_guard import list_capabilities
from superphreak.domain.profiles import BUILTIN_PRESETS
from superphreak.engines.android_muscle import STATUS_BAR_ICONS
from superphreak.parsers.ios_mobileconfig import DNS_PRESETS


def _build_demo_payload() -> dict:
    graph = build_sample_signal_graph()
    presets = [
        {"name": name, "os": p.os.value, "description": p.description}
        for name, p in sorted(BUILTIN_PRESETS.items())
    ]
    overview = {
        "ok": True,
        "version": __version__,
        "tool_count": 72,
        "demo_mode": True,
        "adb_available": False,
        "ios_available": False,
        "devices": {"devices": []},
        "presets": presets,
        "capabilities": list_capabilities(),
        "status_bar_icons": list(STATUS_BAR_ICONS),
        "dns_presets": sorted(DNS_PRESETS.keys()),
        "transactions": [],
        "evidence": [],
        "active_operations": [],
        "restore_vault": {"checkpoint_count": 0, "active_item_count": 0, "checkpoints": [], "active_items": []},
        "qr_share": {"active": False},
    }
    return {
        "signal_graph": {
            "ok": True,
            "graph": graph,
            "traces": [
                {"ts": "00:00:00", "data": {"msg": "superphreak.playground static zero-server mode"}},
                {"ts": "00:00:01", "data": {"msg": "sample_xray loaded: 4 flagged / 6 scanned apps · 15 safe OEM stubs · 15 Core Vault locks"}},
                {"ts": "00:00:02", "data": {"msg": "Tip: run `uvx superphreak deck` locally to X-Ray your real Android or iPhone"}},
            ],
        },
        "overview": overview,
    }


_DEMO_SHIM_JS = r"""
  <script>
  (() => {
    const DEMO = __SUPERPHREAK_DEMO_JSON__;
    const origFetch = window.fetch.bind(window);

    function b64ToBytes(b64) {
      const bin = atob(b64);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    }

    function bytesToB64(bytes) {
      let bin = "";
      for (let i = 0; i < bytes.length; i += 0x8000) {
        bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
      }
      return btoa(bin);
    }

    // Real pure-JS TIFF EXIF/GPS IFD parser (II little-endian & MM big-endian; checks actual IFD0 tag 0x8825!)
    function parseExifTiff(payload) {
      const info = { hasGps: false, gpsLat: null, gpsLon: null, cameraMake: null, cameraModel: null };
      if (payload.length < 14) return info;
      const dec = new TextDecoder("latin1");
      if (dec.decode(payload.subarray(0, 6)) !== "Exif\x00\x00") return info;
      const tiff = payload.subarray(6);
      if (tiff.length < 8) return info;
      const dv = new DataView(tiff.buffer, tiff.byteOffset, tiff.byteLength);
      const bo = dec.decode(tiff.subarray(0, 2));
      if (bo !== "II" && bo !== "MM") return info;
      const le = bo === "II";
      if (dv.getUint16(2, le) !== 42) return info;
      const ifd0Off = dv.getUint32(4, le);
      if (ifd0Off + 2 > tiff.length) return info;

      const readAscii = (count, valOff) => {
        if (count <= 0 || count > 256) return null;
        const start = count <= 4 ? valOff : dv.getUint32(valOff, le);
        if (start < 0 || start + count > tiff.length) return null;
        return dec.decode(tiff.subarray(start, start + count)).replace(/\x00+$/, "").trim() || null;
      };

      const readRational3 = (off) => {
        if (off < 0 || off + 24 > tiff.length) return null;
        const vals = [];
        for (let i = 0; i < 3; i++) {
          const num = dv.getUint32(off + i * 8, le);
          const den = dv.getUint32(off + i * 8 + 4, le);
          if (!den) return null;
          vals.push(num / den);
        }
        return vals[0] + vals[1] / 60 + vals[2] / 3600;
      };

      const numEntries = dv.getUint16(ifd0Off, le);
      let gpsIfdOff = null;
      for (let i = 0; i < numEntries; i++) {
        const e = ifd0Off + 2 + i * 12;
        if (e + 12 > tiff.length) break;
        const tag = dv.getUint16(e, le);
        const type = dv.getUint16(e + 2, le);
        const count = dv.getUint32(e + 4, le);
        if (tag === 0x010F && type === 2) info.cameraMake = readAscii(count, e + 8);
        else if (tag === 0x0110 && type === 2) info.cameraModel = readAscii(count, e + 8);
        else if (tag === 0x8825) {
          gpsIfdOff = dv.getUint32(e + 8, le);
        }
      }

      if (gpsIfdOff !== null && gpsIfdOff + 2 <= tiff.length) {
        const gCount = dv.getUint16(gpsIfdOff, le);
        let latRef = "N", lonRef = "E", latVal = null, lonVal = null;
        for (let i = 0; i < gCount; i++) {
          const e = gpsIfdOff + 2 + i * 12;
          if (e + 12 > tiff.length) break;
          const tag = dv.getUint16(e, le);
          const type = dv.getUint16(e + 2, le);
          const count = dv.getUint32(e + 4, le);
          if (tag === 0x0001 && type === 2) latRef = readAscii(count, e + 8) || "N";
          else if (tag === 0x0003 && type === 2) lonRef = readAscii(count, e + 8) || "E";
          else if (tag === 0x0002 && type === 5 && count === 3) latVal = readRational3(dv.getUint32(e + 8, le));
          else if (tag === 0x0004 && type === 5 && count === 3) lonVal = readRational3(dv.getUint32(e + 8, le));
        }
        if (latVal !== null && lonVal !== null) {
          info.hasGps = true;
          info.gpsLat = Number(((latRef === "S" ? -1 : 1) * latVal).toFixed(5));
          info.gpsLon = Number(((lonRef === "W" ? -1 : 1) * lonVal).toFixed(5));
        }
      }
      return info;
    }

    // Pure client-side lossless JPEG APP1(EXIF/XMP)/APP13(IPTC)/COM segment inspector & scrubber (zero upload!)
    function scrubJpegLocal(bytes) {
      if (bytes.length < 4 || bytes[0] !== 0xFF || bytes[1] !== 0xD8) {
        return { ok: false, error: "File does not start with JPEG SOI marker (FF D8)." };
      }
      const chunks = [bytes.subarray(0, 2)];
      let pos = 2;
      let strippedBytes = 0;
      let hasExif = false, hasGps = false, hasXmp = false, hasIptc = false, hasComments = false;
      let gpsLat = null, gpsLon = null, cameraMake = null, cameraModel = null;
      const removed = [];
      const dec = new TextDecoder("latin1");
      while (pos + 2 <= bytes.length) {
        if (bytes[pos] !== 0xFF) break;
        const markerStart = pos;
        while (pos < bytes.length && bytes[pos] === 0xFF) pos++;
        if (pos >= bytes.length) break;
        const marker = bytes[pos++];
        if (marker === 0xDA) {
          chunks.push(bytes.subarray(markerStart));
          pos = bytes.length;
          break;
        }
        if (marker === 0xD9) {
          chunks.push(new Uint8Array([0xFF, 0xD9]));
          break;
        }
        if (marker === 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
          chunks.push(new Uint8Array([0xFF, marker]));
          continue;
        }
        if (pos + 2 > bytes.length) break;
        const segLen = (bytes[pos] << 8) | bytes[pos + 1];
        if (segLen < 2 || pos + segLen > bytes.length) break;
        const fullSeg = bytes.subarray(markerStart, pos + segLen);
        const payload = bytes.subarray(pos + 2, pos + segLen);
        let strip = false;
        if (marker === 0xE1) {
          const head = dec.decode(payload.subarray(0, Math.min(32, payload.length)));
          if (head.startsWith("Exif\x00\x00")) {
            hasExif = true;
            strip = true;
            removed.push("APP1-EXIF");
            const tInfo = parseExifTiff(payload);
            if (tInfo.hasGps) {
              hasGps = true;
              if (tInfo.gpsLat !== null) gpsLat = tInfo.gpsLat;
              if (tInfo.gpsLon !== null) gpsLon = tInfo.gpsLon;
            }
            if (tInfo.cameraMake) cameraMake = tInfo.cameraMake;
            if (tInfo.cameraModel) cameraModel = tInfo.cameraModel;
          } else if (head.startsWith("http://ns.adobe.com/xap/")) {
            hasXmp = true;
            strip = true;
            removed.push("APP1-XMP");
          }
        } else if (marker === 0xED) {
          hasIptc = true; strip = true; removed.push("APP13-IPTC");
        } else if (marker === 0xFE) {
          hasComments = true; strip = true; removed.push("COM");
        }
        if (strip) {
          strippedBytes += fullSeg.length;
        } else {
          chunks.push(fullSeg);
        }
        pos += segLen;
      }
      const total = chunks.reduce((a, c) => a + c.length, 0);
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) { out.set(c, off); off += c.length; }
      return {
        ok: true,
        cleanBytes: out,
        bytesRemoved: strippedBytes,
        hasExif, hasGps, hasXmp, hasIptc, hasComments,
        gpsLat, gpsLon, cameraMake, cameraModel,
        removedSegments: removed,
      };
    }

    function buildPhotoArtifactGraph(filename, res) {
      const hasGps = Boolean(res.hasGps);
      const hasMeta = Boolean(res.hasExif || res.hasXmp || res.hasIptc || res.hasComments);
      const cam = [res.cameraMake, res.cameraModel].filter(Boolean).join(" ") || "JPEG Image";
      const gpsStr = hasGps && res.gpsLat !== null && res.gpsLon !== null
        ? `${res.gpsLat}, ${res.gpsLon}`
        : (hasGps ? "GPS IFD present" : "No GPS coordinates");
      const tone = hasGps ? "crimson" : (hasMeta ? "amber" : "emerald");
      const badge = hasGps ? "GPS LEAK" : (hasMeta ? "EXIF DATA" : "CLEAN PHOTO");
      const leftNodes = [{
        id: "art-photo",
        title: filename,
        subtitle: `${cam} · ${gpsStr}`,
        badge,
        tone,
        kind: "artifact_photo",
        state: hasGps || hasMeta ? "active" : "clean",
        plain_why: hasGps
          ? `Embedded JPEG EXIF contains exact GPS coordinates (${gpsStr}) and ${res.bytesRemoved} bytes of strippable metadata.`
          : (hasMeta ? `Contains ${res.bytesRemoved} bytes of strippable EXIF/camera metadata (${cam}), with no GPS tag.` : "No EXIF, GPS, XMP, or comment metadata segments detected — safe to share."),
      }];
      const busNodes = [];
      const rightNodes = [];
      const edges = [];
      if (hasGps) {
        busNodes.push({ id: "bus-gps", title: "Embedded GPS Coordinates", tone: "crimson", count: 1 });
        rightNodes.push({ id: "dest-gps", title: "Location Exposure", subtitle: `Lat/Lon ${gpsStr} visible in file`, tone: "crimson", kind: "broker", count: 1 });
        edges.push({ id: "e-art-gps", from: "art-photo", to: "bus-gps", tone: "crimson", state: "active" });
        edges.push({ id: "e-gps-dest", from: "bus-gps", to: "dest-gps", tone: "crimson", state: "active" });
      }
      if (hasMeta) {
        busNodes.push({ id: "bus-exif", title: `EXIF / Camera Metadata (${res.bytesRemoved} B)`, tone: "amber", count: 1 });
        rightNodes.push({ id: "dest-exif", title: "Device Fingerprint", subtitle: cam, tone: "amber", kind: "telemetry", count: 1 });
        edges.push({ id: "e-art-exif", from: "art-photo", to: "bus-exif", tone: "amber", state: "active" });
        edges.push({ id: "e-exif-dest", from: "bus-exif", to: "dest-exif", tone: "amber", state: "active" });
      }
      if (!hasGps && !hasMeta) {
        busNodes.push({ id: "bus-clean", title: "Zero Hidden Metadata", tone: "emerald", count: 1 });
        rightNodes.push({ id: "dest-clean", title: "Share-Safe Photo", subtitle: "No GPS or EXIF tags embedded", tone: "emerald", kind: "vault", count: 1 });
        edges.push({ id: "e-art-clean", from: "art-photo", to: "bus-clean", tone: "emerald", state: "clean" });
        edges.push({ id: "e-clean-dest", from: "bus-clean", to: "dest-clean", tone: "emerald", state: "clean" });
      }
      return {
        schema: "superphreak.signal_graph/v2",
        mode: "artifact",
        is_sample: false,
        device: { label: filename, serial: "browser-local", os: "artifact" },
        vitals: { artifact_kind: "photo", tracker_apps_scanned: 1, tracker_apps_total: 1 },
        scorecard: { device_headline: filename, is_sample: false, tracker_apps_found: hasGps || hasMeta ? 1 : 0, unique_sdks: 0, bloat_found: 0, bloat_removed: 0 },
        nodes: { left: leftNodes, bus: busNodes, right: rightNodes },
        edges,
        sensors: { apps: [], sensors: [] },
        core_vault: {},
        media: {},
        texts: {},
        missions: [],
        stats: { tx_count: 0 },
        raw_evidence: {
          normalized_result: {
            is_jpeg: true,
            has_gps: hasGps,
            has_exif: res.hasExif,
            has_xmp: res.hasXmp,
            has_iptc: res.hasIptc,
            has_comments: res.hasComments,
            strippable_bytes: res.bytesRemoved,
            camera_make: res.cameraMake,
            camera_model: res.cameraModel,
            gps_lat: res.gpsLat,
            gps_lon: res.gpsLon,
          },
        },
      };
    }

    function jsonResp(obj, status = 200) {
      return Promise.resolve(new Response(JSON.stringify(obj), {
        status,
        headers: { "Content-Type": "application/json" },
      }));
    }

    // Quiet local EventSource stub so static GitHub Pages throws 0 console/network errors
    class DemoEventSource {
      constructor() { this.readyState = 1; }
      addEventListener() {}
      close() {}
    }
    window.EventSource = DemoEventSource;

    window.fetch = async (input, init = {}) => {
      const url = typeof input === "string" ? input : (input && input.url) || "";
      if (!url.startsWith("/api/")) return origFetch(input, init);
      let body = {};
      if (init && typeof init.body === "string") {
        try { body = JSON.parse(init.body); } catch (_e) {}
      }
      if (url === "/api/signal-graph") return jsonResp(DEMO.signal_graph);
      if (url === "/api/overview") return jsonResp(DEMO.overview);
      if (url === "/api/action/photo-scrub-upload") {
        const raw = b64ToBytes(String(body.content_b64 || ""));
        const res = scrubJpegLocal(raw);
        if (!res.ok) return jsonResp({ ok: false, error: { message: res.error } }, 400);
        const recheck = scrubJpegLocal(res.cleanBytes);
        const verifiedClean = Boolean(recheck.ok && !recheck.hasExif && !recheck.hasGps && !recheck.hasXmp && !recheck.hasIptc && !recheck.hasComments);
        const rawName = String(body.filename || "photo.jpg").replace(/[^A-Za-z0-9._ -]/g, "_");
        const stem = rawName.includes(".") ? rawName.slice(0, rawName.lastIndexOf(".")) : rawName;
        return jsonResp({
          ok: true,
          filename: `${stem}_noexif.jpg`,
          cleaned_b64: bytesToB64(res.cleanBytes),
          summary: {
            bytes_removed: res.bytesRemoved,
            gps_removed: res.hasGps,
            exif_removed: res.hasExif,
            verified_clean: verifiedClean,
            removed_segments: res.removedSegments,
            lossless_pixels_preserved: true,
          },
        });
      }
      if (url === "/api/audit-artifact-upload" && body.kind === "photo") {
        const raw = b64ToBytes(String(body.content_b64 || ""));
        const res = scrubJpegLocal(raw);
        if (!res.ok) return jsonResp({ ok: false, error: { message: res.error } }, 400);
        const fname = String(body.filename || "photo.jpg");
        return jsonResp({ ok: true, graph: buildPhotoArtifactGraph(fname, res) });
      }
      return jsonResp({
        ok: false,
        error: { message: "Interactive Playground runs in static demo mode — run `uvx superphreak deck` locally to connect a real Android or iPhone." },
      }, 400);
    };

    window.addEventListener("DOMContentLoaded", () => {
      const sp = document.getElementById("scanPhoneBtn");
      if (sp) sp.textContent = "Run Locally (uvx)";
    });
  })();
  </script>
"""


def main() -> int:
    ui_html = (ROOT / "src" / "superphreak" / "deck" / "ui.html").read_text(encoding="utf-8")
    payload_json = json.dumps(_build_demo_payload(), ensure_ascii=False).replace("</", "<\\/")
    shim = _DEMO_SHIM_JS.replace("__SUPERPHREAK_DEMO_JSON__", payload_json)

    og_tags = (
        '  <meta name="description" content="Local-only X-Ray & reversible control deck for Android (zero root), stock iOS, and jailbroken iOS. 72-tool MCP server + CLI + Live Signal Desk." />\n'
        '  <meta property="og:title" content="SuperPhreak — Interactive Phone X-Ray Playground" />\n'
        '  <meta property="og:description" content="See which apps phone ad brokers, strip safe OEM bloat with a boot-locked Core Vault, scrub JPEG GPS locally, and restore anything anytime." />\n'
        '  <meta property="og:image" content="https://stunspot.github.io/superphreak/media/social-preview-1280x640.png" />\n'
        '  <meta property="og:type" content="website" />\n'
        '  <meta name="twitter:card" content="summary_large_image" />\n'
        '  <meta name="twitter:title" content="SuperPhreak — Own the phone you paid $1,000 for." />\n'
        '  <meta name="twitter:image" content="https://stunspot.github.io/superphreak/media/social-preview-1280x640.png" />\n'
    )
    out_html = ui_html.replace(
        "<title>SuperPhreak Control Deck — Signal Desk</title>\n",
        "<title>SuperPhreak — Interactive Phone X-Ray Playground</title>\n" + og_tags,
        1,
    )
    anchor = "  <script>\n  (() => {\n    const SVG_NS"
    assert anchor in out_html, "Could not locate main script anchor in ui.html"
    out_html = out_html.replace(anchor, shim + "\n" + anchor, 1)

    dest = ROOT / "docs" / "index.html"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(out_html.replace("\r\n", "\n").encode("utf-8"))
    print(f"[OK] Built static Interactive Playground: {dest} ({dest.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
