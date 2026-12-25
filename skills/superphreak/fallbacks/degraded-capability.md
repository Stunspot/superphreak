# Degraded Capability Fallback

When USB bridges (`adb` or `pymobiledevice3`) are missing, unauthorized, or no phone is plugged in:

1. **State the exact gap plainly** from `doctor`—never pretend to have read live packages, settings, or battery health.
2. **Pivot immediately to Tier-0 offline superpowers** (zero extra drivers required):
   - Analyze an exported iOS `App_Privacy_Report_*.ndjson` (`audit_ios_privacy_report`).
   - Generate an inspectable iOS `.mobileconfig` Encrypted DNS profile (`generate_ios_dns_profile`) the user can AirDrop straight to their iPhone.
   - Audit a local `.apk`, `.pcap`/`.pcapng`, `.ips`, `.mobileconfig`, or local iOS backup folder.
   - Dry-run a declarative manifest through Brick Guard (`plan_remediation`) and export a TOML manifest (`superphreak presets --export`) ready for when the cable is connected.
3. **Deliver exact manual steps** from each recipe's `manual_steps` so the user gets immediate value even from a chat-only host.
