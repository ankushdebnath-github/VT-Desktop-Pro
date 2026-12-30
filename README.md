# VT Desktop Pro 2.0

A Windows desktop app that checks files, links, hashes, IP addresses and domains with VirusTotal.

## Start

1. Install Python 3.9 or newer. Nothing else is needed (no `pip install`).
2. Double-click `VT Desktop Pro.pyw`, or run `py virus_total.py`.
3. Paste your VirusTotal API key in Settings. Tick "Remember it on this PC" to avoid typing it every time.

Keep the three program files together: `VT Desktop Pro.pyw`, `virus_total.py`, `vt_core.py`.

## What it does

- **Analyze** one file, link, hash, IP address or domain. `hxxp://bad[.]com` is understood too.
- **Bulk check**: paste a list, a whole mail or a log, or add files or a folder. The app picks out the links,
  hashes, public IPs and domains, checks them within the limit of the key, and exports a CSV.
- **Detections**: every engine, with search, sorting and "only engines that flagged it".
- **Related**: domains, IPs and files connected to the item. Double-click one to check it.
- **History**: opens old results again without using a lookup.
- **Re-scan now**: asks VirusTotal for a fresh scan and waits for the result.
- **Export**: PDF report, CSV, JSON, or a text summary to paste in a mail or ticket.

## Privacy

- For a file, only its SHA256 fingerprint is sent. The file itself is uploaded only after you say Yes.
- Files uploaded to VirusTotal can be downloaded by its other customers. Never upload company documents.
  Settings has "Never send anything new" to switch uploads off completely.
- Private addresses such as 192.168.x.x are never sent.
- Files are only read, never opened or run.
- The API key is encrypted by Windows for your user account. Settings, history and saved results are in the
  folder `.vt-desktop-pro` inside your user folder, not next to the program.

## Result levels

| Level | Engines that call it malicious |
|---|---|
| NOT SCANNED | no engine has given a result |
| NO DETECTIONS | 0, and none suspicious |
| SUSPICIOUS | 1 to 4, or only "suspicious" marks |
| MALICIOUS | 5 to 14 |
| CRITICAL | 15 or more |

"NO DETECTIONS" is not a guarantee that something is safe.

## Limits

A free VirusTotal key allows 4 lookups a minute and 500 a day, and VirusTotal's terms do not allow the free key in
business workflows. Company use needs a paid key; put its limits in Settings.
