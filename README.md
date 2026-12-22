# msg-outlook-pdf-audit

Zero-dependency Node.js CLI to inspect Microsoft Outlook `.msg` (OLE2 / Compound File Binary Format) files locally for legal e-discovery, HR records, compliance audits, and PDF exhibit preparation.

Need an interactive browser tool that converts Outlook `.msg` files into clean, selectable vector PDF exhibits (with sender/recipient headers, timestamp preservation, attachment inventory, and remote tracking-pixel blocking) entirely in browser RAM with zero uploads? Visit [https://www.pdffields.com/msg-to-pdf](https://www.pdffields.com/msg-to-pdf).

## What it checks locally

- **OLE2 / CFBF Container Validation**:
  - Verifies the 8-byte Compound File Binary magic (`D0 CF 11 E0 A1 B1 1A E1`), major version (`v3` 512-byte sectors or `v4` 4096-byte sectors), and byte order (`FE FF`)
  - Walks the FAT (File Allocation Table) chain with cycle and bounds guards to read the CFBF Directory Stream
- **MAPI Stream & E-Discovery Audit**:
  - Extracts directory entry names (UTF-16LE) and classifies MAPI properties:
    - Subject (`0x0037`), Sender Name (`0x0C1A`), Sender Email (`0x0C1F`), Display To/CC (`0x0E04` / `0x0E03`), Transport Headers (`0x007D`), Plain Text Body (`0x1000`), Compressed RTF Body (`0x1009`), HTML Body (`0x1013`)
  - Counts attachment storages (`__attach_version1.0_#...`) and recipient storages (`__recip_version1.0_#...`)
  - Flags potential privacy/e-discovery risks before converting to PDF:
    - HTML body present (external tracking pixels should be blocked before PDF rendering)
    - Compressed RTF body present (requires RTF-to-text/HTML extraction if plain body is missing)
    - Embedded attachments that must be inventoried on the exhibit cover sheet

## Usage

Run locally with Node.js 18+ (zero external dependencies):

```bash
node msg-outlook-pdf-audit/cli.mjs path/to/email.msg
node msg-outlook-pdf-audit/cli.mjs path/to/email.msg --json
```

## Browser Outlook MSG to PDF Converter

Convert confidential Outlook `.msg` emails into clean, court-ready vector PDF exhibits directly in browser RAM with zero cloud uploads:

[https://www.pdffields.com/msg-to-pdf](https://www.pdffields.com/msg-to-pdf)

## License

MIT
