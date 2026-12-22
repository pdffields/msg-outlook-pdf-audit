#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';

const OLE2_MAGIC = Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
const ENDOFCHAIN = 0xfffffffe;
const FREESECT = 0xffffffff;

function readSector(buf, sectorId, sectorSize) {
  const offset = (sectorId + 1) * sectorSize;
  if (offset < 0 || offset + sectorSize > buf.length) return null;
  return buf.subarray(offset, offset + sectorSize);
}

export function auditMsgBuffer(buf) {
  const findings = [];
  if (buf.length < 512) {
    return { valid: false, format: 'msg-cfbf', findings: ['File smaller than 512-byte OLE2/CFBF header'] };
  }
  if (!buf.subarray(0, 8).equals(OLE2_MAGIC)) {
    return { valid: false, format: 'msg-cfbf', findings: ['Missing OLE2/CFBF signature (D0 CF 11 E0 A1 B1 1A E1)'] };
  }
  const minorVer = buf.readUInt16LE(24);
  const majorVer = buf.readUInt16LE(26);
  const byteOrder = buf.readUInt16LE(28);
  const sectorShift = buf.readUInt16LE(30);
  if (byteOrder !== 0xfffe || (sectorShift !== 9 && sectorShift !== 12)) {
    return {
      valid: false,
      format: 'msg-cfbf',
      findings: [`Invalid CFBF header byteOrder=0x${byteOrder.toString(16)} sectorShift=${sectorShift}`],
    };
  }
  const sectorSize = 1 << sectorShift;
  const firstDirSector = buf.readUInt32LE(48);

  // Build FAT from DIFAT entries in header (up to 109 FAT sector pointers at offset 76)
  const fat = [];
  for (let i = 0; i < 109; i++) {
    const fatSecId = buf.readUInt32LE(76 + i * 4);
    if (fatSecId === FREESECT || fatSecId === ENDOFCHAIN) continue;
    const sec = readSector(buf, fatSecId, sectorSize);
    if (!sec) break;
    for (let j = 0; j < sectorSize; j += 4) {
      fat.push(sec.readUInt32LE(j));
    }
  }

  // Walk directory sector chain with cycle protection
  const entries = [];
  const seenSectors = new Set();
  let curSec = firstDirSector;
  const MAX_DIR_SECTORS = 512;

  while (curSec !== ENDOFCHAIN && curSec !== FREESECT && seenSectors.size < MAX_DIR_SECTORS) {
    if (seenSectors.has(curSec)) {
      findings.push(`Circular FAT directory chain detected at sector ${curSec}`);
      break;
    }
    seenSectors.add(curSec);
    const sec = readSector(buf, curSec, sectorSize);
    if (!sec) {
      findings.push(`Truncated directory sector ${curSec}`);
      break;
    }
    for (let off = 0; off + 128 <= sectorSize; off += 128) {
      const nameLen = sec.readUInt16LE(off + 64);
      const objType = sec.readUInt8(off + 66);
      if (objType === 0 || nameLen < 2 || nameLen > 64) continue;
      const rawName = sec.subarray(off, off + nameLen - 2).toString('utf16le');
      const streamSize = sec.readUInt32LE(off + 120);
      entries.push({ name: rawName, objType, streamSize });
    }
    curSec = curSec < fat.length ? fat[curSec] : ENDOFCHAIN;
  }

  const names = new Set(entries.map((e) => e.name.toLowerCase()));
  const attachmentStorages = entries.filter((e) => e.name.toLowerCase().startsWith('__attach_version1.0_#'));
  const recipientStorages = entries.filter((e) => e.name.toLowerCase().startsWith('__recip_version1.0_#'));

  const hasProp = (hexPrefix) => [...names].some((n) => n.startsWith(`__substg1.0_${hexPrefix}`));
  const props = {
    subject: hasProp('0037'),
    senderName: hasProp('0c1a'),
    senderEmail: hasProp('0c1f'),
    displayTo: hasProp('0e04'),
    transportHeaders: hasProp('007d'),
    plainBody: hasProp('1000'),
    rtfBody: hasProp('1009'),
    htmlBody: hasProp('1013'),
  };

  if (props.htmlBody) {
    findings.push('HTML body stream (0x1013) present: strip remote tracking pixels before PDF rendering');
  }
  if (props.rtfBody && !props.plainBody) {
    findings.push('Compressed RTF body (0x1009) without plain text body (0x1000): requires RTF decoding for PDF text');
  }
  if (attachmentStorages.length > 0) {
    findings.push(`${attachmentStorages.length} attachment storage(s) detected: inventory attachment filenames on PDF exhibit`);
  }
  if (props.transportHeaders) {
    findings.push('SMTP transport headers (0x007d) present: check internal IP/routing disclosure policy before sharing');
  }

  return {
    valid: true,
    format: 'msg-cfbf',
    oleVersion: `${majorVer}.${minorVer}`,
    sectorSize,
    bytes: buf.length,
    directoryEntryCount: entries.length,
    attachmentCount: attachmentStorages.length,
    recipientCount: recipientStorages.length,
    propertiesDetected: props,
    findings,
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);
if (isMain) {
  const args = process.argv.slice(2);
  const jsonMode = args.includes('--json');
  const fileArg = args.find((a) => !a.startsWith('-'));
  if (!fileArg) {
    console.error('Usage: node cli.mjs <email.msg> [--json]');
    console.error('Local browser MSG to PDF converter (0 KB uploaded): https://www.pdffields.com/msg-to-pdf');
    process.exit(2);
  }
  const buf = fs.readFileSync(fileArg);
  const report = auditMsgBuffer(buf);
  if (jsonMode) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`File: ${fileArg}`);
    console.log(`Format: ${report.format} | Valid: ${report.valid}`);
    if (report.valid) {
      console.log(`OLE2 Version: ${report.oleVersion} | Sector Size: ${report.sectorSize} B | Entries: ${report.directoryEntryCount}`);
      console.log(`Recipients: ${report.recipientCount} | Attachments: ${report.attachmentCount}`);
      const present = Object.entries(report.propertiesDetected).filter(([, v]) => v).map(([k]) => k);
      console.log(`MAPI Properties: ${present.join(', ') || 'none'}`);
    }
    if (report.findings.length === 0) {
      console.log('Findings: None');
    } else {
      console.log('Findings:');
      for (const f of report.findings) console.log(`  - ${f}`);
    }
    console.log('Local browser converter: https://www.pdffields.com/msg-to-pdf');
  }
  process.exit(report.valid ? 0 : 1);
}
