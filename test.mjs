import assert from 'node:assert/strict';
import { auditMsgBuffer } from './cli.mjs';

function buildMinimalMsg(entryNames) {
  // Header (512B) + Sector 0 (FAT, 512B) + Sector 1 (Directory, 512B) = 1536 bytes
  const buf = Buffer.alloc(1536, 0);
  // OLE2 signature
  Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]).copy(buf, 0);
  buf.writeUInt16LE(0x003e, 24); // minor version
  buf.writeUInt16LE(0x0003, 26); // major version 3 (512-byte sectors)
  buf.writeUInt16LE(0xfffe, 28); // little-endian
  buf.writeUInt16LE(9, 30);      // sectorShift = 9 (512 bytes)
  buf.writeUInt32LE(1, 48);      // first directory sector = 1
  // DIFAT[0] = sector 0; rest FREESECT
  buf.writeUInt32LE(0, 76);
  for (let i = 1; i < 109; i++) buf.writeUInt32LE(0xffffffff, 76 + i * 4);

  // Sector 0 = FAT (offset 512): sector 0 = FATSECT (0xFFFFFFFD), sector 1 = ENDOFCHAIN (0xFFFFFFFE)
  const fatOff = 512;
  buf.writeUInt32LE(0xfffffffd, fatOff + 0);
  buf.writeUInt32LE(0xfffffffe, fatOff + 4);
  for (let i = 2; i < 128; i++) buf.writeUInt32LE(0xffffffff, fatOff + i * 4);

  // Sector 1 = Directory (offset 1024): up to 4 128-byte entries
  const dirOff = 1024;
  entryNames.slice(0, 4).forEach((name, idx) => {
    const off = dirOff + idx * 128;
    const encoded = Buffer.from(name + '\0', 'utf16le');
    encoded.copy(buf, off);
    buf.writeUInt16LE(encoded.length, off + 64);
    buf.writeUInt8(idx === 0 ? 5 : 2, off + 66); // root or stream
    buf.writeUInt32LE(64, off + 120);
  });
  return buf;
}

// Test 1: Valid OLE2 MSG with HTML body, headers, and attachment storage
const msg = buildMinimalMsg([
  'Root Entry',
  '__substg1.0_0037001F',
  '__substg1.0_10130102',
  '__attach_version1.0_#00000000',
]);
const rep = auditMsgBuffer(msg);
assert.equal(rep.valid, true);
assert.equal(rep.oleVersion, '3.62');
assert.equal(rep.attachmentCount, 1);
assert.equal(rep.propertiesDetected.subject, true);
assert.equal(rep.propertiesDetected.htmlBody, true);
assert.ok(rep.findings.some((f) => f.includes('HTML body stream')));
assert.ok(rep.findings.some((f) => f.includes('1 attachment storage')));

// Test 2: Invalid magic rejected cleanly
const bad = auditMsgBuffer(Buffer.from('Not an Outlook MSG file at all'));
assert.equal(bad.valid, false);

// Test 3: Circular FAT loop protection
const loopMsg = buildMinimalMsg(['Root Entry', '__substg1.0_10090102']);
loopMsg.writeUInt32LE(1, 512 + 4); // sector 1 points back to sector 1
const loopRep = auditMsgBuffer(loopMsg);
assert.equal(loopRep.valid, true);
assert.ok(loopRep.findings.some((f) => f.includes('Circular FAT')));

console.log('ALL 3 TESTS PASSED');
