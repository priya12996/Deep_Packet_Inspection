'use strict';
/* Run: node --test tests/   (no dependencies) */
const test = require('node:test');
const assert = require('node:assert');
const { parsePcap, isPcapng } = require('../app.js');

/* --- packet builders: Ethernet / IPv4 / UDP DNS query for example.com --- */
function dnsPacket() {
  const qname = [7, ...Buffer.from('example'), 3, ...Buffer.from('com'), 0];
  const dns = Buffer.from([0x12,0x34, 0x01,0x00, 0,1, 0,0, 0,0, 0,0, ...qname, 0,1, 0,1]);
  const udp = Buffer.alloc(8 + dns.length);
  udp.writeUInt16BE(53123, 0); udp.writeUInt16BE(53, 2);
  udp.writeUInt16BE(udp.length, 4); dns.copy(udp, 8);
  const ip = Buffer.alloc(20 + udp.length);
  ip[0] = 0x45; ip.writeUInt16BE(ip.length, 2); ip[8] = 64; ip[9] = 17;
  ip.set([192,168,1,10], 12); ip.set([8,8,8,8], 16); udp.copy(ip, 20);
  const eth = Buffer.alloc(14 + ip.length);
  eth.set([0xaa,0xbb,0xcc,0xdd,0xee,0xff], 0); eth.writeUInt16BE(0x0800, 12);
  ip.copy(eth, 14);
  return eth;
}
const pkt = dnsPacket();

function block(type, body, le = true) {
  const pad = (4 - (body.length % 4)) % 4;
  const total = 12 + body.length + pad;
  const b = Buffer.alloc(total);
  const w32 = le ? 'writeUInt32LE' : 'writeUInt32BE';
  b[w32](type >>> 0, 0); b[w32](total, 4); body.copy(b, 8); b[w32](total, total - 4);
  return b;
}
function shb(le = true) {
  const body = Buffer.alloc(16);
  const w32 = le ? 'writeUInt32LE' : 'writeUInt32BE';
  const w16 = le ? 'writeUInt16LE' : 'writeUInt16BE';
  body[w32](0x1a2b3c4d, 0); body[w16](1, 4); body[w16](0, 6);
  body[w32](0xffffffff, 8); body[w32](0xffffffff, 12); // section length unknown
  return block(0x0a0d0d0a, body, le);
}
function idb(linktype = 1, tsresol = null, le = true) {
  const w16 = le ? 'writeUInt16LE' : 'writeUInt16BE';
  const w32 = le ? 'writeUInt32LE' : 'writeUInt32BE';
  let body = Buffer.alloc(8);
  body[w16](linktype, 0); body[w16](0, 2); body[w32](65535, 4);
  if (tsresol !== null) {
    const opt = Buffer.alloc(8);
    opt[w16](9, 0); opt[w16](1, 2); opt[4] = tsresol; // if_tsresol, padded
    body = Buffer.concat([body, opt]);
  }
  return block(0x00000001, body, le);
}
function epb(tsUnits, data = pkt, le = true, iface = 0) {
  const w32 = le ? 'writeUInt32LE' : 'writeUInt32BE';
  const body = Buffer.alloc(20 + data.length);
  body[w32](iface, 0);
  body[w32](Math.floor(tsUnits / 4294967296), 4);
  body[w32](tsUnits >>> 0, 8);
  body[w32](data.length, 12); body[w32](data.length, 16);
  data.copy(body, 20);
  return block(0x00000006, body, le);
}
function spb(data = pkt, le = true) {
  const body = Buffer.alloc(4 + data.length);
  body[le ? 'writeUInt32LE' : 'writeUInt32BE'](data.length, 0);
  data.copy(body, 4);
  return block(0x00000003, body, le);
}
const buf = (...parts) => { const b = Buffer.concat(parts); return b.buffer.slice(b.byteOffset, b.byteOffset + b.length); };

test('pcapng little-endian EPB: DNS domain extracted', () => {
  const data = parsePcap(buf(shb(), idb(), epb(1700000000_000000), epb(1700000001_500000)), 'x.pcapng');
  assert.strictEqual(data.totalPackets, 2);
  assert.strictEqual(data.protocols.UDP, 2);
  assert.deepStrictEqual(data.domains, [{ domain: 'example.com', count: 2 }]);
  assert.ok(Math.abs(data.durationSec - 1.5) < 1e-6);
});

test('pcapng big-endian section parses', () => {
  const data = parsePcap(buf(shb(false), idb(1, null, false), epb(1700000000_000000, pkt, false)), 'be.pcapng');
  assert.strictEqual(data.totalPackets, 1);
  assert.strictEqual(data.domains[0].domain, 'example.com');
});

test('pcapng if_tsresol nanoseconds honoured', () => {
  const data = parsePcap(buf(shb(), idb(1, 9), epb(1700000000_000000000), epb(1700000002_000000000)), 'ns.pcapng');
  assert.ok(Math.abs(data.durationSec - 2) < 1e-6);
});

test('pcapng unknown blocks skipped, SPB counted with warning', () => {
  const unknown = block(0x00000bad, Buffer.from([1,2,3,4,5,6]));
  const data = parsePcap(buf(shb(), idb(), unknown, epb(1700000000_000000), spb()), 'mix.pcapng');
  assert.strictEqual(data.totalPackets, 2);
  assert.ok(data.warnings.some(w => /simple packet/i.test(w)));
});

test('pcapng second section resets interfaces', () => {
  const data = parsePcap(buf(shb(), idb(), epb(1700000000_000000),
                             shb(), idb(), epb(1700000005_000000)), 'two.pcapng');
  assert.strictEqual(data.totalPackets, 2);
});

test('pcapng truncated tail warned, complete packets kept', () => {
  const full = Buffer.concat([shb(), idb(), epb(1700000000_000000), epb(1700000001_000000)]);
  const cut = full.subarray(0, full.length - 10);
  const data = parsePcap(buf(cut), 'cut.pcapng');
  assert.strictEqual(data.totalPackets, 1);
  assert.ok(data.warnings.some(w => /mid-block/i.test(w)));
});

test('pcapng unsupported linktype: clear error, not a crash', () => {
  assert.throws(() => parsePcap(buf(shb(), idb(147), epb(1700000000_000000)), 'u.pcapng'),
    /unsupported link type/i);
});

test('classic pcap still parses (regression)', () => {
  const hdr = Buffer.alloc(24);
  hdr.writeUInt32LE(0xa1b2c3d4, 0); hdr.writeUInt16LE(2, 4); hdr.writeUInt16LE(4, 6);
  hdr.writeUInt32LE(65535, 16); hdr.writeUInt32LE(1, 20);
  const rec = Buffer.alloc(16 + pkt.length);
  rec.writeUInt32LE(1700000000, 0); rec.writeUInt32LE(0, 4);
  rec.writeUInt32LE(pkt.length, 8); rec.writeUInt32LE(pkt.length, 12);
  pkt.copy(rec, 16);
  const data = parsePcap(buf(hdr, rec), 'x.pcap');
  assert.strictEqual(data.totalPackets, 1);
  assert.strictEqual(data.domains[0].domain, 'example.com');
  assert.strictEqual(isPcapng(new Uint8Array(buf(hdr))), false);
});
