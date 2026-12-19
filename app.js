'use strict';
/* Deep Packet Inspection dashboard — in-browser capture parser (no deps).
   Parses classic pcap AND pcapng (Ethernet / raw IP / Linux cooked),
   IPv4/IPv6, TCP/UDP/ICMP, DNS qnames, HTTP Host and TLS SNI (best effort).
   Nothing is uploaded: parsing happens entirely in the browser. */

function ip4(b, o) { return b[o] + '.' + b[o+1] + '.' + b[o+2] + '.' + b[o+3]; }
function ip6(b, o) {
  const p = [];
  for (let i = 0; i < 16; i += 2) p.push(((b[o+i] << 8) | b[o+i+1]).toString(16));
  return p.join(':').replace(/(:0)+:/, '::');
}
function dnsName(b, o, end) {
  const labels = []; let jumped = false, guard = 0;
  while (o < end && guard++ < 40) {
    const len = b[o];
    if (len === 0) { o++; break; }
    if ((len & 0xc0) === 0xc0) {
      if (o + 1 >= end) break;
      const ptr = ((len & 0x3f) << 8) | b[o+1];
      if (!jumped) { /* continue from pointer for name only */ }
      o = ptr; jumped = true; continue;
    }
    if (o + 1 + len > end) break;
    labels.push(String.fromCharCode.apply(null, Array.from(b.slice(o+1, o+1+len))));
    o += 1 + len;
  }
  return labels.join('.');
}
function tlsSni(b, o, end) {
  try {
    if (end - o < 5 || b[o] !== 0x16) return null;           // handshake record
    let p = o + 5;
    if (p >= end || b[p] !== 0x01) return null;              // ClientHello
    p += 4 + 2 + 32;                                          // hs hdr, version, random
    if (p >= end) return null;
    p += 1 + b[p];                                            // session id
    if (p + 2 > end) return null;
    p += 2 + ((b[p] << 8) | b[p+1]);                          // cipher suites
    if (p >= end) return null;
    p += 1 + b[p];                                            // compression
    if (p + 2 > end) return null;
    const extEnd = Math.min(end, p + 2 + ((b[p] << 8) | b[p+1]));
    p += 2;
    while (p + 4 <= extEnd) {
      const type = (b[p] << 8) | b[p+1], len = (b[p+2] << 8) | b[p+3];
      if (type === 0 && p + 4 + len <= end) {                 // server_name
        let q = p + 4 + 2;                                    // list len
        if (q + 3 <= end && b[q] === 0) {
          const nlen = (b[q+1] << 8) | b[q+2];
          if (q + 3 + nlen <= end)
            return String.fromCharCode.apply(null, Array.from(b.slice(q+3, q+3+nlen)));
        }
      }
      p += 4 + len;
    }
  } catch (e) { /* best effort */ }
  return null;
}
function httpHost(b, o, end) {
  const txt = String.fromCharCode.apply(null, Array.from(b.slice(o, Math.min(end, o + 2048))));
  if (!/^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) /.test(txt)) return null;
  const m = txt.match(/\r\nHost:\s*([^\r\n]+)/i);
  return m ? m[1].trim() : '';
}

const MAX_PCAP_BYTES = 25 * 1024 * 1024;   // in-browser guard: 25 MB
const MAX_PACKETS = 200000;
const CHUNK_PACKETS = 4000;                 // async parse: yield to UI this often

function parsePcapHeader(buffer) {
  const b = new Uint8Array(buffer);
  if (b.length > MAX_PCAP_BYTES)
    throw new Error('File is ' + (b.length / 1048576).toFixed(1) +
      ' MB — larger than the 25 MB in-browser limit. Trim it first, e.g. ' +
      'editcap -c 50000 in.pcap out.pcap, then drop the smaller file.');
  if (b.length < 24) throw new Error('File too small to be a pcap (needs at least the 24-byte global header).');
  const magic = (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3];
  let le, nano;
  if (magic === 0xa1b2c3d4) { le = false; nano = false; }
  else if ((magic >>> 0) === 0xd4c3b2a1) { le = true; nano = false; }
  else if (magic === 0xa1b23c4d) { le = false; nano = true; }
  else if ((magic >>> 0) === 0x4d3cb2a1) { le = true; nano = true; }
  else throw new Error('Not a pcap or pcapng file (bad magic bytes). Check the file is really a capture, not a renamed text/zip file.');
  const u16 = o => le ? (b[o] | (b[o+1] << 8)) : ((b[o] << 8) | b[o+1]);
  const u32 = o => le ? (b[o] | (b[o+1]<<8) | (b[o+2]<<16) | (b[o+3]<<24)) >>> 0
                      : ((b[o]<<24) | (b[o+1]<<16) | (b[o+2]<<8) | b[o+3]) >>> 0;
  const warnings = [];
  if (u16(4) !== 2) warnings.push('Unusual pcap version ' + u16(4) + '.' + u16(6) + ' (expected 2.4) — parsed anyway.');
  const snaplen = u32(16), linktype = u32(20);
  if (![1, 12, 101, 113].includes(linktype))
    throw new Error('Unsupported link type ' + linktype + ' (supported: Ethernet=1, raw IP=12/101, Linux cooked=113). Re-export with Ethernet encapsulation if possible.');
  return { b, nano, u32, snaplen, linktype, warnings };
}

/* Incremental analyzer: packets are fed one by one as zero-copy views into
   the file buffer, so a 200k-packet capture no longer allocates a copy of
   every packet plus a packets array before analysis even starts. */
function createAnalyzer(linktype, sourceName) {
  const protocols = {}, apps = {}, talkers = {}, domains = {}, flowMap = {}, timelineMap = {};
  let totalBytes = 0, count = 0, t0 = null, lastTs = 0, malformed = 0;
  return {
    get count() { return count; },
    add(ts, d, packetLinktype) {
      const lt = packetLinktype === undefined ? linktype : packetLinktype;
      if (t0 === null) t0 = ts;
      lastTs = ts; count++; totalBytes += d.length;
      const bucket = Math.max(0, Math.floor(ts - t0));
      const tb = timelineMap[bucket] || (timelineMap[bucket] = { t: bucket, packets: 0, bytes: 0 });
      tb.packets++; tb.bytes += d.length;

      let o = 0, ethertype = null;
      if (lt === 1) {                                     // Ethernet (+ up to 2 VLAN tags)
        if (d.length < 14) { malformed++; return; }
        ethertype = (d[12] << 8) | d[13]; o = 14;
        for (let tag = 0; tag < 2 && (ethertype === 0x8100 || ethertype === 0x88a8); tag++) {
          if (d.length < o + 4) { malformed++; return; }
          ethertype = (d[o+2] << 8) | d[o+3]; o += 4;
        }
      } else if (lt === 113) {                            // Linux cooked
        if (d.length < 16) { malformed++; return; }
        ethertype = (d[14] << 8) | d[15]; o = 16;
      } else { ethertype = d.length && (d[0] >> 4) === 6 ? 0x86dd : 0x0800; }

      let src = '?', dst = '?', protoNum = -1, payloadOff = -1, ipEnd = d.length;
      if (ethertype === 0x0800 && d.length >= o + 20 && (d[o] >> 4) === 4) {   // IPv4
        const ihl = (d[o] & 0x0f) * 4;
        if (ihl < 20 || o + ihl > d.length) { malformed++; return; }
        protoNum = d[o + 9]; src = ip4(d, o + 12); dst = ip4(d, o + 16);
        const ipLen = (d[o+2] << 8) | d[o+3];
        ipEnd = ipLen >= ihl ? Math.min(d.length, o + ipLen) : d.length;
        payloadOff = o + ihl;
      } else if (ethertype === 0x86dd && d.length >= o + 40 && (d[o] >> 4) === 6) {  // IPv6
        protoNum = d[o + 6]; src = ip6(d, o + 8); dst = ip6(d, o + 24);
        const payLen = (d[o+4] << 8) | d[o+5];
        ipEnd = payLen ? Math.min(d.length, o + 40 + payLen) : d.length;
        payloadOff = o + 40;
      } else {
        protocols['Non-IP'] = (protocols['Non-IP'] || 0) + 1;
        apps['Other'] = (apps['Other'] || 0) + 1;
        return;
      }
      const proto = protoNum === 6 ? 'TCP' : protoNum === 17 ? 'UDP' : protoNum === 1 || protoNum === 58 ? 'ICMP' : 'IP-' + protoNum;
      protocols[proto] = (protocols[proto] || 0) + 1;
      talkers[src] = (talkers[src] || 0) + d.length;
      talkers[dst] = (talkers[dst] || 0) + d.length;

      let sport = 0, dport = 0, appOff = -1;
      if (proto === 'TCP' && payloadOff + 20 <= ipEnd) {
        sport = (d[payloadOff] << 8) | d[payloadOff+1];
        dport = (d[payloadOff+2] << 8) | d[payloadOff+3];
        const tcpHdr = (d[payloadOff+12] >> 4) * 4;
        if (tcpHdr >= 20 && payloadOff + tcpHdr <= ipEnd) appOff = payloadOff + tcpHdr;
      } else if (proto === 'UDP' && payloadOff + 8 <= ipEnd) {
        sport = (d[payloadOff] << 8) | d[payloadOff+1];
        dport = (d[payloadOff+2] << 8) | d[payloadOff+3];
        appOff = payloadOff + 8;
      }

      let app = proto === 'ICMP' ? 'ICMP' : 'Other', domain = '';
      if (appOff >= 0 && appOff < ipEnd) {
        if (sport === 53 || dport === 53) {
          app = 'DNS';
          if (appOff + 12 <= ipEnd) domain = dnsName(d, appOff + 12, ipEnd);
        } else if (sport === 443 || dport === 443) {
          app = 'TLS'; domain = tlsSni(d, appOff, ipEnd) || '';
        } else if (sport === 80 || dport === 80) {
          app = 'HTTP'; domain = httpHost(d, appOff, ipEnd) || '';
        } else {
          const sni = tlsSni(d, appOff, ipEnd);
          if (sni) { app = 'TLS'; domain = sni; }
        }
      } else if (sport === 443 || dport === 443) app = 'TLS';
      else if (sport === 80 || dport === 80) app = 'HTTP';
      else if (sport === 53 || dport === 53) app = 'DNS';
      apps[app] = (apps[app] || 0) + 1;
      if (domain) domains[domain] = (domains[domain] || 0) + 1;

      const a = src + ':' + sport, c = dst + ':' + dport;
      const key = proto + '|' + (a < c ? a + '|' + c : c + '|' + a);   // no sort/array alloc per packet
      const rel = Math.max(0, ts - t0);
      const f = flowMap[key] || (flowMap[key] = {
        protocol: proto, app, domain: '', src, sport, dst, dport,
        packets: 0, bytes: 0, first: rel, last: rel });
      f.packets++; f.bytes += d.length; f.last = rel;
      if (domain && !f.domain) f.domain = domain;
      if (app !== 'Other' && f.app === 'Other') f.app = app;
    },
    finish(warnings) {
      const w = (warnings || []).slice();
      if (malformed) w.push(malformed.toLocaleString() + ' malformed/truncated packet(s) skipped.');
      return {
        source: sourceName, totalPackets: count, totalBytes,
        durationSec: Math.max(0, lastTs - (t0 || 0)),
        protocols, apps,
        timeline: Object.values(timelineMap).sort((x, y) => x.t - y.t),
        flows: Object.values(flowMap).sort((x, y) => y.bytes - x.bytes),
        topTalkers: Object.entries(talkers).map(([ip, bytes]) => ({ ip, bytes }))
          .sort((x, y) => y.bytes - x.bytes).slice(0, 10),
        domains: Object.entries(domains).map(([domain, n]) => ({ domain, count: n }))
          .sort((x, y) => y.count - x.count),
        warnings: w,
      };
    },
  };
}

/* Shared record loop. Returns a stepper so the async variant can yield to
   the browser between chunks (page stays responsive, progress can paint)
   while the sync variant (tests / small files) just runs it to the end. */
function pcapStepper(buffer, sourceName) {
  const h = parsePcapHeader(buffer);
  const az = createAnalyzer(h.linktype, sourceName || 'uploaded.pcap');
  let off = 24, truncated = 0, overSnaplen = 0, done = false;
  return {
    get fraction() { return h.b.length ? Math.min(1, off / h.b.length) : 1; },
    get packets() { return az.count; },
    step(maxPackets) {
      let n = 0;
      while (!done && n < maxPackets) {
        if (off + 16 > h.b.length) {
          if (off < h.b.length) truncated++;   // dangling partial record header
          done = true; break;
        }
        const sec = h.u32(off), frac = h.u32(off + 4);
        const caplen = h.u32(off + 8), wirelen = h.u32(off + 12);
        off += 16;
        if (caplen > 16 * 1024 * 1024)
          throw new Error('Corrupt pcap: packet #' + (az.count + 1) + ' claims ' + caplen.toLocaleString() + ' captured bytes.');
        if (caplen > h.b.length - off) { truncated++; done = true; break; }  // keep everything before it
        if (az.count >= MAX_PACKETS)
          throw new Error('More than ' + MAX_PACKETS.toLocaleString() +
            ' packets — too many for in-browser analysis. Trim the capture first (editcap -c 50000).');
        if (h.snaplen && caplen > h.snaplen) overSnaplen++;
        if (wirelen && caplen > wirelen) truncated++;
        az.add(sec + frac / (h.nano ? 1e9 : 1e6), h.b.subarray(off, off + caplen));  // zero-copy view
        off += caplen; n++;
      }
      return done;
    },
    finish() {
      if (!az.count) throw new Error('No complete packets found in file' +
        (truncated ? ' (the only packet record is truncated).' : '.'));
      const w = h.warnings.slice();
      if (truncated) w.push('File ends mid-packet: the incomplete tail was ignored, everything before it was analysed.');
      if (overSnaplen) w.push(overSnaplen.toLocaleString() + ' packet(s) exceed the header snaplen — capture metadata may be inconsistent.');
      return az.finish(w);
    },
  };
}


/* ---------- pcapng (Wireshark's default format) ----------
   Block layout: type u32, total length u32, body, total length u32 again;
   every block is 32-bit aligned. Endianness is per-section, declared by the
   byte-order magic in each Section Header Block. Supported blocks:
   SHB (new section), IDB (interface: linktype + if_tsresol option),
   EPB (enhanced packet), SPB (simple packet, no timestamp) and the
   obsolete PB. Unknown blocks (name resolution, stats, custom…) are
   skipped by length, exactly as the spec intends. */
const PCAPNG_SHB = 0x0a0d0d0a;
function isPcapng(b) {
  return b.length >= 4 && b[0] === 0x0a && b[1] === 0x0d && b[2] === 0x0d && b[3] === 0x0a;
}
function pcapngStepper(buffer, sourceName) {
  const b = new Uint8Array(buffer);
  if (b.length > MAX_PCAP_BYTES)
    throw new Error('File is ' + (b.length / 1048576).toFixed(1) +
      ' MB — larger than the 25 MB in-browser limit. Trim it first, e.g. ' +
      'editcap -c 50000 in.pcapng out.pcapng, then drop the smaller file.');
  if (b.length < 28) throw new Error('File too small to be a pcapng (needs at least a section header block).');
  const az = createAnalyzer(1, sourceName || 'uploaded.pcapng');
  const warnings = [];
  let off = 0, done = false, truncated = 0, le = true, sawSection = false;
  let interfaces = [];           // [{linktype, tsScale, tsOffset}] per section
  let lastTs = 0, skippedLink = 0, simplePackets = 0;
  const u16 = o => le ? (b[o] | (b[o+1] << 8)) : ((b[o] << 8) | b[o+1]);
  const u32 = o => (le ? (b[o] | (b[o+1]<<8) | (b[o+2]<<16) | (b[o+3]<<24))
                       : ((b[o]<<24) | (b[o+1]<<16) | (b[o+2]<<8) | b[o+3])) >>> 0;
  function readOptions(start, end, onOpt) {
    let o = start;
    while (o + 4 <= end) {
      const code = u16(o), len = u16(o + 2);
      if (code === 0) break;                       // opt_endofopt
      if (o + 4 + len > end) break;                // malformed tail: stop
      onOpt(code, o + 4, len);
      o += 4 + Math.ceil(len / 4) * 4;             // values padded to 32-bit
    }
  }
  return {
    get fraction() { return b.length ? Math.min(1, off / b.length) : 1; },
    get packets() { return az.count; },
    step(maxPackets) {
      let n = 0;
      while (!done && n < maxPackets) {
        if (off + 12 > b.length) {
          if (off < b.length) truncated++;         // dangling partial block
          done = true; break;
        }
        // SHB type is palindromic, so it reads the same in either endianness;
        // its byte-order magic (body offset 0) sets endianness for the section.
        const isShb = isPcapng(b.subarray(off, off + 4));
        if (isShb) {
          if (off + 16 > b.length) { truncated++; done = true; break; }
          const magicLE = b[off+8] === 0x4d && b[off+9] === 0x3c && b[off+10] === 0x2b && b[off+11] === 0x1a;
          const magicBE = b[off+8] === 0x1a && b[off+9] === 0x2b && b[off+10] === 0x3c && b[off+11] === 0x4d;
          if (!magicLE && !magicBE)
            throw new Error('Corrupt pcapng: bad byte-order magic in section header at byte ' + off + '.');
          le = magicLE;
        }
        const type = u32(off), totalLen = u32(off + 4);
        if (totalLen < 12 || totalLen % 4 !== 0)
          throw new Error('Corrupt pcapng: block at byte ' + off + ' claims length ' + totalLen + '.');
        if (off + totalLen > b.length) { truncated++; done = true; break; }
        if (u32(off + totalLen - 4) !== totalLen)
          warnings.push('A pcapng block at byte ' + off + ' has mismatched leading/trailing lengths — parsed anyway.');
        const body = off + 8, bodyEnd = off + totalLen - 4;
        if (isShb) {
          sawSection = true; interfaces = [];      // new section resets interfaces
        } else if (!sawSection) {
          throw new Error('Corrupt pcapng: first block is not a section header.');
        } else if (type === 0x00000001) {          // Interface Description Block
          if (body + 8 <= bodyEnd) {
            const iface = { linktype: u16(body), tsScale: 1e-6, tsOffset: 0 };
            readOptions(body + 8, bodyEnd, (code, o, len) => {
              if (code === 9 && len >= 1) {        // if_tsresol
                const v = b[o];
                iface.tsScale = (v & 0x80) ? Math.pow(2, -(v & 0x7f)) : Math.pow(10, -v);
              } else if (code === 14 && len >= 8) { // if_tsoffset (signed 64-bit)
                const lo = u32(o), hi = u32(o + 4);
                iface.tsOffset = hi >= 0x80000000 ? -((0x100000000 - hi) * 4294967296 - lo)
                                                  : hi * 4294967296 + lo;
              }
            });
            interfaces.push(iface);
          }
        } else if (type === 0x00000006 || type === 0x00000002) {  // EPB / obsolete PB
          const isEpb = type === 0x00000006;
          const hdr = isEpb ? 20 : 20;
          if (body + hdr <= bodyEnd) {
            const ifaceId = isEpb ? u32(body) : u16(body);
            const iface = interfaces[ifaceId];
            const tsHigh = isEpb ? u32(body + 4) : u32(body + 4);
            const tsLow = isEpb ? u32(body + 8) : u32(body + 8);
            const caplen = isEpb ? u32(body + 12) : u32(body + 12);
            const dataOff = body + hdr;
            if (!iface) {
              warnings.push('Packet references unknown interface ' + ifaceId + ' — skipped.');
            } else if (caplen > bodyEnd - dataOff) {
              truncated++;
            } else if (![1, 12, 101, 113].includes(iface.linktype)) {
              skippedLink++;
            } else {
              if (az.count >= MAX_PACKETS)
                throw new Error('More than ' + MAX_PACKETS.toLocaleString() +
                  ' packets — too many for in-browser analysis. Trim the capture first (editcap -c 50000).');
              const ts = (tsHigh * 4294967296 + tsLow) * iface.tsScale + iface.tsOffset;
              lastTs = ts;
              az.add(ts, b.subarray(dataOff, dataOff + caplen), iface.linktype);
              n++;
            }
          }
        } else if (type === 0x00000003) {          // Simple Packet Block (no timestamp)
          if (body + 4 <= bodyEnd && interfaces.length) {
            const wirelen = u32(body);
            const caplen = Math.min(wirelen, bodyEnd - (body + 4));
            const iface = interfaces[0];
            if (![1, 12, 101, 113].includes(iface.linktype)) skippedLink++;
            else {
              if (az.count >= MAX_PACKETS)
                throw new Error('More than ' + MAX_PACKETS.toLocaleString() +
                  ' packets — too many for in-browser analysis. Trim the capture first (editcap -c 50000).');
              simplePackets++;
              az.add(lastTs, b.subarray(body + 4, body + 4 + caplen), iface.linktype);
              n++;
            }
          }
        }
        // All other block types are skipped by length (spec-compliant).
        off += totalLen;
      }
      return done;
    },
    finish() {
      if (!az.count) throw new Error('No complete packets found in pcapng file' +
        (skippedLink ? ' (all packets use an unsupported link type; supported: Ethernet=1, raw IP=12/101, Linux cooked=113).' : '.'));
      const w = warnings.slice();
      if (truncated) w.push('File ends mid-block: the incomplete tail was ignored, everything before it was analysed.');
      if (skippedLink) w.push(skippedLink.toLocaleString() + ' packet(s) on unsupported link types were skipped.');
      if (simplePackets) w.push(simplePackets.toLocaleString() + ' simple packet(s) carry no timestamp in pcapng — shown at the previous packet time.');
      return az.finish(w);
    },
  };
}

function captureStepper(buffer, sourceName) {
  const b = new Uint8Array(buffer);
  return isPcapng(b) ? pcapngStepper(buffer, sourceName)
                     : pcapStepper(buffer, sourceName);
}

function parsePcap(buffer, sourceName) {
  const st = captureStepper(buffer, sourceName);
  while (!st.step(50000)) { /* sync: run to completion */ }
  return st.finish();
}

/* Chunked async parse for the UI: yields every CHUNK_PACKETS so a 25 MB /
   200k-packet file shows progress instead of freezing the tab. */
async function parsePcapAsync(buffer, sourceName, onProgress) {
  const st = captureStepper(buffer, sourceName);
  for (;;) {
    const done = st.step(CHUNK_PACKETS);
    if (onProgress) onProgress(st.fraction, st.packets);
    if (done) break;
    await new Promise(r => setTimeout(r, 0));
  }
  return st.finish();
}

/* ---------- dashboard rendering (browser only) ---------- */
const COLORS = ['#38bdf8','#a78bfa','#34d399','#fbbf24','#f87171','#f472b6','#94a3b8','#2dd4bf'];
function fmtBytes(n) {
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n/1024).toFixed(1) + ' KB';
  return (n/1048576).toFixed(2) + ' MB';
}
function esc(s) { return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

function drawDonut(canvas, entries) {
  const ctx = canvas.getContext('2d'), W = canvas.width, H = canvas.height;
  ctx.clearRect(0, 0, W, H);
  const total = entries.reduce((s, e) => s + e[1], 0) || 1;
  let a = -Math.PI / 2;
  entries.forEach((e, i) => {
    const sweep = (e[1] / total) * Math.PI * 2;
    ctx.beginPath();
    ctx.arc(W/2, H/2, Math.min(W,H)/2 - 8, a, a + sweep);
    ctx.arc(W/2, H/2, Math.min(W,H)/4, a + sweep, a, true);
    ctx.closePath(); ctx.fillStyle = COLORS[i % COLORS.length]; ctx.fill();
    a += sweep;
  });
}
function drawBars(canvas, timeline) {
  const ctx = canvas.getContext('2d'), W = canvas.width, H = canvas.height;
  ctx.clearRect(0, 0, W, H);
  if (!timeline.length) return;
  // Downsample: a multi-hour capture has thousands of 1s buckets; aggregate
  // into at most 240 bars so nothing is drawn off-canvas.
  let bars = timeline;
  if (timeline.length > 240) {
    const per = Math.ceil(timeline.length / 240); bars = [];
    for (let i = 0; i < timeline.length; i += per) {
      let bytes = 0, packets = 0;
      for (let j = i; j < Math.min(timeline.length, i + per); j++) { bytes += timeline[j].bytes; packets += timeline[j].packets; }
      bars.push({ t: timeline[i].t, bytes, packets });
    }
  }
  const max = Math.max.apply(null, bars.map(t => t.bytes)) || 1;
  const bw = Math.max(1, (W - 40) / bars.length - 1);
  bars.forEach((t, i) => {
    const h = (t.bytes / max) * (H - 40);
    ctx.fillStyle = '#38bdf8';
    ctx.fillRect(30 + i * (bw + 1), H - 25 - h, bw, h);
  });
  ctx.fillStyle = '#94a3b8'; ctx.font = '11px system-ui';
  ctx.fillText(bars.length < timeline.length ? 'bytes / bucket (downsampled)' : 'bytes / second', 30, 14);
  ctx.fillText('0s', 30, H - 8);
  const last = timeline[timeline.length-1].t + 's';
  ctx.fillText(last, W - 30 - ctx.measureText(last).width, H - 8);
}
function legend(el, entries) {
  const total = entries.reduce((s, e) => s + e[1], 0) || 1;
  el.innerHTML = entries.map((e, i) =>
    '<li><span class="dot" style="background:' + COLORS[i % COLORS.length] + '"></span>' +
    esc(e[0]) + ' — ' + e[1] + ' (' + (100*e[1]/total).toFixed(1) + '%)</li>').join('');
}

function render(data) {
  document.getElementById('source-label').textContent = data.source;
  document.getElementById('stat-packets').textContent = data.totalPackets;
  document.getElementById('stat-bytes').textContent = fmtBytes(data.totalBytes);
  document.getElementById('stat-flows').textContent = data.flows.length;
  document.getElementById('stat-duration').textContent = data.durationSec.toFixed(1) + ' s';
  document.getElementById('stat-domains').textContent = data.domains.length;

  const protoEntries = Object.entries(data.protocols).sort((a,b) => b[1]-a[1]);
  const appEntries = Object.entries(data.apps).sort((a,b) => b[1]-a[1]);
  drawDonut(document.getElementById('proto-chart'), protoEntries);
  legend(document.getElementById('proto-legend'), protoEntries);
  drawDonut(document.getElementById('app-chart'), appEntries);
  legend(document.getElementById('app-legend'), appEntries);
  drawBars(document.getElementById('traffic-chart'), data.timeline);

  const maxTalker = data.topTalkers.length ? data.topTalkers[0].bytes : 1;
  document.getElementById('talkers').innerHTML = data.topTalkers.map(t =>
    '<li><span class="mono">' + esc(t.ip) + '</span><span class="bar"><i style="width:' +
    Math.max(2, 100*t.bytes/maxTalker) + '%"></i></span><span>' + fmtBytes(t.bytes) + '</span></li>').join('')
    || '<li>No IP traffic found.</li>';

  document.getElementById('domains').innerHTML = data.domains.slice(0, 100).map(d =>
    '<li><span class="mono">' + esc(d.domain) + '</span><span class="badge">' + d.count + '</span></li>').join('')
    || '<li>No DNS names / TLS SNI / HTTP hosts found.</li>';
  const dNote = document.getElementById('domains-note');
  if (dNote) dNote.textContent = data.domains.length > 100
    ? 'Showing top 100 of ' + data.domains.length.toLocaleString() + ' domains by count.' : '';

  lastData = data;
  renderFlows();
}

let lastData = null;
function filteredFlows() {
  if (!lastData) return [];
  const q = (document.getElementById('flow-search').value || '').trim().toLowerCase();
  if (!q) return lastData.flows;
  return lastData.flows.filter(f =>
    (f.protocol + ' ' + f.app + ' ' + f.src + ':' + f.sport + ' ' +
     f.dst + ':' + f.dport + ' ' + (f.domain || '')).toLowerCase().includes(q));
}
function renderFlows() {
  if (!lastData) return;
  const flows = filteredFlows();
  document.getElementById('flows-body').innerHTML = flows.slice(0, 100).map(f =>
    '<tr><td>' + esc(f.protocol) + '</td><td>' + esc(f.app) + '</td>' +
    '<td class="mono">' + esc(f.src) + ':' + f.sport + '</td>' +
    '<td class="mono">' + esc(f.dst) + ':' + f.dport + '</td>' +
    '<td class="mono">' + esc(f.domain || '—') + '</td>' +
    '<td>' + f.packets + '</td><td>' + fmtBytes(f.bytes) + '</td></tr>').join('')
    || '<tr><td colspan="7">No flows match the filter.</td></tr>';
  document.getElementById('flows-note').textContent =
    (flows.length > 100 ? 'Showing top 100 of ' + flows.length + ' matching flows by bytes.'
                        : flows.length + ' matching flow(s).') +
    (flows.length !== lastData.flows.length ? ' (' + lastData.flows.length + ' total)' : '');
}
function flowsCsv(flows) {
  const cell = v => '"' + String(v).replace(/"/g, '""') + '"';
  const rows = [['protocol','app','src','sport','dst','dport','domain','packets','bytes']];
  flows.forEach(f => rows.push([f.protocol, f.app, f.src, f.sport, f.dst, f.dport,
                                f.domain || '', f.packets, f.bytes]));
  return rows.map(r => r.map(cell).join(',')).join('\n') + '\n';
}

if (typeof document !== 'undefined') {
  document.addEventListener('DOMContentLoaded', () => {
    const status = document.getElementById('status');
    const drop = document.getElementById('dropzone');
    const input = document.getElementById('file-input');
    let busy = false;

    function loadSample(note) {
      return fetch('sample-data.json')
        .then(r => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
        .then(d => { render(d); if (note) status.textContent = note; })
        .catch(() => {
          status.className = 'error';
          status.textContent = '⚠️ Sample data failed to load — drop a .pcap or .pcapng file to analyse it instead.';
        });
    }
    loadSample();

    async function handle(file) {
      if (!file || busy) return;
      status.className = '';
      if (file.size > MAX_PCAP_BYTES) {
        status.className = 'error';
        status.textContent = '⚠️ ' + file.name + ' is ' + (file.size / 1048576).toFixed(1) +
          ' MB — over the 25 MB in-browser limit, so it was not read. Trim it ' +
          '(e.g. editcap -c 50000) and try again. Current view unchanged.';
        input.value = ''; return;
      }
      if (file.size === 0) {
        status.className = 'error';
        status.textContent = '⚠️ ' + file.name + ' is empty. Current view unchanged.';
        input.value = ''; return;
      }
      busy = true; drop.setAttribute('aria-disabled', 'true');
      status.textContent = 'Parsing ' + file.name + ' (' + (file.size / 1024).toFixed(0) + ' KB) in your browser… 0%';
      try {
        const buf = await file.arrayBuffer();
        let lastPct = -1;
        const data = await parsePcapAsync(buf, file.name + ' (parsed locally, not uploaded)', (frac, pkts) => {
          const pct = Math.floor(frac * 100);
          if (pct !== lastPct) {   // paint progress, don't thrash the DOM per chunk
            lastPct = pct;
            status.textContent = 'Parsing ' + file.name + '… ' + pct + '% (' +
              pkts.toLocaleString() + ' packets so far, all local)';
          }
        });
        render(data);
        status.textContent = 'Analysed ' + file.name + ' locally (' +
          data.totalPackets.toLocaleString() + ' packets). Nothing was uploaded.' +
          (data.warnings && data.warnings.length ? ' ⚠️ ' + data.warnings.join(' ') : '');
      } catch (e) {
        status.className = 'error';
        status.textContent = '⚠️ Could not parse ' + file.name + ': ' + e.message + ' Current view unchanged.';
      } finally {
        busy = false; drop.removeAttribute('aria-disabled'); input.value = '';
      }
    }
    drop.addEventListener('click', () => { if (!busy) input.click(); });
    drop.addEventListener('keydown', e => {
      if ((e.key === 'Enter' || e.key === ' ') && !busy) { e.preventDefault(); input.click(); }
    });
    input.addEventListener('change', () => handle(input.files[0]));
    ['dragover','dragenter'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); if (!busy) drop.classList.add('over'); }));
    ['dragleave','drop'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove('over'); }));
    drop.addEventListener('drop', e => handle(e.dataTransfer.files[0]));
    document.getElementById('flow-search').addEventListener('input', renderFlows);
    document.getElementById('export-csv').addEventListener('click', () => {
      if (!lastData) return;
      const blob = new Blob([flowsCsv(filteredFlows())], { type: 'text/csv' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'flows.csv';
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
      status.className = '';
      status.textContent = 'Exported ' + filteredFlows().length + ' flow(s) to flows.csv.';
    });
    document.getElementById('reset-sample').addEventListener('click', () => {
      if (!busy) { status.className = ''; loadSample('Showing bundled sample capture.'); }
    });
  });
}
if (typeof module !== 'undefined' && module.exports)
  module.exports = { parsePcap, parsePcapAsync, tlsSni, dnsName, isPcapng, MAX_PCAP_BYTES, MAX_PACKETS };
