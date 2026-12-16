'use strict';
/* Deep Packet Inspection dashboard — in-browser pcap parser (no deps).
   Parses classic pcap (Ethernet / raw IP / Linux cooked), IPv4/IPv6,
   TCP/UDP/ICMP, DNS qnames, HTTP Host and TLS SNI (best effort).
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

function parsePcap(buffer, sourceName) {
  const b = new Uint8Array(buffer);
  if (b.length > MAX_PCAP_BYTES)
    throw new Error('File is ' + (b.length / 1048576).toFixed(1) +
      ' MB — larger than the 25 MB in-browser limit. Trim it first, e.g. ' +
      'editcap -c 50000 in.pcap out.pcap, then drop the smaller file.');
  if (b.length < 24) throw new Error('File too small to be a pcap.');
  const magic = (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3];
  let le, nano;
  if (magic === 0xa1b2c3d4) { le = false; nano = false; }
  else if ((magic >>> 0) === 0xd4c3b2a1) { le = true; nano = false; }
  else if (magic === 0xa1b23c4d) { le = false; nano = true; }
  else if ((magic >>> 0) === 0x4d3cb2a1) { le = true; nano = true; }
  else throw new Error('Not a classic pcap file (bad magic). pcapng is not supported yet — export as pcap from Wireshark/tshark.');
  const u32 = o => le ? (b[o] | (b[o+1]<<8) | (b[o+2]<<16) | (b[o+3]<<24)) >>> 0
                      : ((b[o]<<24) | (b[o+1]<<16) | (b[o+2]<<8) | b[o+3]) >>> 0;
  const linktype = u32(20);
  if (![1, 12, 101, 113].includes(linktype))
    throw new Error('Unsupported link type ' + linktype + ' (supported: Ethernet, raw IP, Linux cooked).');

  const packets = [];
  let off = 24;
  while (off + 16 <= b.length) {
    const sec = u32(off), frac = u32(off + 4), caplen = u32(off + 8);
    off += 16;
    if (caplen > 16 * 1024 * 1024)
      throw new Error('Corrupt pcap: a packet claims ' + caplen + ' bytes.');
    if (caplen > b.length - off) break;   // truncated final packet: keep the rest
    if (packets.length >= MAX_PACKETS)
      throw new Error('More than ' + MAX_PACKETS.toLocaleString() +
        ' packets — too many for in-browser analysis. Trim the capture first.');
    packets.push({ ts: sec + frac / (nano ? 1e9 : 1e6), data: b.slice(off, off + caplen) });
    off += caplen;
  }
  if (!packets.length) throw new Error('No packets found in file.');
  return analyze(packets, linktype, sourceName || 'uploaded.pcap');
}

function analyze(packets, linktype, sourceName) {
  const protocols = {}, apps = {}, talkers = {}, domains = {}, flowMap = {};
  let totalBytes = 0;
  const t0 = packets[0].ts;
  const timelineMap = {};
  for (const pkt of packets) {
    const d = pkt.data; totalBytes += d.length;
    const bucket = Math.floor(pkt.ts - t0);
    const tb = timelineMap[bucket] || (timelineMap[bucket] = { t: bucket, packets: 0, bytes: 0 });
    tb.packets++; tb.bytes += d.length;

    let o = 0, ethertype = null;
    if (linktype === 1) {                                     // Ethernet
      if (d.length < 14) continue;
      ethertype = (d[12] << 8) | d[13]; o = 14;
      if (ethertype === 0x8100 || ethertype === 0x88a8) { ethertype = (d[16] << 8) | d[17]; o = 18; }
    } else if (linktype === 113) {                            // Linux cooked
      if (d.length < 16) continue;
      ethertype = (d[14] << 8) | d[15]; o = 16;
    } else { ethertype = (d[0] >> 4) === 6 ? 0x86dd : 0x0800; }

    let src = '?', dst = '?', protoNum = -1, payloadOff = -1, ipEnd = d.length;
    if (ethertype === 0x0800 && d.length >= o + 20) {         // IPv4
      const ihl = (d[o] & 0x0f) * 4;
      protoNum = d[o + 9]; src = ip4(d, o + 12); dst = ip4(d, o + 16);
      ipEnd = Math.min(d.length, o + ((d[o+2] << 8) | d[o+3]) || d.length);
      payloadOff = o + ihl;
    } else if (ethertype === 0x86dd && d.length >= o + 40) {  // IPv6
      protoNum = d[o + 6]; src = ip6(d, o + 8); dst = ip6(d, o + 24);
      payloadOff = o + 40;
    } else {
      protocols['Non-IP'] = (protocols['Non-IP'] || 0) + 1;
      apps['Other'] = (apps['Other'] || 0) + 1;
      continue;
    }
    const proto = protoNum === 6 ? 'TCP' : protoNum === 17 ? 'UDP' : protoNum === 1 || protoNum === 58 ? 'ICMP' : 'IP-' + protoNum;
    protocols[proto] = (protocols[proto] || 0) + 1;
    talkers[src] = (talkers[src] || 0) + d.length;
    talkers[dst] = (talkers[dst] || 0) + d.length;

    let sport = 0, dport = 0, appOff = -1;
    if (proto === 'TCP' && payloadOff + 20 <= ipEnd) {
      sport = (d[payloadOff] << 8) | d[payloadOff+1];
      dport = (d[payloadOff+2] << 8) | d[payloadOff+3];
      appOff = payloadOff + ((d[payloadOff+12] >> 4) * 4);
    } else if (proto === 'UDP' && payloadOff + 8 <= ipEnd) {
      sport = (d[payloadOff] << 8) | d[payloadOff+1];
      dport = (d[payloadOff+2] << 8) | d[payloadOff+3];
      appOff = payloadOff + 8;
    }

    let app = proto === 'ICMP' ? 'ICMP' : 'Other', domain = '';
    if (appOff >= 0 && appOff < ipEnd) {
      if (sport === 53 || dport === 53) {
        app = 'DNS';
        if (((d[appOff+2] << 8) | d[appOff+3]) & 0x8000 ? false : true)
          domain = dnsName(d, appOff + 12, ipEnd);
        else domain = dnsName(d, appOff + 12, ipEnd);
      } else if (sport === 443 || dport === 443) {
        app = 'TLS'; domain = tlsSni(d, appOff, ipEnd) || '';
      } else if (sport === 80 || dport === 80) {
        const h = httpHost(d, appOff, ipEnd);
        app = 'HTTP'; domain = h || '';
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
    const key = proto + '|' + [a, c].sort().join('|');
    const f = flowMap[key] || (flowMap[key] = {
      protocol: proto, app, domain: '', src, sport, dst, dport,
      packets: 0, bytes: 0, first: pkt.ts - t0, last: pkt.ts - t0 });
    f.packets++; f.bytes += d.length; f.last = pkt.ts - t0;
    if (domain && !f.domain) f.domain = domain;
    if (app !== 'Other' && f.app === 'Other') f.app = app;
  }
  const flows = Object.values(flowMap).sort((x, y) => y.bytes - x.bytes);
  const topTalkers = Object.entries(talkers).map(([ip, bytes]) => ({ ip, bytes }))
    .sort((x, y) => y.bytes - x.bytes).slice(0, 10);
  const domainList = Object.entries(domains).map(([domain, count]) => ({ domain, count }))
    .sort((x, y) => y.count - x.count);
  const timeline = Object.values(timelineMap).sort((x, y) => x.t - y.t);
  return {
    source: sourceName, totalPackets: packets.length, totalBytes,
    durationSec: Math.max(0, packets[packets.length-1].ts - t0),
    protocols, apps, timeline, flows, topTalkers, domains: domainList,
  };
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
  const max = Math.max.apply(null, timeline.map(t => t.bytes)) || 1;
  const bw = Math.max(2, (W - 40) / timeline.length - 2);
  timeline.forEach((t, i) => {
    const h = (t.bytes / max) * (H - 40);
    ctx.fillStyle = '#38bdf8';
    ctx.fillRect(30 + i * (bw + 2), H - 25 - h, bw, h);
  });
  ctx.fillStyle = '#94a3b8'; ctx.font = '11px system-ui';
  ctx.fillText('bytes / second', 30, 14);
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

  document.getElementById('domains').innerHTML = data.domains.map(d =>
    '<li><span class="mono">' + esc(d.domain) + '</span><span class="badge">' + d.count + '</span></li>').join('')
    || '<li>No DNS names / TLS SNI / HTTP hosts found.</li>';

  document.getElementById('flows-body').innerHTML = data.flows.slice(0, 100).map(f =>
    '<tr><td>' + esc(f.protocol) + '</td><td>' + esc(f.app) + '</td>' +
    '<td class="mono">' + esc(f.src) + ':' + f.sport + '</td>' +
    '<td class="mono">' + esc(f.dst) + ':' + f.dport + '</td>' +
    '<td class="mono">' + esc(f.domain || '—') + '</td>' +
    '<td>' + f.packets + '</td><td>' + fmtBytes(f.bytes) + '</td></tr>').join('');
  document.getElementById('flows-note').textContent =
    data.flows.length > 100 ? 'Showing top 100 of ' + data.flows.length + ' flows by bytes.' : data.flows.length + ' flows.';
}

if (typeof document !== 'undefined') {
  document.addEventListener('DOMContentLoaded', () => {
    const status = document.getElementById('status');
    fetch('sample-data.json').then(r => r.json()).then(render)
      .catch(() => { status.textContent = 'Sample data failed to load — drop a .pcap file to analyse it.'; });

    const drop = document.getElementById('dropzone');
    const input = document.getElementById('file-input');
    async function handle(file) {
      if (!file) return;
      status.className = '';
      if (file.size > MAX_PCAP_BYTES) {
        status.className = 'error';
        status.textContent = '⚠️ ' + file.name + ' is ' + (file.size / 1048576).toFixed(1) +
          ' MB — over the 25 MB in-browser limit, so it was not read. Trim it ' +
          '(e.g. editcap -c 50000) and try again. Current view unchanged.';
        input.value = '';
        return;
      }
      if (file.size === 0) {
        status.className = 'error';
        status.textContent = '⚠️ ' + file.name + ' is empty. Current view unchanged.';
        input.value = '';
        return;
      }
      status.textContent = 'Parsing ' + file.name + ' (' + (file.size / 1024).toFixed(0) +
        ' KB) in your browser…';
      try {
        const buf = await file.arrayBuffer();
        render(parsePcap(buf, file.name + ' (parsed locally, not uploaded)'));
        status.textContent = 'Analysed ' + file.name + ' locally. Nothing was uploaded.';
      } catch (e) {
        status.className = 'error';
        status.textContent = '⚠️ Could not parse ' + file.name + ': ' + e.message +
          ' Current view unchanged.';
      } finally { input.value = ''; }
    }
    drop.addEventListener('click', () => input.click());
    input.addEventListener('change', () => handle(input.files[0]));
    ['dragover','dragenter'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add('over'); }));
    ['dragleave','drop'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove('over'); }));
    drop.addEventListener('drop', e => handle(e.dataTransfer.files[0]));
    document.getElementById('reset-sample').addEventListener('click', () => {
      fetch('sample-data.json').then(r => r.json()).then(d => { render(d); status.textContent = 'Showing bundled sample capture.'; });
    });
  });
}
if (typeof module !== 'undefined' && module.exports)
  module.exports = { parsePcap, tlsSni, dnsName, MAX_PCAP_BYTES, MAX_PACKETS };
