/* TCPDump_Project - sandbox PCAP generator.
 * Builds a small, valid libpcap file (Ethernet / IPv4 / TCP-UDP) in the browser
 * so the demo's Download button produces a capture that Wireshark can open.
 * No external libraries, no network access. */
(function () {
  'use strict';

  const DATA = window.TCDUMP_DEMO_DATA;

  function encodeText(text) {
    return new TextEncoder().encode(text);
  }

  function bytesFrom(list) {
    return new Uint8Array(list);
  }

  function ipToBytes(ip) {
    return ip.split('.').map((part) => Number(part) & 0xff);
  }

  const PAYLOADS = {
    // DNS query for example.com (29 bytes, matches the log line).
    'dns-query': bytesFrom([
      0x41, 0x23, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00,
      0x00, 0x01, 0x00, 0x01,
    ]),
    // DNS response for example.com A 93.184.216.34 (45 bytes).
    'dns-answer': bytesFrom([
      0x41, 0x23, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
      0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00,
      0x00, 0x01, 0x00, 0x01,
      0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x04,
      93, 184, 216, 34,
    ]),
    // TLS 1.2 ClientHello inside a TLS record (valid record + handshake header).
    'tls-hello': bytesFrom([
      0x16, 0x03, 0x01, 0x00, 0x2f,
      0x01, 0x00, 0x00, 0x2b,
      0x03, 0x03,
      0x8f, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f, 0x70, 0x81, 0x92, 0xa3, 0xb4,
      0xc5, 0xd6, 0xe7, 0xf8, 0x09, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f, 0x70,
      0x81, 0x92, 0xa3, 0xb4, 0xc5, 0xd6, 0xe7, 0xf8,
      0x00,
      0x00, 0x02, 0x13, 0x01,
      0x01, 0x00,
      0x00, 0x00,
    ]),
    // TLS ServerHello in a TLS record.
    'tls-server': bytesFrom([
      0x16, 0x03, 0x03, 0x00, 0x2c,
      0x02, 0x00, 0x00, 0x28,
      0x03, 0x03,
      0x51, 0x62, 0x73, 0x84, 0x95, 0xa6, 0xb7, 0xc8, 0xd9, 0xea, 0xfb, 0x0c,
      0x1d, 0x2e, 0x3f, 0x40, 0x51, 0x62, 0x73, 0x84, 0x95, 0xa6, 0xb7, 0xc8,
      0xd9, 0xea, 0xfb, 0x0c, 0x1d, 0x2e, 0x3f, 0x40,
      0x00,
      0x13, 0x01,
      0x00,
      0x00, 0x00,
    ]),
    // TLS handshake record (encrypted-looking payload after the handshake).
    'tls-key': bytesFrom([
      0x17, 0x03, 0x03, 0x00, 0x1a,
      0x3c, 0xd4, 0x7b, 0xa1, 0x58, 0x2f, 0x90, 0x6e, 0x11, 0xc3, 0x4a, 0x77,
      0x0b, 0x95, 0xe2, 0x38, 0x6c, 0xaa, 0x51, 0x8d, 0xf0, 0x24, 0x9b, 0x63,
      0xde, 0x05,
    ]),
    'http-get': encodeText('GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: tcpdump-sandbox/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n'),
    'http-response': encodeText('HTTP/1.1 200 OK\r\nServer: Example\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 46\r\nConnection: close\r\n\r\n<html><body><h1>Example Domain</h1></body></html>\r\n'),
    'ssh-banner': encodeText('SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n'),
    'ssh-kex': encodeText('SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n\u0000\u0000\u0001\u0004\u0006\u0014'),
  };

  function payloadFor(kind) {
    if (kind && Object.prototype.hasOwnProperty.call(PAYLOADS, kind)) return PAYLOADS[kind];
    return new Uint8Array(0);
  }

  // ---------------------------------------------------------------- checksums
  function onesComplementSum(bytes) {
    let sum = 0;
    for (let i = 0; i < bytes.length; i += 2) {
      const hi = bytes[i];
      const lo = i + 1 < bytes.length ? bytes[i + 1] : 0;
      sum += (hi << 8) | lo;
      sum = (sum & 0xffff) + (sum >>> 16);
    }
    while (sum >>> 16) sum = (sum & 0xffff) + (sum >>> 16);
    return (~sum) & 0xffff;
  }

  function pseudoHeader(srcIp, dstIp, protocol, length) {
    return new Uint8Array([
      srcIp[0], srcIp[1], srcIp[2], srcIp[3],
      dstIp[0], dstIp[1], dstIp[2], dstIp[3],
      0, protocol,
      (length >> 8) & 0xff, length & 0xff,
    ]);
  }

  function concat(parts) {
    let total = 0;
    for (const part of parts) total += part.length;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const part of parts) {
      out.set(part, offset);
      offset += part.length;
    }
    return out;
  }

  function writeU16(buf, offset, value) {
    buf[offset] = (value >> 8) & 0xff;
    buf[offset + 1] = value & 0xff;
  }

  function writeU32(buf, offset, value) {
    buf[offset] = (value >>> 24) & 0xff;
    buf[offset + 1] = (value >>> 16) & 0xff;
    buf[offset + 2] = (value >>> 8) & 0xff;
    buf[offset + 3] = value & 0xff;
  }

  const TCP_FLAGS = {
    S: 0x02,
    SA: 0x12,
    A: 0x10,
    PA: 0x18,
    FA: 0x11,
    R: 0x04,
  };

  function buildUdp(tpl, payload, srcIp, dstIp) {
    const udp = new Uint8Array(8 + payload.length);
    writeU16(udp, 0, tpl.sport);
    writeU16(udp, 2, tpl.dport);
    writeU16(udp, 4, udp.length);
    writeU16(udp, 6, 0); // IPv4 UDP checksum 0 = not computed (valid)
    udp.set(payload, 8);
    return udp;
  }

  function buildTcp(tpl, payload, srcIp, dstIp, index) {
    const tcp = new Uint8Array(20 + payload.length);
    writeU16(tcp, 0, tpl.sport);
    writeU16(tcp, 2, tpl.dport);
    const seq = (1000 + (index + 1) * 1043) >>> 0;
    const flags = TCP_FLAGS[tpl.flags] || 0x10;
    let ack = 0;
    if (tpl.flags === 'SA') ack = seq + 1;
    else if (tpl.flags !== 'S' && tpl.flags !== 'R') ack = 1;
    writeU32(tcp, 4, seq);
    writeU32(tcp, 8, ack);
    tcp[12] = 0x50; // data offset: 5 words (20 bytes)
    tcp[13] = flags;
    writeU16(tcp, 14, tpl.src === '10.0.2.15' ? 64240 : 502);
    writeU16(tcp, 16, 0); // checksum placeholder
    writeU16(tcp, 18, 0); // urgent pointer
    tcp.set(payload, 20);
    const pseudo = pseudoHeader(srcIp, dstIp, 6, tcp.length);
    writeU16(tcp, 16, onesComplementSum(concat([pseudo, tcp])));
    return tcp;
  }

  /** Build one Ethernet/IPv4/TCP-or-UDP frame for a simulated packet. */
  function buildFrame(tpl, index) {
    const srcIp = ipToBytes(tpl.src);
    const dstIp = ipToBytes(tpl.dst);
    const payload = payloadFor(tpl.payload);
    const transport = tpl.proto === 'UDP'
      ? buildUdp(tpl, payload, srcIp, dstIp)
      : buildTcp(tpl, payload, srcIp, dstIp, index);

    const ip = new Uint8Array(20);
    ip[0] = 0x45;
    ip[1] = 0x00;
    writeU16(ip, 2, 20 + transport.length);
    writeU16(ip, 4, (0x1000 + index) & 0xffff);
    writeU16(ip, 6, 0x4000); // Don't Fragment
    ip[8] = 64; // TTL
    ip[9] = tpl.proto === 'UDP' ? 17 : 6;
    writeU16(ip, 10, 0); // checksum placeholder
    ip.set(srcIp, 12);
    ip.set(dstIp, 16);
    writeU16(ip, 10, onesComplementSum(ip));

    const eth = new Uint8Array(14);
    eth.set([0x02, 0x00, 0x00, 0x00, 0x00, 0x01], 0); // local destination MAC
    eth.set([0x02, 0x00, 0x00, 0x00, 0x00, 0x02], 6); // local source MAC
    eth[12] = 0x08;
    eth[13] = 0x00; // IPv4

    return concat([eth, ip, transport]);
  }

  /**
   * Build a complete libpcap file for a simulated capture.
   * Returns a Uint8Array (valid classic .pcap, link type Ethernet).
   */
  function build(profile, packetCount, startEpochSeconds) {
    if (!DATA) throw new Error('demo data not loaded');
    const rawCount = Math.max(1, Math.min(500, Math.floor(Number(packetCount) || 1)));
    const start = Number.isFinite(startEpochSeconds)
      ? Math.floor(startEpochSeconds)
      : Math.floor(Date.now() / 1000);
    const frames = [];
    for (let i = 0; i < rawCount; i += 1) {
      frames.push(buildFrame(DATA.packetFor(profile, i), i));
    }

    const totalSize = 24 + frames.reduce((sum, frame) => sum + 16 + frame.length, 0);
    const out = new Uint8Array(totalSize);
    const view = new DataView(out.buffer);

    // Global header (little-endian classic pcap).
    view.setUint32(0, 0xa1b2c3d4, true);
    view.setUint16(4, 2, true); // version major
    view.setUint16(6, 4, true); // version minor
    view.setInt32(8, 0, true); // thiszone
    view.setUint32(12, 0, true); // sigfigs
    view.setUint32(16, 65535, true); // snaplen
    view.setUint32(20, 1, true); // network: Ethernet

    let offset = 24;
    for (let i = 0; i < frames.length; i += 1) {
      const frame = frames[i];
      const tsSec = start + Math.floor(i / 3);
      const tsUsec = (i * 137000 + 421000) % 1000000;
      view.setUint32(offset, tsSec, true);
      view.setUint32(offset + 4, tsUsec, true);
      view.setUint32(offset + 8, frame.length, true);
      view.setUint32(offset + 12, frame.length, true);
      out.set(frame, offset + 16);
      offset += 16 + frame.length;
    }
    return out;
  }

  window.TCDUMP_DEMO_PCAP = {
    build,
    buildFrame,
    format: 'classic-pcap',
    mime: 'application/vnd.tcpdump.pcap',
  };
})();
