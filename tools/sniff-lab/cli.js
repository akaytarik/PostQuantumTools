// TLS test client: node cli.js <port> <sni> [groups|-] [maxVersion|-] [ciphers|-] [starttls]
const tls = require('tls'), net = require('net');
const [port, sni, groups, maxv, ciphers, starttls] = process.argv.slice(2);
const o = { host: '127.0.0.1', port: +port, servername: sni, rejectUnauthorized: false };
if (groups && groups !== '-') o.ecdhCurve = groups;
if (maxv && maxv !== '-') o.maxVersion = maxv;
if (ciphers && ciphers !== '-') o.ciphers = ciphers;
function run(c) {
  c.on('secureConnect', () => { c.write('GET / HTTP/1.1\r\n\r\n'); });
  let n = 0;
  c.on('data', d => { n += d.length; });
  c.on('end', () => { console.log(`port=${port} sni=${sni} proto=${c.getProtocol()} cipher=${c.getCipher().name} bytes=${n}`); c.destroy(); });
  c.on('error', e => { console.log('error', e.message); });
}
if (starttls === 'smtp') {
  const s = net.connect(+port, '127.0.0.1');
  let buf = '';
  s.on('data', function onData(d) {
    buf += d.toString('latin1');
    if (buf.startsWith('220 mail') && !buf.includes('250')) { s.write('EHLO client.test\r\n'); }
    if (buf.includes('250 STARTTLS') && !buf.includes('sent')) { buf += 'sent'; s.write('STARTTLS\r\n'); }
    if (buf.includes('220 2.0.0')) { s.removeListener('data', onData); run(tls.connect({ ...o, socket: s })); }
  });
} else {
  run(tls.connect(o));
}
