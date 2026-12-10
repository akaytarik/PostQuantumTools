// TLS test server: node srv.js <port> <groups> <ec|rsa> <bytes> [maxVersion] [starttls]
const tls = require('tls'), fs = require('fs'), net = require('net');
const [port, groups, kind, size, maxv, starttls] = process.argv.slice(2);
const opts = {
  key: fs.readFileSync(`${process.env.WORK}/${kind}-key.pem`), cert: fs.readFileSync(`${process.env.WORK}/${kind}-cert.pem`),
  ecdhCurve: groups, minVersion: 'TLSv1.2', maxVersion: maxv && maxv !== '-' ? maxv : 'TLSv1.3',
  ciphers: kind === 'rsa' ? 'ECDHE-RSA-AES128-GCM-SHA256:AES128-GCM-SHA256' : undefined, honorCipherOrder: true,
  ALPNProtocols: ['h2', 'http/1.1'],
};
const body = Buffer.alloc(+size, 0x61);
function serve(c) {
  c.on('error', () => {});
  c.once('data', () => { c.end(body); });
}
if (starttls === 'smtp') {
  const ctx = tls.createSecureContext(opts);
  net.createServer(sock => {
    sock.on('error', () => {});
    sock.write('220 mail.test ESMTP\r\n');
    let buf = '';
    const onData = d => {
      buf += d.toString('latin1');
      if (/EHLO[^\n]*\n/i.test(buf) && !/STARTTLS/i.test(buf)) { sock.write('250-mail.test\r\n250 STARTTLS\r\n'); buf = ''; }
      if (/STARTTLS\r?\n/i.test(buf)) {
        sock.removeListener('data', onData);
        sock.write('220 2.0.0 Ready to start TLS\r\n');
        const t = new tls.TLSSocket(sock, { isServer: true, secureContext: ctx, ALPNProtocols: opts.ALPNProtocols });
        serve(t);
      }
    };
    sock.on('data', onData);
  }).listen(+port, '127.0.0.1', () => console.log('smtp listening', port));
} else {
  const s = tls.createServer(opts, serve);
  s.on('tlsClientError', () => {});
  s.listen(+port, '127.0.0.1', () => console.log('listening', port, groups, kind, process.versions.openssl));
}
