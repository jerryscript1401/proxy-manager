const { createHash, timingSafeEqual } = require('node:crypto');

function makeAccessControl({ credentialHash, origin, publicShares }) {
  const expected = Buffer.from(credentialHash, 'hex');
  return (req, res, next) => {
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'private, no-store');
    if (req.method === 'GET' && req.url === '/healthz') {
      return res.status(200).send('ok');
    }
    if (req.method === 'GET' && req.url === '/source') {
      return res.redirect('https://github.com/jerryscript1401/proxy-manager');
    }
    if (req.path.startsWith('/feeds/')) {
      if (!publicShares || req.method !== 'GET' || req.url.includes('?')) return res.sendStatus(404);
      res.setHeader('Content-Security-Policy', "sandbox; default-src 'none'");
      delete req.headers.authorization;
      return next();
    }
    if (req.path.startsWith('/share/')) {
      // Only canonical resource downloads are public. The engine checks the
      // configured token, resource, expiration and usage count before rendering.
      const download = /^\/share\/(?:sub|col|file)\/[^/\\]+(?:\/[A-Za-z0-9_-]+)?$/.test(req.path);
      if (!publicShares || req.method !== 'GET' || !download || typeof req.query.token !== 'string' ||
          Object.keys(req.query).some(key => !['token', 'target'].includes(key))) return res.sendStatus(404);
      res.setHeader('Content-Security-Policy', "sandbox; default-src 'none'");
      res.setHeader('Content-Disposition', 'attachment');
      delete req.headers.authorization;
      return next();
    }
    if ((req.headers.origin && req.headers.origin !== origin) ||
        ['cross-site', 'same-site'].includes(req.headers['sec-fetch-site'])) return res.sendStatus(403);
    const supplied = createHash('sha256').update(req.headers.authorization || '').digest();
    if (!timingSafeEqual(supplied, expected)) {
      res.setHeader('WWW-Authenticate', 'Basic realm="Proxy Manager", charset="UTF-8"');
      return res.sendStatus(401);
    }
    // Prevent upstream request-context scripts and loggers receiving the login.
    delete req.headers.authorization;
    next();
  };
}
module.exports = { makeAccessControl };
