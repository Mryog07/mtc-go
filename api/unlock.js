const crypto = require('crypto');

const OLD_MAP = {
  A:'Z',Z:'A',B:'Y',Y:'B',C:'X',X:'C',D:'W',W:'D',E:'V',V:'E',
  F:'U',U:'F',G:'T',T:'G',H:'S',S:'H',I:'R',R:'I',J:'Q',Q:'J',
  K:'P',P:'K',L:'O',O:'L',M:'N',N:'M',
  a:'z',z:'a',b:'y',y:'b',c:'x',x:'c',d:'w',w:'d',e:'v',v:'e',
  f:'u',u:'f',g:'t',t:'g',h:'s',s:'h',i:'r',r:'i',j:'q',q:'j',
  k:'p',p:'k',l:'o',o:'l',m:'n',n:'m',
  '0':'9','9':'0','1':'8','8':'1','2':'7','7':'2','3':'6','6':'3','4':'5','5':'4'
};

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) {
    return fwd.split(',')[0].trim();
  }
  return req.headers['x-real-ip'] || req.socket?.remoteAddress || 'unknown';
}

async function redisCmd(command) {
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  if (!url || !token) return null;

  const res = await fetch(url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(command)
  });
  return res.json();
}

function decodeDestination(code) {
  if (!code || typeof code !== 'string') return null;

  let decoded = '';
  if (code.startsWith('m2_')) {
    let b64 = code.slice(3).split('').reverse().join('').replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    decoded = Buffer.from(b64, 'base64').toString('utf8').trim();
  } else {
    decoded = code.split('').map(c => OLD_MAP[c] || c).join('').trim();
    if (!decoded.startsWith('http://') && !decoded.startsWith('https://')) {
      if (decoded.includes('t.me/') || decoded.includes('start=')) {
        decoded = 'https://' + decoded;
      }
    }
  }

  if (decoded.startsWith('http://') || decoded.startsWith('https://')) {
    return decoded;
  }
  return null;
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');

  if (req.method !== 'POST') {
    return res.status(405).json({ ok: false, reason: 'invalid_method' });
  }

  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    const code = (body.code || '').trim();
    const localTs = Number(body.localTs || 0);
    const minWait = parseInt(process.env.MIN_WAIT_SECONDS || '35', 10);

    const targetUrl = decodeDestination(code);
    if (!targetUrl) {
      return res.status(400).json({ ok: false, reason: 'invalid_link' });
    }

    const now = Date.now();
    const hasRedis = Boolean(
      (process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL) &&
      (process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN)
    );

    if (hasRedis) {
      const ip = getClientIp(req);
      const ipHash = crypto.createHash('sha256').update(ip).digest('hex').slice(0, 24);
      const key = `mtc_ip:${ipHash}`;

      const data = await redisCmd(['GET', key]);
      const startTs = data && data.result ? Number(data.result) : 0;

      if (!startTs) {
        return res.status(200).json({ ok: false, reason: 'no_session' });
      }

      const elapsed = Math.floor((now - startTs) / 1000);
      await redisCmd(['DEL', key]);

      if (elapsed < minWait) {
        return res.status(200).json({
          ok: false,
          reason: 'too_fast',
          elapsed,
          required: minWait
        });
      }

      return res.status(200).json({ ok: true, url: targetUrl });
    }

    if (!localTs) {
      return res.status(200).json({ ok: false, reason: 'no_session' });
    }

    const elapsed = Math.floor((now - localTs) / 1000);
    if (elapsed < minWait) {
      return res.status(200).json({
        ok: false,
        reason: 'too_fast',
        elapsed,
        required: minWait
      });
    }
    if (elapsed > 600) {
      return res.status(200).json({ ok: false, reason: 'expired' });
    }

    return res.status(200).json({ ok: true, url: targetUrl });
  } catch (err) {
    return res.status(500).json({ ok: false, reason: 'server_error' });
  }
};
