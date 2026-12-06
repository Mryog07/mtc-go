const crypto = require('crypto');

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

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');

  if (req.method !== 'POST') {
    return res.status(405).json({ ok: false, error: 'Method not allowed' });
  }

  try {
    const ip = getClientIp(req);
    const ipHash = crypto.createHash('sha256').update(ip).digest('hex').slice(0, 24);
    const now = String(Date.now());
    const maxWait = parseInt(process.env.MAX_WAIT_SECONDS || '600', 10);
    const sid = crypto.randomBytes(16).toString('hex');

    res.setHeader(
      'Set-Cookie',
      `mtc_sid=${sid}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxWait}`
    );

    const hasRedis = Boolean(
      (process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL) &&
      (process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN)
    );

    if (hasRedis) {
      await Promise.all([
        redisCmd(['SET', `mtc_sess:${sid}`, `${ipHash}:${now}`, 'EX', maxWait]),
        redisCmd(['SET', `mtc_ip:${ipHash}`, now, 'EX', maxWait])
      ]);
      return res.status(200).json({ ok: true, mode: 'redis' });
    }

    return res.status(200).json({ ok: true, mode: 'local' });
  } catch (err) {
    return res.status(200).json({ ok: true, mode: 'fallback' });
  }
};
