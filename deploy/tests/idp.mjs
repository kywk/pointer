// Isolated test issuer. No real accounts or network calls outside this stack.
import { createServer } from 'node:https'
import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto'
import { readFileSync } from 'node:fs'
const issuer = 'https://issuer:9443'
const callback = process.env.PUBLIC_ORIGIN + '/api/v1/oidc/callback'
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
const key = { ...publicKey.export({ format: 'jwk' }), kid: 'test', alg: 'RS256', use: 'sig' }
const codes = new Map()
const b64 = obj => Buffer.from(JSON.stringify(obj)).toString('base64url')
createServer({ key: readFileSync('/tls/site.key'), cert: readFileSync('/tls/site.crt') }, async (req, res) => {
  const { pathname, searchParams: params } = new URL(req.url, issuer)
  res.setHeader('Content-Type', 'application/json')
  const send = obj => res.end(JSON.stringify(obj))
  if (pathname === '/.well-known/openid-configuration') return send({
    issuer, authorization_endpoint: issuer + '/authorize', token_endpoint: issuer + '/token',
    jwks_uri: issuer + '/keys', id_token_signing_alg_values_supported: ['RS256'],
  })
  if (pathname === '/keys') return send({ keys: [key] })
  if (pathname === '/authorize' && params.get('redirect_uri') === callback &&
      params.get('code_challenge_method') === 'S256' && params.get('client_id') === 'pointer') {
    const code = randomUUID()
    codes.set(code, params)
    res.writeHead(302, { location: callback + '?' + new URLSearchParams({ code, state: params.get('state') }) })
    return res.end()
  }
  if (pathname === '/token') {
    let body = ''
    for await (const chunk of req) body += chunk
    const form = new URLSearchParams(body)
    const login = codes.get(form.get('code'))
    codes.delete(form.get('code'))
    const basic = Buffer.from('pointer:' + process.env.OIDC_CLIENT_SECRET).toString('base64')
    const challenge = createHash('sha256').update(form.get('code_verifier') || '').digest('base64url')
    if (login && login.get('code_challenge') === challenge && req.headers.authorization === 'Basic ' + basic &&
        form.get('redirect_uri') === callback) {
      const now = Math.floor(Date.now() / 1000)
      const claims = { sub: login.get('user'), iss: issuer, aud: 'pointer', iat: now, exp: now + 60,
        amr: login.get('mfa') === 'yes' ? ['mfa'] : ['pwd'], nonce: login.get('nonce') }
      const data = b64({ alg: 'RS256', kid: key.kid }) + '.' + b64(claims)
      const signature = sign('sha256', Buffer.from(data), privateKey).toString('base64url')
      return send({ access_token: randomUUID(), token_type: 'Bearer', id_token: data + '.' + signature })
    }
  }
  res.writeHead(400)
  send({ error: 'invalid_request' })
}).listen(9443)
