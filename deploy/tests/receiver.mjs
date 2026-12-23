// Test receivers for the acceptance run: a mail relay with STARTTLS and the one
// Slack method that Pointer calls. Nothing is passed on. The scenario sets the
// accepted passwords and failures in control.json and reads messages.jsonl.
import { createServer as listen } from 'node:net'
import { createServer as serve } from 'node:https'
import { TLSSocket, createSecureContext } from 'node:tls'
import { appendFileSync, readFileSync } from 'node:fs'

const { OUT = '/out', TLS = '/tls', SMTP_PORT = '587', SLACK_PORT = '443' } = process.env
const pair = { key: readFileSync(TLS + '/site.key'), cert: readFileSync(TLS + '/site.crt') }
const control = () => JSON.parse(readFileSync(OUT + '/control.json', 'utf8'))
const keep = message => appendFileSync(OUT + '/messages.jsonl', JSON.stringify(message) + '\n', { mode: 0o644 })

function mail(socket, encrypted) {
  let buffer = '', content = null, signedIn = false, to = []
  const say = text => socket.write(text + '\r\n')
  const handle = line => {
    if (content !== null) {
      if (line !== '.') return void (content += line + '\n')
      const [head, body] = content.split(/\n\n([\s\S]*)/)
      const header = name => head.match(new RegExp('^' + name + ': (.*)$', 'mi'))?.[1]
      const subject = header('Subject').replace(/=\?utf-8\?b\?([^?]*)\?=\s*/gi, (_, text) => Buffer.from(text, 'base64').toString('latin1'))
      keep({ channel: 'mail', to, id: header('Message-ID'), encrypted, subject: Buffer.from(subject, 'latin1').toString(), body: Buffer.from(body, 'base64').toString() })
      content = null
      to = []
      return say('250 kept')
    }
    const word = line.split(/[ :]/)[0].toUpperCase()
    if (word === 'EHLO') return say(encrypted ? '250-mail\r\n250 AUTH PLAIN' : '250-mail\r\n250 STARTTLS')
    if (word === 'STARTTLS' && !encrypted) {
      say('220 go')
      socket.removeAllListeners('data')
      return mail(new TLSSocket(socket, { isServer: true, secureContext: createSecureContext(pair) }), true)
    }
    if (word === 'AUTH') {
      const [, user, password] = Buffer.from(line.split(' ')[2], 'base64').toString().split('\0')
      signedIn = encrypted && user === 'pointer' && password === control().password
      return say(signedIn ? '235 ok' : '535 no')
    }
    if (word === 'QUIT') return socket.end('221 bye\r\n')
    if (!signedIn) return say('530 sign in first')
    if (word === 'RCPT') to.push(line.match(/<(.*)>/)[1])
    if (word === 'DATA') content = ''
    say(word === 'DATA' ? '354 go' : '250 ok')
  }
  socket.on('error', () => {})
  socket.on('data', chunk => {
    buffer += chunk
    for (let end; (end = buffer.indexOf('\r\n')) >= 0;) {
      const line = buffer.slice(0, end)
      buffer = buffer.slice(end + 2)
      handle(line)
    }
  })
}
listen(socket => {
  mail(socket, false)
  socket.write('220 mail\r\n')
}).listen(Number(SMTP_PORT))

serve(pair, async (req, res) => {
  let body = ''
  for await (const chunk of req) body += chunk
  const { token, slackError } = control()
  const answer = value => res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(value))
  if (req.url !== '/api/chat.postMessage' || req.headers.authorization !== 'Bearer ' + token) return answer({ ok: false, error: 'invalid_auth' })
  const { channel, text } = JSON.parse(body)
  keep({ channel: 'slack', to: [channel], refused: slackError ?? null, body: text })
  answer(slackError ? { ok: false, error: slackError } : { ok: true, channel, ts: String(Date.now() / 1000) })
}).listen(Number(SLACK_PORT))
process.on('SIGTERM', () => process.exit(0))
