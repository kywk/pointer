// Minimal CONNECT proxy for the acceptance run. It logs each destination.
import { createServer } from 'node:http'
import { connect } from 'node:net'

createServer((_, res) => res.writeHead(405).end()).on('connect', (req, client, head) => {
  const [host, port] = req.url.split(':')
  console.log('CONNECT', req.url)
  const upstream = connect(Number(port), host, () => {
    client.write('HTTP/1.1 200 Connection Established\r\n\r\n')
    upstream.write(head)
    upstream.pipe(client).pipe(upstream)
  })
  upstream.on('error', () => client.destroy())
  client.on('error', () => upstream.destroy())
}).listen(3128)
process.on('SIGTERM', () => process.exit(0))
