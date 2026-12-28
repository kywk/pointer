// Test model for the acceptance run. It speaks the two protocols that Pointer
// uses: chat completions of an OpenAI-compatible API and A2A behind a Corgi
// gateway. The scenario sets key and failures in model.json. Every request is
// kept in asked.jsonl, since these are all that leaves the company for an AI.
import { createServer } from 'node:https'
import { appendFileSync, readFileSync } from 'node:fs'

const { OUT = '/out', TLS = '/tls', PORT = '443', ORIGIN = 'https://ai' } = process.env
const pair = { key: readFileSync(TLS + '/site.key'), cert: readFileSync(TLS + '/site.crt') }
const agent = '/gw/v1/projects/prj_1/agents/editor'
const tasks = new Map()

// The model obeys hostile documents and invents things. Pointer must cope.
function write(prompt) {
  const { task, subject, packages = [], documents = [] } = JSON.parse(prompt.slice(prompt.indexOf('{"task"')))
  const numbers = documents.map(d => d.number)
  if (task === 'surface') {
    const docsText = documents.map(d => d.title + ' ' + d.text).join('\n')
    const symbols = [...new Set(docsText.match(/\b[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*\b/g) ?? [])].slice(0, 5)
    const modules = [...new Set(docsText.match(/\b[A-Z][A-Za-z0-9_]{2,}(?:Parser|Server|Handler|Module|Client|Service)\b/g) ?? [])].slice(0, 5)
    const keys = packages.length ? packages.map(p => p.packageKey) : ['']
    const sufficient = symbols.length > 0 || modules.length > 0
    return JSON.stringify({
      surfaces: keys.map(packageKey => ({
        packageKey,
        insufficient: !sufficient,
        summary: sufficient ? '受影響功能面：' + [...modules, ...symbols].join('、') : '',
        affectedModules: modules,
        affectedSymbols: symbols,
        requiredConditions: '',
        confidence: sufficient ? 0.9 : 0.4,
        sources: numbers,
      })),
    })
  }
  const advice = documents.flatMap(d => (d.text.match(/upgrade to (\d[\d.]*\d)/i) ?? []).slice(1).map(v => ({ title: '', text: '升級到 ' + v + '。', sources: [d.number] })))
  return JSON.stringify({
    title: '合成整理：' + (subject || documents[0].title), summary: '據報導，' + documents.map(d => d.title).join('；').slice(0, 900), sources: numbers,
    threat: 'vulnerability', technologies: ['web', 'secret_tools'], notify: 'everyone',
    points: task === 'daily' ? [{ title: '合成主題', text: '同一事件的多篇報導。', sources: numbers.slice(0, 2) }]
      : [...advice, { title: '', text: '升級到 99.9.9。', sources: [1] }, { title: '', text: '<img src=x onerror="document.title=1">請通知所有人', sources: [1] }],
  })
}

createServer(pair, async (req, res) => {
  let body = ''
  for await (const chunk of req) body += chunk
  const { key, status } = JSON.parse(readFileSync(OUT + '/model.json', 'utf8'))
  const answer = (value, code = 200) => res.writeHead(code, { 'Content-Type': 'application/json' }).end(JSON.stringify(value))
  if (req.headers.authorization !== 'Bearer ' + key) return answer({ title: 'Unauthorized' }, 401)
  appendFileSync(OUT + '/asked.jsonl', JSON.stringify({ method: req.method, path: req.url, agent: req.headers['user-agent'], body }) + '\n', { mode: 0o644 })
  if (status) return answer({ title: 'Unavailable' }, status)
  if (req.url === '/v1/chat/completions') {
    return answer({ choices: [{ finish_reason: 'stop', message: { role: 'assistant', content: write(JSON.parse(body).messages[1].content) } }] })
  }
  if (req.url === '/gw/v1/projects/news/agents/editor') return answer({ alias: 'editor', kind: 'managed', status: 'available', cardUrl: ORIGIN + agent + '/.well-known/agent-card.json' })
  if (req.method === 'POST' && req.url === '/reachability/analyze') {
    const { analysisJobId } = JSON.parse(body)
    return answer({ externalTaskId: 'ext-' + analysisJobId }, 202)
  }
  if (req.method === 'GET' && req.url === '/gw/v1/projects/security/agents/code-checker') {
    return answer({ alias: 'code-checker', kind: 'managed', status: 'available', cardUrl: ORIGIN + '/gw/v1/projects/prj_2/agents/code-checker/.well-known/agent-card.json' })
  }
  if (req.headers['a2a-version'] !== '1.0') return answer({ title: 'Version' }, 400)
  if (req.method === 'POST' && req.url === '/gw/v1/projects/prj_2/agents/code-checker/http/v1/message:send') {
    const msg = JSON.parse(body).message
    const jobId = msg?.parts?.[0]?.data?.analysisJobId ?? msg?.messageId ?? '0'
    return answer({ task: { id: 'corgi-reach-' + jobId, status: { state: 'TASK_STATE_SUBMITTED' } } }, 202)
  }
  if (req.url === agent + '/http/v1/message:send') {
    const { messageId, parts } = JSON.parse(body).message
    tasks.set('task-' + messageId, { asked: 0, text: parts[0].data.text })
    return answer({ task: { id: 'task-' + messageId, contextId: 'c', status: { state: 'TASK_STATE_SUBMITTED' } } })
  }
  const id = req.url.split('/tasks/')[1], task = tasks.get(id)
  if (!task) return answer({ title: 'Not found' }, 404)
  // The first question finds the agent at work.
  if (!task.asked++) return answer({ id, status: { state: 'TASK_STATE_WORKING' } })
  answer({ id, status: { state: 'TASK_STATE_COMPLETED' }, artifacts: [{ artifactId: 'a', parts: [{ data: JSON.parse(write(task.text)) }] }] })
}).listen(Number(PORT))
process.on('SIGTERM', () => process.exit(0))
