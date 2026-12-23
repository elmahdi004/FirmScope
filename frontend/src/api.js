import { reactive } from 'vue'

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
export const TRIAGE = { open: 'Open', confirmed: 'Confirmed', false_positive: 'False positive', accepted: 'Risk accepted', fixed: 'Fixed' }
export const VERDICT = { reject: 'Reject', conditional: 'Accept with conditions', accept: 'Accept' }
export const STATUS = { queued: 'Waiting', running: 'Running', done: 'Finished', failed: 'Failed', cancelled: 'Stopped' }
export const meta = reactive({ stages: [], tools: {}, owasp: {}, etsi: {}, max_upload: 0, ready: false })

async function call(method, url, body) {
  let r
  try {
    r = await fetch(url, {
      method,
      headers: { 'X-FirmScope': '1', ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body && JSON.stringify(body),
    })
  } catch {
    throw new Error('The FirmScope server does not answer. Check that it is still running.')
  }
  const data = await r.json().catch(() => ({}))
  if (!r.ok) throw new Error(data.detail || `The server answered with error ${r.status}.`)
  return data
}
export const get = (u) => call('GET', u)
export const post = (u, b) => call('POST', u, b)
export const patch = (u, b) => call('PATCH', u, b)
export const del = (u) => call('DELETE', u)

export async function loadMeta() {
  if (!meta.ready) Object.assign(meta, await get('/api/meta'), { ready: true })
}

export function upload(file, params, onProgress) {
  const q = new URLSearchParams({ filename: file.name, ...params })
  const x = new XMLHttpRequest()
  const done = new Promise((resolve, reject) => {
    x.open('POST', `/api/scans?${q}`)
    x.setRequestHeader('X-FirmScope', '1')
    x.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded / e.total)
    x.onload = () => {
      let d = {}
      try { d = JSON.parse(x.responseText) } catch { /* not JSON */ }
      x.status < 300 ? resolve(d) : reject(new Error(d.detail || `The upload failed with error ${x.status}.`))
    }
    x.onerror = () => reject(new Error('The upload was interrupted.'))
    x.onabort = () => reject(new Error('The upload was cancelled.'))
    x.send(file)
  })
  return { done, abort: () => x.abort() }
}

export const size = (n) => {
  if (n == null) return '-'
  const u = ['B', 'KB', 'MB', 'GB']
  let i = 0
  while (n >= 1024 && i < 3) { n /= 1024; i++ }
  return `${i ? n.toFixed(1) : n} ${u[i]}`
}
export const date = (t) => t ? new Date(t * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '-'
export const seconds = (s) => s == null ? '' : s < 60 ? `${s.toFixed(1)} s` : `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`
export const hex = (n) => '0x' + n.toString(16).toUpperCase()
export const base = (p) => (p || '').split('/').pop()
