// File encryption, upload and download, all in the browser.
//
// Key:    fileKey = HKDF-SHA256(link key, info "galaxysend-file-v1"), separate from the note's key.
// Chunks: the file is cut into FILE_CHUNK-byte chunks. Chunk i is AES-256-GCM encrypted with
//         IV = 8-byte random prefix || uint32(i), and additional data "gsf1" || uint32(i) || last-flag,
//         so chunks can't be reordered, dropped, duplicated or cut short without decryption failing.
// Upload: each encrypted chunk is one multipart part, PUT straight to storage with a signed link.
// Download: one streamed GET; chunks are decrypted as they arrive and written to disk.
import { api, fromB64url, toB64url } from './crypto.js';

export const FILE_CHUNK = 8 * 1024 * 1024; // must match src/config.js
export const TAG = 16;
/** Without a way to stream to disk, a file is held in memory: only up to this size. */
export const IN_MEMORY_LIMIT = 500 * 1024 * 1024; // must match src/config.js
const enc = new TextEncoder();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * PUTs one part. XMLHttpRequest (not fetch) because only it reports upload progress as bytes go out.
 * Resolves { ok, status, etag }; onBytes(sent) is called as the part uploads.
 */
function putPart(url, body, onBytes, signal) {
  if (typeof XMLHttpRequest === 'undefined') {
    return fetch(url, { method: 'PUT', body, signal }).then((r) => ({ ok: r.ok, status: r.status, etag: r.headers.get('ETag') }));
  }
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('PUT', url);
    xhr.upload.onprogress = (e) => onBytes?.(e.loaded);
    xhr.onload = () => resolve({ ok: xhr.status >= 200 && xhr.status < 300, status: xhr.status, etag: xhr.getResponseHeader('ETag') });
    xhr.onerror = () => reject(new Error('network error'));
    xhr.onabort = () => reject(new DOMException('cancelled', 'AbortError'));
    signal?.addEventListener('abort', () => xhr.abort(), { once: true });
    xhr.send(body);
  });
}

export const partCount = (size, chunk = FILE_CHUNK) => Math.max(1, Math.ceil(size / chunk));
export const encSizeOf = (size, chunk = FILE_CHUNK) => size + partCount(size, chunk) * TAG;

export async function fileKey(rawKey) {
  const base = await crypto.subtle.importKey('raw', rawKey, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode('galaxysend-file-v1') },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

function ivFor(prefix, i) {
  const iv = new Uint8Array(12);
  iv.set(prefix);
  new DataView(iv.buffer).setUint32(8, i);
  return iv;
}
function aadFor(i, last) {
  const a = new Uint8Array(9);
  a.set(enc.encode('gsf1'));
  new DataView(a.buffer).setUint32(4, i);
  a[8] = last ? 1 : 0;
  return a;
}

export async function encryptChunk(key, prefix, i, last, data) {
  return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: ivFor(prefix, i), additionalData: aadFor(i, last) }, key, data));
}
export async function decryptChunk(key, prefix, i, last, data) {
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ivFor(prefix, i), additionalData: aadFor(i, last) }, key, data));
}

/**
 * Encrypts and uploads a File (or Blob with .name). Returns { fileId, meta } where meta goes inside
 * the encrypted note. onProgress(doneBytes, totalBytes) is called as parts finish.
 */
export async function uploadFile(file, rawKey, { onProgress, signal, chunk = FILE_CHUNK, request = api } = {}) {
  const created = await request('/api/files', { size: file.size });
  if (created.status !== 201) throw Object.assign(new Error(created.data.error ?? `HTTP ${created.status}`), { code: created.data.error, data: created.data });
  const { fileId, partCount: parts, encSize } = created.data;
  if (parts !== partCount(file.size, chunk)) throw new Error('chunk-mismatch');
  try {
    const key = await fileKey(rawKey);
    const prefix = crypto.getRandomValues(new Uint8Array(8));
    const etags = new Array(parts);
    const urls = new Map();
    let next = 1;
    let done = 0;
    const inFlight = new Map(); // part number -> bytes sent so far
    const report = () => onProgress?.(done + [...inFlight.values()].reduce((a, b) => a + b, 0), encSize);

    const urlFor = async (n, fresh = false) => {
      if (fresh || !urls.has(n)) {
        const batch = [];
        for (let k = n; k < n + 10 && k <= parts; k += 1) if (fresh ? k === n : !urls.has(k)) batch.push(k);
        const r = await request(`/api/files/${fileId}/parts`, { parts: batch });
        if (r.status !== 200) throw Object.assign(new Error(r.data.error ?? `HTTP ${r.status}`), { code: r.data.error });
        for (const u of r.data.urls) urls.set(u.n, u.url);
      }
      const url = urls.get(n);
      urls.delete(n);
      return url;
    };

    const worker = async () => {
      for (let n = next++; n <= parts; n = next++) {
        const start = (n - 1) * chunk;
        const plain = new Uint8Array(await file.slice(start, Math.min(start + chunk, file.size)).arrayBuffer());
        const body = await encryptChunk(key, prefix, n - 1, n === parts, plain);
        for (let attempt = 0; ; attempt += 1) {
          if (signal?.aborted) throw new Error('cancelled');
          try {
            const res = await putPart(await urlFor(n, attempt > 0), body, (sent) => (inFlight.set(n, sent), report()), signal);
            if (res.ok && res.etag) {
              etags[n - 1] = res.etag;
              break;
            }
            inFlight.delete(n);
            if (attempt >= 4) throw new Error(`part ${n}: HTTP ${res.status}`);
          } catch (err) {
            inFlight.delete(n);
            if (signal?.aborted || attempt >= 4) throw err;
          }
          await sleep(1000 * 2 ** attempt);
        }
        inFlight.delete(n);
        done += body.length;
        report();
      }
    };
    await Promise.all([worker(), worker(), worker()]);
    const c = await request(`/api/files/${fileId}/complete`, { parts: etags.map((etag, i) => ({ n: i + 1, etag })) });
    if (c.status !== 200) throw Object.assign(new Error(c.data.error ?? `HTTP ${c.status}`), { code: c.data.error });
    return { fileId, meta: { n: file.name || 'file', t: file.type || 'application/octet-stream', s: file.size, c: chunk, p: toB64url(prefix) } };
  } catch (err) {
    request(`/api/files/${fileId}`, undefined, 'DELETE').catch(() => {}); // log-ok: the upload error itself is reported by the caller
    throw err;
  }
}

/** Decrypts a downloaded stream chunk by chunk. Throws on any change, missing or extra data. */
export async function* decryptStream(body, rawKey, meta, encSize) {
  const chunk = meta.c;
  const parts = partCount(meta.s, chunk);
  if (encSize !== encSizeOf(meta.s, chunk)) throw new Error('size-mismatch');
  const key = await fileKey(rawKey);
  const prefix = fromB64url(meta.p);
  const reader = body.getReader();
  let pieces = [];
  let have = 0;
  const take = (n) => {
    const out = new Uint8Array(n);
    let off = 0;
    while (off < n) {
      const p = pieces[0];
      const k = Math.min(p.length, n - off);
      out.set(p.subarray(0, k), off);
      off += k;
      if (k === p.length) pieces.shift();
      else pieces[0] = p.subarray(k);
    }
    have -= n;
    return out;
  };
  try {
    for (let i = 0; i < parts; i += 1) {
      const need = i < parts - 1 ? chunk + TAG : encSize - (parts - 1) * (chunk + TAG);
      while (have < need) {
        const { value, done } = await reader.read();
        if (done) throw new Error('truncated');
        pieces.push(value);
        have += value.length;
      }
      yield await decryptChunk(key, prefix, i, i === parts - 1, take(need));
    }
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value.length) throw new Error('too-long');
    }
    if (have) throw new Error('too-long');
  } finally {
    reader.releaseLock();
    pieces = [];
  }
}

/** The service worker that streams downloads to disk where the browser has no save dialog API. */
export async function registerDownloadWorker() {
  if (!('serviceWorker' in navigator)) return null;
  try {
    const reg = await navigator.serviceWorker.register('/sw.js', { scope: '/dl/' });
    const sw = reg.active ?? reg.installing ?? reg.waiting;
    if (!sw) return null;
    if (sw.state !== 'activated') {
      await new Promise((resolve) => {
        const t = setTimeout(resolve, 5000);
        sw.addEventListener('statechange', () => sw.state === 'activated' && (clearTimeout(t), resolve()));
      });
    }
    return reg.active ? reg : null;
  } catch {
    return null; // log-ok: private windows and some browsers refuse service workers; the page falls back
  }
}

/** Files up to this size are saved from memory when there's no save dialog: simplest and most reliable. */
const SMALL_FILE = 100 * 1024 * 1024;

/** How this browser will save a file of `size` bytes: 'picker', 'memory', 'worker' or null (can't). */
export function saveMethod(size, workerReg) {
  if (typeof window.showSaveFilePicker === 'function') return 'picker';
  if (size <= SMALL_FILE) return 'memory';
  if (workerReg?.active) return 'worker';
  return size <= IN_MEMORY_LIMIT ? 'memory' : null;
}

/**
 * Downloads, decrypts and saves the file. For 'picker', call it straight from the click handler:
 * the save dialog must open while the click still counts.
 */
export async function downloadFile({ url, encSize, rawKey, meta, method, workerReg, onProgress }) {
  let handle;
  if (method === 'picker') handle = await window.showSaveFilePicker({ suggestedName: meta.n });
  const res = await fetch(url);
  if (!res.ok || !res.body) throw new Error(`download HTTP ${res.status}`);
  const chunks = decryptStream(res.body, rawKey, meta, encSize);
  let done = 0;
  const tick = (n) => onProgress?.((done += n), meta.s);

  if (method === 'picker') {
    const w = await handle.createWritable();
    try {
      for await (const c of chunks) {
        await w.write(c);
        tick(c.length);
      }
      await w.close();
    } catch (err) {
      await w.abort().catch(() => {}); // log-ok: removing the half-written file; the error is rethrown
      throw err;
    }
    return;
  }

  if (method === 'memory') {
    const parts = [];
    for await (const c of chunks) {
      parts.push(c);
      tick(c.length);
    }
    const href = URL.createObjectURL(new Blob(parts, { type: 'application/octet-stream' }));
    const a = document.createElement('a');
    a.href = href;
    a.download = meta.n;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(href), 60_000);
    return;
  }

  // Service worker: it answers a hidden frame's request with a stream that pulls from here.
  const sw = workerReg.active;
  const id = toB64url(crypto.getRandomValues(new Uint8Array(16)));
  const channel = new MessageChannel();
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('download worker did not answer')), 5000);
    channel.port1.onmessage = (e) => e.data === 'ready' && (clearTimeout(timer), resolve());
    sw.postMessage({ type: 'gs-download', id, name: meta.n, size: meta.s }, [channel.port2]);
  });
  const keepAlive = setInterval(() => sw.postMessage({ type: 'gs-ping' }), 10_000);
  try {
    await new Promise((resolve, reject) => {
      // If the browser never starts the download, don't hang: fail with a clear error.
      const firstPull = setTimeout(() => reject(new Error('download worker did not start')), 20_000);
      channel.port1.onmessage = async (e) => {
        if (e.data === 'cancel') return reject(new Error('cancelled'));
        if (e.data !== 'pull') return;
        clearTimeout(firstPull);
        try {
          const { value, done: finished } = await chunks.next();
          if (finished) {
            channel.port1.postMessage({ done: true });
            resolve();
          } else {
            tick(value.length);
            channel.port1.postMessage({ chunk: value }, [value.buffer]);
          }
        } catch (err) {
          channel.port1.postMessage({ error: err.message });
          reject(err);
        }
      };
      const frame = document.createElement('iframe');
      frame.hidden = true;
      frame.src = `/dl/${id}/${encodeURIComponent(meta.n)}`;
      document.body.append(frame);
      setTimeout(() => frame.remove(), 24 * 3600_000);
    });
  } finally {
    clearInterval(keepAlive);
  }
}

export function formatBytes(n) {
  if (n < 1024) return `${n} bytes`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = n / 1024;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024;
    u += 1;
  }
  return `${v >= 100 ? Math.round(v) : v.toFixed(1)} ${units[u]}`;
}
