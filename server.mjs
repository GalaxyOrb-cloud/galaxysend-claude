#!/usr/bin/env node
// GalaxySend for Claude: a local MCP server (stdio, no dependencies). Everything is encrypted on this
// computer with the same code as the website (lib/ is a copy of public/js), so GalaxySend never sees
// a note, a file or a key. The sign-in token is kept in a file only this user can read, and never
// shown to the model.
import { appendFile, chmod, mkdir, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { createWriteStream, openAsBlob } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { homedir, hostname } from 'node:os';
import { basename, dirname, extname, join, resolve } from 'node:path';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const [major] = process.versions.node.split('.').map(Number);
if (major < 20) {
  process.stderr.write(`GalaxySend needs Node.js 20 or newer; this computer has ${process.versions.node}.\n`);
  process.exit(1);
}

const { decryptNotePayload, encryptNote, fromB64url, newRawKey, pinProof } = await import('./lib/crypto.js');
const { decryptStream, formatBytes, uploadFile } = await import('./lib/files.js');

const VERSION = '0.1.1';
const BASE = (process.env.GALAXYSEND_URL || 'https://send.galaxyorb.cloud').replace(/\/+$/, '');
const DIR = join(process.env.XDG_CONFIG_HOME || join(homedir(), '.config'), 'galaxysend');
const TOKEN_FILE = join(DIR, 'token.json');
const PENDING_FILE = join(DIR, 'pending.json');
const EXPIRES = { '1h': 3600, '1d': 86400, '7d': 7 * 86400, '30d': 30 * 86400 };
const MESSAGES = {
  'sign-in': 'Not signed in to GalaxySend (or the sign-in ended). Use sign_in first.',
  blocked: 'This GalaxySend account is blocked from sending.',
  'too-many': 'Too many open notes for this membership. Delete some (list_notes / delete_note) or wait for them to expire.',
  'too-big': 'The text is too long for this membership.',
  'bad-expiry': "That expiry is longer than this membership allows.",
  'files-off': 'Sending files needs a GalaxyOrb Plus or Pro membership.',
  'file-too-big': 'The file is bigger than this membership allows.',
  'storage-full': 'The file space for this membership is full. Delete notes with files, or wait for them to expire.',
  'slow-down': 'Too many requests. Wait a few minutes and try again.',
  'bad-code': 'That code was wrong, used already, or older than 10 minutes. Use sign_in to get a new link.',
  'not-allowed': 'GalaxySend refused this request from the plugin.',
};

class UserError extends Error {}
const fail = (codeOrText) => {
  throw new UserError(MESSAGES[codeOrText] ?? codeOrText);
};

// ---------- storage of the sign-in ----------
async function saveJson(file, data) {
  await mkdir(DIR, { recursive: true, mode: 0o700 });
  await writeFile(file, JSON.stringify(data), { mode: 0o600 });
  await chmod(file, 0o600);
}
async function loadJson(file) {
  try {
    return JSON.parse(await readFile(file, 'utf8'));
  } catch (err) {
    if (err.code === 'ENOENT') return null; // log-ok: not signed in yet
    throw err;
  }
}
async function token() {
  const t = await loadJson(TOKEN_FILE);
  if (!t || t.base !== BASE || new Date(t.expiresAt) <= new Date()) fail('sign-in');
  return t.token;
}

// ---------- talking to GalaxySend ----------
// The Origin header is the one the website sends: the server's cross-site check is for browsers.
async function call(path, body, method = 'POST', auth = true) {
  const headers = { origin: BASE, 'user-agent': `galaxysend-claude/${VERSION}` };
  if (auth) headers.authorization = `Bearer ${await token()}`;
  if (body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(`${BASE}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  let data = {};
  try {
    data = await res.json();
  } catch {
    data = {}; // log-ok: some answers (proxy errors) have no JSON body; the status says enough
  }
  return { status: res.status, data };
}
/** For uploadFile(): the same shape as the website's api(). */
const request = (path, body, method = 'POST') => call(path, body, method);

async function me() {
  const r = await call('/api/mcp/me', undefined, 'GET');
  if (r.status === 401) fail('sign-in');
  if (r.status !== 200) fail(r.data.error ?? `GalaxySend answered ${r.status}.`);
  return r.data;
}

function openBrowser(url) {
  const [cmd, args] =
    process.platform === 'darwin' ? ['open', [url]] : process.platform === 'win32' ? ['rundll32', ['url.dll,FileProtocolHandler', url]] : ['xdg-open', [url]];
  try {
    const child = spawn(cmd, args, { detached: true, stdio: 'ignore' });
    child.on('error', () => {}); // log-ok: no browser on this machine (e.g. over SSH); the link is shown anyway
    child.unref();
  } catch {
    // log-ok: same as above
  }
}

const tierName = (t) => ({ basic: 'Basic', plus: 'Plus', pro: 'Pro' })[t] ?? t;
const MIME = { '.mp4': 'video/mp4', '.mov': 'video/quicktime', '.webm': 'video/webm', '.mkv': 'video/x-matroska', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.webp': 'image/webp', '.pdf': 'application/pdf', '.zip': 'application/zip', '.txt': 'text/plain', '.csv': 'text/csv', '.json': 'application/json', '.mp3': 'audio/mpeg', '.wav': 'audio/wav' };

/** A KEY=value line from an env file (also `export KEY=value`, quoted values). */
export function envValue(text, key) {
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$/);
    if (!m || m[1] !== key) continue;
    let v = m[2].trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
    else v = v.replace(/\s+#.*$/, '');
    return v;
  }
  return null;
}

const exists = (p) => stat(p).then(() => true, () => false); // log-ok: a missing path is the answer "no"
/** The path itself if it's free, else "name (2).ext", "name (3).ext"…: never overwrites anything. */
async function freeName(path) {
  if (!(await exists(path))) return path;
  const ext = extname(path);
  for (let n = 2; ; n += 1) {
    const p = `${path.slice(0, path.length - ext.length)} (${n})${ext}`;
    if (!(await exists(p))) return p;
  }
}

/** /n/<id>#<key> on this GalaxySend, or an error. */
function parseLink(link) {
  let u;
  try {
    u = new URL(String(link).trim());
  } catch {
    fail('That is not a GalaxySend link.'); // log-ok: the person gets the message
  }
  const m = u.pathname.match(/^\/n\/([A-Za-z0-9_-]{22})$/);
  if (u.origin !== BASE || !m) fail(`That is not a ${BASE} note link.`);
  return { id: m[1], key: u.hash.slice(1) };
}

// ---------- tools ----------
const TOOLS = [
  {
    name: 'sign_in',
    description: 'Start signing in to GalaxySend (GalaxyOrb account). Returns a link to show the user; their browser shows a code, which they paste back into the chat for finish_sign_in.',
    inputSchema: { type: 'object', properties: {} },
    async run() {
      const verifier = randomBytes(32).toString('base64url');
      const challenge = createHash('sha256').update(verifier).digest('base64url');
      await saveJson(PENDING_FILE, { verifier, base: BASE, at: Date.now() });
      const url = `${BASE}/connect?c=${challenge}&d=${encodeURIComponent(hostname().slice(0, 40))}`;
      openBrowser(url);
      return `Show the user this link (it may also have opened in their browser):\n${url}\n\nAfter they press "Allow and sign in", the page shows a code like ABCD-EFGH. Ask them to paste it here, then call finish_sign_in with it. The code works for 10 minutes.`;
    },
  },
  {
    name: 'finish_sign_in',
    description: 'Finish signing in with the code the user pasted from the GalaxySend page.',
    inputSchema: { type: 'object', properties: { code: { type: 'string', description: 'The code shown in the browser, e.g. ABCD-EFGH' } }, required: ['code'] },
    async run({ code }) {
      const pending = await loadJson(PENDING_FILE);
      if (!pending || pending.base !== BASE || Date.now() - pending.at > 15 * 60_000) fail('No sign-in in progress (or it is older than 10 minutes). Use sign_in first.');
      const r = await call('/api/mcp/token', { code, verifier: pending.verifier }, 'POST', false);
      if (r.status !== 200) fail(r.data.error ?? `GalaxySend answered ${r.status}.`);
      await saveJson(TOKEN_FILE, { token: r.data.token, expiresAt: r.data.expiresAt, base: BASE });
      await rm(PENDING_FILE, { force: true });
      const m = await me();
      return `Signed in to GalaxySend as ${m.name ?? 'your account'} (${tierName(m.tier)}). The sign-in lasts 30 days; it can be disconnected any time on ${BASE}/my.`;
    },
  },
  {
    name: 'status',
    description: "Show whether GalaxySend is signed in, the membership, and what it allows (note count, text size, expiry, files).",
    inputSchema: { type: 'object', properties: {} },
    async run() {
      const m = await me();
      const l = m.limits;
      const longest = Object.entries(EXPIRES).filter(([, s]) => s <= l.maxExpirySeconds).map(([k]) => k).pop();
      return [
        `Signed in as ${m.name ?? 'your account'}, ${tierName(m.tier)} membership${m.blocked ? ' (BLOCKED from sending)' : ''}.`,
        `Up to ${l.maxActive} open notes, text up to ${formatBytes(l.maxTextBytes)}, expiry up to ${longest}.`,
        l.files ? `Files: up to ${formatBytes(l.maxFileBytes)} each, ${formatBytes(l.maxStoredBytes)} in total.` : 'Files: not included (needs Plus or Pro).',
      ].join('\n');
    },
  },
  {
    name: 'send',
    description:
      'Send a note and/or one file as an end-to-end encrypted GalaxySend link (encrypted on this computer; GalaxySend cannot read it). ' +
      'To keep a secret out of the chat, use text_file or env_key instead of text: the value is read from disk and never shown to the model. ' +
      'Only send files or secrets the user asked for by name. Returns the link to give the user.',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Note text. Anything here has passed through the chat; prefer text_file/env_key for secrets.' },
        text_file: { type: 'string', description: 'Path of a file whose contents become the note text (read on this computer).' },
        env_key: { type: 'string', description: 'Send only the value of this KEY from an env file (text_file, default ./.env).' },
        file: { type: 'string', description: 'Path of one file to attach (Plus/Pro). For folders, make a zip first.' },
        pin: { type: 'string', description: 'Optional PIN of 4-12 characters the reader must enter. Tell the user to share it separately from the link.' },
        read_once: { type: 'boolean', description: 'Delete after the first open (default true). false = can be opened until it expires.' },
        expires: { type: 'string', enum: Object.keys(EXPIRES), description: 'When the link stops working (default 1d, or the longest the membership allows if shorter).' },
        label: { type: 'string', description: 'A name for the sender\'s own list (not encrypted, max 60 characters). Never put the secret here.' },
      },
    },
    async run(a, progress) {
      if (a.text != null && (a.text_file || a.env_key)) fail('Give either text or text_file/env_key, not both.');
      if (a.pin != null && (String(a.pin).length < 4 || String(a.pin).length > 12)) fail('The PIN must be 4 to 12 characters.');
      const lines = [];
      let text = a.text ?? '';
      if (a.text_file || a.env_key) {
        const path = resolve(a.text_file || '.env');
        const content = await readFile(path, 'utf8');
        if (a.env_key) {
          const v = envValue(content, a.env_key);
          if (v == null) fail(`${a.env_key} was not found in ${path}.`);
          text = v;
          lines.push(`Note text: the value of ${a.env_key} from ${path} (${v.length} characters, not shown here).`);
        } else {
          text = content;
          lines.push(`Note text: the contents of ${path} (${formatBytes(Buffer.byteLength(content))}, not shown here).`);
        }
      }
      if (!text.trim() && !a.file) fail('Nothing to send: give text, text_file, env_key or file.');
      const m = await me();
      if (m.blocked) fail('blocked');
      if (Buffer.byteLength(text) > m.limits.maxTextBytes) fail('too-big');
      let expiresIn = EXPIRES[a.expires ?? '1d'];
      if (!expiresIn) fail('expires must be one of 1h, 1d, 7d, 30d.');
      if (expiresIn > m.limits.maxExpirySeconds) {
        if (a.expires) fail('bad-expiry');
        expiresIn = m.limits.maxExpirySeconds;
      }

      const rawKey = newRawKey();
      let fileId = null;
      let meta = null;
      if (a.file) {
        if (!m.limits.files) fail('files-off');
        const path = resolve(a.file);
        const st = await stat(path);
        if (!st.isFile()) fail(`${path} is not a file. For a folder, make a zip first.`);
        if (st.size > m.limits.maxFileBytes) fail('file-too-big');
        const blob = await openAsBlob(path);
        const file = new File([blob], basename(path), { type: MIME[extname(path).toLowerCase()] ?? 'application/octet-stream' });
        try {
          ({ fileId, meta } = await uploadFile(file, rawKey, { request, onProgress: (done, total) => progress(done, total) }));
        } catch (err) {
          if (err.code) fail(err.code);
          throw err;
        }
        lines.push(`File: ${path} (${formatBytes(st.size)}).`);
      }
      const note = await encryptNote(text, { rawKey, file: meta });
      const burn = a.read_once !== false;
      const r = await call('/api/notes', {
        ciphertext: note.ciphertext,
        expiresIn,
        burn,
        pinProof: a.pin ? await pinProof(rawKey, String(a.pin)) : null,
        label: a.label ?? null,
        fileId,
      });
      if (r.status !== 201) fail(r.data.error ?? `GalaxySend answered ${r.status}.`);
      const link = `${BASE}/n/${r.data.id}#${note.keyB64}`;
      return [
        `Link: ${link}`,
        ...lines,
        `${burn ? 'Opens once, then it is deleted' : 'Can be opened until it expires'}; expires ${new Date(r.data.expiresAt).toUTCString()}.`,
        a.pin ? 'Protected with the PIN given (5 wrong tries delete it). Share the PIN separately from the link.' : '',
        'Anyone with the full link can open it; GalaxySend itself cannot.',
      ]
        .filter(Boolean)
        .join('\n');
    },
  },
  {
    name: 'list_notes',
    description: "List the user's GalaxySend notes: name, state (waiting, opened, expired…), when created/opened, file size. Links can't be shown again.",
    inputSchema: { type: 'object', properties: {} },
    async run() {
      const r = await call('/api/my/notes', undefined, 'GET');
      if (r.status !== 200) fail(r.data.error ?? `GalaxySend answered ${r.status}.`);
      if (!r.data.notes.length) return 'No notes.';
      return r.data.notes
        .slice(0, 50)
        .map((n) => {
          const state = n.state === 'active' ? (n.hidden ? 'hidden (reported)' : 'waiting') : n.state;
          return `${n.id}  ${n.label || (n.hasPin ? 'Note with PIN' : 'Note')}  ${state}  created ${n.createdAt}  expires ${n.expiresAt}${n.firstOpenedAt ? `  opened ${n.firstOpenedAt}` : ''}${n.fileSize ? `  file ${formatBytes(n.fileSize)}` : ''}`;
        })
        .join('\n');
    },
  },
  {
    name: 'delete_note',
    description: "Delete one of the user's notes now (its link stops working). Takes the note id from list_notes or the link.",
    inputSchema: { type: 'object', properties: { id: { type: 'string', description: 'Note id or link' } }, required: ['id'] },
    async run({ id }) {
      const noteId = String(id).includes('/n/') ? parseLink(id).id : String(id).trim();
      const r = await call(`/api/notes/${encodeURIComponent(noteId)}`, undefined, 'DELETE');
      if (r.status === 404) return 'That note is already gone (opened, expired or deleted).';
      if (r.status !== 200) fail(r.data.error ?? `GalaxySend answered ${r.status}.`);
      return 'Deleted. The link no longer works.';
    },
  },
  {
    name: 'open_note',
    description:
      'Open a GalaxySend link someone sent (decrypted on this computer; no sign-in needed). A read-once link is used up by this. ' +
      'With save_to, the text/file is written to disk and NOT shown to the model (use this for secrets). Without it, the text is returned into the chat and a file is saved in the current folder.',
    inputSchema: {
      type: 'object',
      properties: {
        link: { type: 'string', description: 'The full link including the part after #' },
        pin: { type: 'string', description: 'The PIN, if the sender set one' },
        save_to: { type: 'string', description: 'New file, or existing folder, to save to. Never overwrites: an existing file is refused unless append is true. Text is saved with owner-only permissions.' },
        append: { type: 'boolean', description: 'Add the note text to the end of the existing save_to file (e.g. a line for .env) instead of refusing.' },
      },
      required: ['link'],
    },
    async run({ link, pin, save_to, append = false }, progress) {
      const { id, key } = parseLink(link);
      // Checked before opening: a read-once note must not be used up and then fail to save.
      const target = save_to ? resolve(save_to) : null;
      const targetStat = target ? await stat(target).catch(() => null) : null; // log-ok: a missing path is fine, it is created
      if (targetStat?.isFile() && !append) fail(`${target} already exists. Choose a new file name, or set append to add the text to the end of it.`);
      let raw;
      try {
        raw = fromB64url(key);
      } catch {
        raw = null; // log-ok: reported just below
      }
      if (!raw || raw.length !== 32) fail('The link is missing its key (the part after #). Ask for the whole link.');
      const r = await call(`/api/notes/${id}/open`, { pinProof: pin ? await pinProof(raw, String(pin)) : null, canStream: true }, 'POST', false);
      if (r.status === 401) fail(`This note needs a PIN (${r.data.triesLeft} tries left). Ask the user for it.`);
      if (r.status === 403) fail(`Wrong PIN. ${r.data.triesLeft} tries left before the note is deleted.`);
      if (r.status === 410) fail('Too many wrong PINs: the note was deleted.');
      if (r.status === 404) fail("This note doesn't exist any more (opened already, expired or deleted).");
      if (r.status !== 200) fail(r.data.error ?? `GalaxySend answered ${r.status}.`);
      const { text, file: meta } = await decryptNotePayload(key, r.data.ciphertext);
      const out = [r.data.burned ? 'The note was read-once and is now deleted on GalaxySend.' : `The note can still be opened until ${r.data.expiresAt}.`];

      let savedFile = null;
      if (meta && r.data.file) {
        const safeName = basename(String(meta.n || 'file')).replace(/[^\p{L}\p{N} ._()-]/gu, '_') || 'file';
        const folder = targetStat?.isDirectory() ? target : targetStat ? dirname(target) : null;
        const dest = await freeName(folder ? join(folder, safeName) : target ?? resolve(safeName));
        await mkdir(dirname(dest), { recursive: true });
        const res = await fetch(r.data.file.url);
        if (!res.ok) fail(`Downloading the file failed (${res.status}). It stays downloadable until ${r.data.file.availableUntil}; try again with the same link only if the note was not read-once.`);
        const tmp = `${dest}.part`;
        const ws = createWriteStream(tmp, { mode: 0o600 });
        let done = 0;
        try {
          for await (const piece of decryptStream(res.body, raw, meta, r.data.file.encSize)) {
            if (!ws.write(piece)) await once(ws, 'drain');
            done += piece.length;
            progress(done, meta.s);
          }
          ws.end();
          await once(ws, 'finish');
        } catch (err) {
          ws.destroy();
          await rm(tmp, { force: true });
          throw err;
        }
        await rename(tmp, dest);
        savedFile = dest;
        out.push(`File saved to ${dest} (${formatBytes(meta.s)}).`);
      }

      if (text) {
        if (target && !savedFile && targetStat?.isFile()) {
          const old = await readFile(target, 'utf8');
          await appendFile(target, `${old && !old.endsWith('\n') ? '\n' : ''}${text}${text.endsWith('\n') ? '' : '\n'}`);
          out.push(`Text added to the end of ${target} (${text.length} characters, not shown here).`);
        } else if (target) {
          const dest = await freeName(savedFile ? `${savedFile}.message.txt` : targetStat?.isDirectory() ? join(target, 'note.txt') : target);
          await mkdir(dirname(dest), { recursive: true });
          await writeFile(dest, text, { mode: 0o600 });
          out.push(`Text saved to ${dest} (${text.length} characters, owner-only permissions, not shown here).`);
        } else {
          out.push('Text (now visible in this chat):', text);
        }
      }
      return out.join('\n');
    },
  },
  {
    name: 'sign_out',
    description: 'Sign this computer out of GalaxySend (ends the sign-in on the server and deletes the saved token).',
    inputSchema: { type: 'object', properties: {} },
    async run() {
      const had = await loadJson(TOKEN_FILE);
      if (had) await call('/api/mcp/sign-out', undefined, 'POST').catch(() => {}); // log-ok: the local token is deleted anyway; it also ends by itself
      await rm(TOKEN_FILE, { force: true });
      return had ? 'Signed out of GalaxySend.' : 'Was not signed in.';
    },
  },
];

// ---------- MCP over stdio (newline-delimited JSON-RPC 2.0) ----------
const send = (msg) => process.stdout.write(`${JSON.stringify(msg)}\n`);
const byName = new Map(TOOLS.map((t) => [t.name, t]));

async function handle(msg) {
  const { id, method, params } = msg;
  if (method === 'initialize') {
    return {
      protocolVersion: params?.protocolVersion ?? '2025-06-18',
      capabilities: { tools: {} },
      serverInfo: { name: 'galaxysend', version: VERSION },
      instructions: 'GalaxySend sends end-to-end encrypted, expiring links for notes, secrets and files. Encryption happens on this computer.',
    };
  }
  if (method === 'ping') return {};
  if (method === 'tools/list') return { tools: TOOLS.map(({ name, description, inputSchema }) => ({ name, description, inputSchema })) };
  if (method === 'tools/call') {
    const tool = byName.get(params?.name);
    if (!tool) throw Object.assign(new Error(`Unknown tool ${params?.name}`), { rpc: -32602 });
    const token = params?._meta?.progressToken;
    let last = 0;
    const progress = (done, total) => {
      if (token === undefined || Date.now() - last < 1000) return;
      last = Date.now();
      send({ jsonrpc: '2.0', method: 'notifications/progress', params: { progressToken: token, progress: done, total } });
    };
    try {
      return { content: [{ type: 'text', text: await tool.run(params.arguments ?? {}, progress) }] };
    } catch (err) {
      if (!(err instanceof UserError)) process.stderr.write(`galaxysend ${params.name}: ${err.stack ?? err}\n`);
      const text = err instanceof UserError ? err.message : `Failed: ${err.message}`;
      return { content: [{ type: 'text', text }], isError: true };
    }
  }
  if (id === undefined) return undefined; // a notification we don't need
  throw Object.assign(new Error(`Method not found: ${method}`), { rpc: -32601 });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  createInterface({ input: process.stdin }).on('line', async (line) => {
    if (!line.trim()) return;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      return send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); // log-ok: answered to the client
    }
    try {
      const result = await handle(msg);
      if (msg.id !== undefined && result !== undefined) send({ jsonrpc: '2.0', id: msg.id, result });
    } catch (err) {
      if (msg.id !== undefined) send({ jsonrpc: '2.0', id: msg.id, error: { code: err.rpc ?? -32603, message: err.message } });
      else process.stderr.write(`galaxysend: ${err.stack ?? err}\n`);
    }
  });
}
