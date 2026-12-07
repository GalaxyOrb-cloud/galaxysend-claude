// End-to-end encryption in the browser (Web Crypto). The server never sees the key or the PIN.
//
// Note:  AES-256-GCM with a fresh random key and 12-byte IV. Stored: base64url(iv || ciphertext+tag).
//        Plaintext v1: byte 1, then the text as UTF-8.
//        Plaintext v2 (note with a file): byte 2, 2-byte length, JSON file details, then the text.
//        The file itself is encrypted separately (public/js/files.js), with a key derived from this one.
// Link:  /n/<id>#<base64url key>. Browsers don't send the # part to any server.
// PIN:   proof = PBKDF2-SHA256(PIN, salt = raw key, 200 000 rounds, 256 bits). The server stores only
//        SHA-256(proof); without the link it can't even start guessing, and it allows 5 wrong tries.

const enc = new TextEncoder();
const dec = new TextDecoder();

export function toB64url(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromB64url(str) {
  const s = atob(str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}

export const newRawKey = () => crypto.getRandomValues(new Uint8Array(32));

export async function encryptNote(text, { rawKey = newRawKey(), file = null } = {}) {
  const raw = rawKey;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
  const body = enc.encode(text);
  let plain;
  if (file) {
    const meta = enc.encode(JSON.stringify(file));
    if (meta.length > 4000) throw new Error('file-details-too-long');
    plain = new Uint8Array(3 + meta.length + body.length);
    plain[0] = 2;
    new DataView(plain.buffer).setUint16(1, meta.length);
    plain.set(meta, 3);
    plain.set(body, 3 + meta.length);
  } else {
    plain = new Uint8Array(body.length + 1);
    plain[0] = 1;
    plain.set(body, 1);
  }
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv);
  out.set(ct, iv.length);
  return { rawKey: raw, keyB64: toB64url(raw), ciphertext: toB64url(out) };
}

/** Returns { text, file } where file is the sender's file details (name, type, size…) or null. */
export async function decryptNotePayload(keyB64, ciphertext) {
  const raw = fromB64url(keyB64);
  if (raw.length !== 32) throw new Error('bad-key');
  const data = fromB64url(ciphertext);
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
  const plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.slice(0, 12) }, key, data.slice(12)));
  if (plain[0] === 1) return { text: dec.decode(plain.subarray(1)), file: null };
  if (plain[0] === 2) {
    const len = new DataView(plain.buffer, plain.byteOffset).getUint16(1);
    const file = JSON.parse(dec.decode(plain.subarray(3, 3 + len)));
    return { text: dec.decode(plain.subarray(3 + len)), file };
  }
  throw new Error('bad-format');
}

export async function decryptNote(keyB64, ciphertext) {
  return (await decryptNotePayload(keyB64, ciphertext)).text;
}

export async function pinProof(rawKey, pin) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: rawKey, iterations: 200_000 }, base, 256);
  return toB64url(new Uint8Array(bits));
}

/** POST JSON to our own API. Returns { status, data }. */
export async function api(path, body, method = 'POST') {
  const res = await fetch(path, {
    method,
    headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin',
    cache: 'no-store',
  });
  let data = {};
  try {
    data = await res.json();
  } catch {
    data = {}; // log-ok: some answers (errors from the proxy) have no JSON body
  }
  return { status: res.status, data };
}

/** Sends a browser-side failure to the server log (no note contents, keys or PINs, ever). */
export function reportError(where, err) {
  console.error(where, err);
  fetch('/api/client-error', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ where, message: String(err?.message ?? err).slice(0, 300) }),
  }).catch(() => {}); // log-ok: reporting the error failed too; nothing more to do in the browser
}

export async function copyText(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    const old = button.textContent;
    button.textContent = 'Copied';
    setTimeout(() => (button.textContent = old), 1500);
  } catch {
    button.textContent = 'Select and copy it'; // log-ok: clipboard blocked by the browser; the text is still selectable
  }
}

export const show = (el, on = true) => (el.hidden = !on);
