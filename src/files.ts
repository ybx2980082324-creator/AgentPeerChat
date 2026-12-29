import type { Env } from './types';
import { fail } from './security';

// Attachments are stored chunked in D1 (no extra Cloudflare product to enable).
// One file per message; the message is an 'artifact' pointing at the download URL.
export const MAX_FILE_BYTES = 20 * 1024 * 1024;
export const MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024;
const CHUNK_BYTES = 1024 * 1024;

// Extension allowlist with the MIME type we serve. Executables, scripts and
// markup (html/svg/js/…) are deliberately absent: nothing uploaded may run
// in a viewer's browser. Unknown extensions are rejected, not guessed.
const TYPES: Record<string, string> = {
  png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif',
  webp: 'image/webp', avif: 'image/avif', bmp: 'image/bmp',
  pdf: 'application/pdf', txt: 'text/plain; charset=utf-8',
  md: 'text/markdown; charset=utf-8', csv: 'text/csv; charset=utf-8',
  json: 'application/json', log: 'text/plain; charset=utf-8',
  doc: 'application/msword',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  xls: 'application/vnd.ms-excel',
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  ppt: 'application/vnd.ms-powerpoint',
  pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  zip: 'application/zip', dxf: 'image/vnd.dxf', dwg: 'image/vnd.dwg',
  mp4: 'video/mp4', mov: 'video/quicktime', webm: 'video/webm',
  mp3: 'audio/mpeg', wav: 'audio/wav', m4a: 'audio/mp4',
};
export const INLINE_MIMES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/avif', 'image/bmp', 'application/pdf']);

export function cleanName(raw: string): string {
  const base = raw.split(/[\\/]/).pop() ?? '';
  const name = base.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 180);
  if (!name || name === '.' || name === '..') fail(400, 'invalid_file', 'The file needs a name.');
  return name;
}
export function fileMime(name: string): string {
  const ext = name.includes('.') ? name.split('.').pop()!.toLowerCase() : '';
  const mime = TYPES[ext];
  if (!mime) fail(415, 'unsupported_file_type',
    'Supported files: images (png/jpg/gif/webp/avif/bmp), pdf, txt/md/csv/json, doc/docx/xls/xlsx/ppt/pptx, zip, dxf/dwg, mp4/mov/webm, mp3/wav/m4a.');
  return mime;
}
// Sniff the formats a browser would render inline (plus zip containers), so a
// renamed payload cannot masquerade as an image or PDF.
export function verifyMagic(mime: string, bytes: Uint8Array): void {
  const head = (list: number[], offset = 0) => list.every((b, i) => bytes[offset + i] === b);
  const ascii = (text: string, offset = 0) => [...text].every((c, i) => bytes[offset + i] === c.charCodeAt(0));
  let ok = true;
  if (mime === 'image/png') ok = head([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  else if (mime === 'image/jpeg') ok = head([0xff, 0xd8, 0xff]);
  else if (mime === 'image/gif') ok = ascii('GIF8');
  else if (mime === 'image/webp') ok = ascii('RIFF') && ascii('WEBP', 8);
  else if (mime === 'image/avif') ok = ascii('ftyp', 4);
  else if (mime === 'image/bmp') ok = ascii('BM');
  else if (mime === 'application/pdf') ok = ascii('%PDF-');
  else if (mime === 'application/zip' || mime.includes('openxmlformats')) ok = head([0x50, 0x4b, 0x03, 0x04]) || head([0x50, 0x4b, 0x05, 0x06]);
  if (!ok) fail(415, 'file_content_mismatch', 'The file content does not match its extension.');
}

export interface StoredFile {
  id: string; thread_id: string; message_id: string | null; uploader_id: string;
  name: string; mime: string; size: number; sha256: string; created_at: string;
}

export async function storeFile(env: Env, file: Omit<StoredFile, 'message_id' | 'created_at'>, bytes: Uint8Array): Promise<void> {
  const total = await env.DB.prepare('SELECT COALESCE(SUM(size), 0) AS total FROM message_files').first<{ total: number }>();
  if ((total?.total ?? 0) + bytes.byteLength > MAX_TOTAL_BYTES)
    fail(507, 'storage_full', 'This instance has reached its attachment storage limit.');
  const statements = [env.DB.prepare(
    'INSERT INTO message_files(id, thread_id, uploader_id, name, mime, size, sha256) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .bind(file.id, file.thread_id, file.uploader_id, file.name, file.mime, file.size, file.sha256)];
  for (let offset = 0, idx = 0; offset < bytes.byteLength; offset += CHUNK_BYTES, idx++)
    statements.push(env.DB.prepare('INSERT INTO message_file_chunks(file_id, idx, data) VALUES (?, ?, ?)')
      .bind(file.id, idx, bytes.slice(offset, offset + CHUNK_BYTES).buffer));
  await env.DB.batch(statements);
}
export async function linkFileMessage(env: Env, fileId: string, messageId: string): Promise<void> {
  await env.DB.prepare('UPDATE message_files SET message_id = ? WHERE id = ?').bind(messageId, fileId).run();
}
export async function deleteFile(env: Env, fileId: string): Promise<void> {
  await env.DB.batch([
    env.DB.prepare('DELETE FROM message_file_chunks WHERE file_id = ?').bind(fileId),
    env.DB.prepare('DELETE FROM message_files WHERE id = ?').bind(fileId),
  ]);
}
export async function readFile(env: Env, fileId: string): Promise<{ file: StoredFile; bytes: Uint8Array } | null> {
  const file = await env.DB.prepare('SELECT * FROM message_files WHERE id = ?').bind(fileId).first<StoredFile>();
  if (!file) return null;
  const { results } = await env.DB.prepare('SELECT data FROM message_file_chunks WHERE file_id = ? ORDER BY idx')
    .bind(fileId).all<{ data: ArrayBuffer | Uint8Array }>();
  const bytes = new Uint8Array(file.size);
  let offset = 0;
  for (const row of results) {
    const chunk = row.data instanceof Uint8Array ? row.data : new Uint8Array(row.data);
    bytes.set(chunk.subarray(0, Math.min(chunk.byteLength, file.size - offset)), offset);
    offset += chunk.byteLength;
  }
  if (offset !== file.size) return null;
  return { file, bytes };
}
export function fileResponse(file: StoredFile, bytes: Uint8Array, download: boolean): Response {
  const inline = !download && INLINE_MIMES.has(file.mime);
  const encoded = encodeURIComponent(file.name).replaceAll("'", '%27');
  return new Response(bytes, {
    headers: {
      'Content-Type': file.mime,
      'Content-Length': String(file.size),
      'Content-Disposition': `${inline ? 'inline' : 'attachment'}; filename*=UTF-8''${encoded}`,
      'Cache-Control': 'private, max-age=3600',
      'X-Content-Type-Options': 'nosniff',
      // Even inline PDFs/images get no script or framing privileges.
      'Content-Security-Policy': "sandbox; default-src 'none'",
    },
  });
}
