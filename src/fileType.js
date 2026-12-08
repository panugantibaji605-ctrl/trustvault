function isPdf(buf) {
  return buf.length >= 5 && buf.subarray(0, 5).toString('ascii') === '%PDF-';
}

function isPng(buf) {
  return (
    buf.length >= 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  );
}

function isJpeg(buf) {
  return (
    buf.length >= 3 &&
    buf[0] === 0xff &&
    buf[1] === 0xd8 &&
    buf[2] === 0xff
  );
}

function isPlainText(buf) {
  if (buf.length === 0) return false;
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if (b === 0x00) return false;
    if (b < 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d) {
      return false;
    }
  }
  const decoded = buf.toString('utf8');
  return !decoded.includes('\ufffd');
}

function detectAllowedFileType(buf) {
  if (!Buffer.isBuffer(buf) || buf.length === 0) {
    return { ok: false, mimeType: null };
  }
  if (isPdf(buf)) return { ok: true, mimeType: 'application/pdf' };
  if (isPng(buf)) return { ok: true, mimeType: 'image/png' };
  if (isJpeg(buf)) return { ok: true, mimeType: 'image/jpeg' };
  if (isPlainText(buf)) return { ok: true, mimeType: 'text/plain; charset=utf-8' };
  return { ok: false, mimeType: null };
}

module.exports = {
  detectAllowedFileType,
};
