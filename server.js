"use strict";
/*
 * Минка — собственная страница живой связи: сигналинг-сервер.
 * Чистый Node.js, только встроенные модули (http, fs, path, crypto, url).
 * WebSocket (RFC 6455) реализован вручную: handshake, текстовые фреймы,
 * ping/pong, close, фрагментация входящих сообщений.
 *
 * Роли: sergej и minka. Комната — секретный код из URL:
 *   ws://host/ws?room=<секретный-код>&role=sergej|minka
 * Сервер только пересылает offer/answer/ice/state/chat второму участнику.
 * Медиа идёт напрямую между браузерами (WebRTC), сервер его не видит.
 */
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = process.env.PORT || 8080;
const HOST = process.env.HOST || "0.0.0.0";
const ROOT = __dirname;
const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_MESSAGE = 1024 * 1024; // 1 МБ на сигналинг-сообщение — с запасом

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
  ".mp3": "audio/mpeg",
  ".wav": "audio/wav",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".webp": "image/webp",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".json": "application/json; charset=utf-8",
};

// Файлы, которые не отдаём наружу никогда
const DENY = new Set(["server.js", "package.json"]);

const server = http.createServer((req, res) => {
  const url = new URL(req.url, "http://localhost");
  if (url.pathname === "/health") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true, rooms: rooms.size }));
    return;
  }
  let rel = decodeURIComponent(url.pathname);
  if (rel === "/") rel = "/index.html";
  const filePath = path.normalize(path.join(ROOT, rel));
  if (!filePath.startsWith(ROOT + path.sep) || DENY.has(path.basename(filePath))) {
    res.writeHead(403); res.end("Forbidden"); return;
  }
  fs.stat(filePath, (err, st) => {
    if (err || !st.isFile()) { res.writeHead(404); res.end("Not found"); return; }
    const type = MIME[path.extname(filePath).toLowerCase()] || "application/octet-stream";
    res.writeHead(200, {
      "Content-Type": type,
      "Content-Length": st.size,
      "Cache-Control": "no-cache",
      // Камера/микрофон на iPhone требуют HTTPS (кроме localhost) — это про хостинг, не про заголовки.
      "Referrer-Policy": "no-referrer",
    });
    fs.createReadStream(filePath).pipe(res);
  });
});

// --- Комнаты: код -> { sergej: conn|null, minka: conn|null } ---
const rooms = new Map();

function sendJSON(conn, obj) {
  if (conn && !conn.closed) conn.sendText(JSON.stringify(obj));
}

server.on("upgrade", (req, socket) => {
  const url = new URL(req.url, "http://localhost");
  if (url.pathname !== "/ws") { socket.destroy(); return; }
  const roomCode = url.searchParams.get("room") || "";
  const role = url.searchParams.get("role") || "";
  if (!/^[A-Za-z0-9_-]{8,128}$/.test(roomCode) || (role !== "sergej" && role !== "minka")) {
    socket.write("HTTP/1.1 400 Bad Request\r\n\r\n"); socket.destroy(); return;
  }
  const key = req.headers["sec-websocket-key"];
  if (!key) { socket.write("HTTP/1.1 400 Bad Request\r\n\r\n"); socket.destroy(); return; }

  let room = rooms.get(roomCode);
  if (!room) { room = { sergej: null, minka: null }; rooms.set(roomCode, room); }
  // Роль НЕ блокируем: новое соединение той же роли заменяет старое.
  // Причина бага 2026-12-16: после обрыва (мобильная сеть / прокси Render)
  // старое соединение могло остаться «полуоткрытым» — close не приходил,
  // conn.closed был false, и сервер отвечал 409 на каждое переподключение
  // («Сигналинг закрыт» сразу после перезагрузки страницы).
  const replaced = room[role] && !room[role].closed ? room[role] : null;

  const accept = crypto.createHash("sha1").update(key + WS_GUID).digest("base64");
  socket.write(
    "HTTP/1.1 101 Switching Protocols\r\n" +
    "Upgrade: websocket\r\nConnection: Upgrade\r\n" +
    "Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
  );
  socket.setNoDelay(true);

  const conn = new WSConnection(socket);
  conn.role = role;
  conn.roomCode = roomCode;
  // Сначала ставим новое соединение в комнату, потом закрываем старое:
  // его onClose увидит r[role] !== conn и не сбросит новую роль
  // и не отправит партнёру ложный peer-left.
  room[role] = conn;
  if (replaced) {
    console.log(`[ws] ${roomCode} ${role}: старое соединение заменено новым`);
    replaced.close(4001, "replaced");
  }
  console.log(`[ws] ${roomCode} ${role}: подключился`);

  const peerRole = role === "sergej" ? "minka" : "sergej";
  sendJSON(conn, { type: "joined", role, peerPresent: !!room[peerRole] });
  if (room[peerRole]) {
    sendJSON(room[peerRole], { type: "peer-joined", role });
    sendJSON(conn, { type: "ready" });
    sendJSON(room[peerRole], { type: "ready" });
  }

  conn.onMessage = (text) => {
    let msg;
    try { msg = JSON.parse(text); } catch { return; }
    if (!msg || typeof msg.type !== "string") return;
    // Прикладной keepalive от страниц (браузерный JS не умеет WS ping-фреймы):
    // отвечаем pong и НЕ пересылаем партнёру.
    if (msg.type === "ping") { sendJSON(conn, { type: "pong" }); return; }
    const allowed = ["offer", "answer", "ice", "state", "chat", "bye"];
    if (!allowed.includes(msg.type)) return;
    msg.from = role;
    const r = rooms.get(roomCode);
    // Пересылаем, только если это соединение всё ещё текущее для роли
    // (заменённое старое не должно вмешиваться).
    if (r && r[role] === conn) sendJSON(r[peerRole], msg);
  };

  conn.onClose = () => {
    console.log(`[ws] ${roomCode} ${role}: отключился`);
    const r = rooms.get(roomCode);
    if (r && r[role] === conn) {
      r[role] = null;
      sendJSON(r[peerRole], { type: "peer-left", role });
      if (!r.sergej && !r.minka) rooms.delete(roomCode);
    }
  };
});

// --- Минимальный WebSocket (RFC 6455) ---
class WSConnection {
  constructor(socket) {
    this.socket = socket;
    this.closed = false;
    this.buffer = Buffer.alloc(0);
    this.fragments = [];
    this.fragmentBytes = 0;
    this.onMessage = null;
    this.onClose = null;
    this.isAlive = true; // был ли pong/данные с прошлого ping
    socket.setTimeout(0); // таймаут держим сами через ping/pong, не через TCP
    socket.on("data", (chunk) => { this.isAlive = true; this._onData(chunk); });
    socket.on("end", () => { try { socket.end(); } catch {} this._finish(); });
    socket.on("close", () => this._finish());
    socket.on("error", () => this._finish());
    // Keepalive каждые 25 c: ping партнёру + проверка pong.
    // Если за 25 c не было ни pong, ни данных — соединение полуоткрытое
    // (мобильная сеть/прокси оборвали молча): принудительно закрываем,
    // чтобы роль освободилась, а не висела занятой навсегда.
    this.pingTimer = setInterval(() => {
      if (this.closed) return;
      if (!this.isAlive) { this.terminate(); return; }
      this.isAlive = false;
      this._sendFrame(0x9, Buffer.alloc(0));
    }, 25000);
    if (this.pingTimer.unref) this.pingTimer.unref();
  }

  _onData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    for (;;) {
      const frame = this._parseFrame();
      if (!frame) break;
      this._handleFrame(frame);
      if (this.closed) break;
    }
  }

  _parseFrame() {
    const buf = this.buffer;
    if (buf.length < 2) return null;
    const fin = (buf[0] & 0x80) !== 0;
    const opcode = buf[0] & 0x0f;
    const masked = (buf[1] & 0x80) !== 0;
    let len = buf[1] & 0x7f;
    let offset = 2;
    if (len === 126) {
      if (buf.length < offset + 2) return null;
      len = buf.readUInt16BE(offset); offset += 2;
    } else if (len === 127) {
      if (buf.length < offset + 8) return null;
      const big = buf.readBigUInt64BE(offset); offset += 8;
      if (big > BigInt(MAX_MESSAGE)) { this.close(1009); return null; }
      len = Number(big);
    }
    if (len > MAX_MESSAGE) { this.close(1009); return null; }
    let mask = null;
    if (masked) {
      if (buf.length < offset + 4) return null;
      mask = buf.subarray(offset, offset + 4); offset += 4;
    }
    if (buf.length < offset + len) return null;
    let payload = Buffer.from(buf.subarray(offset, offset + len));
    if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
    this.buffer = buf.subarray(offset + len);
    return { fin, opcode, payload };
  }

  _handleFrame({ fin, opcode, payload }) {
    if (opcode === 0x8) { // close
      this._sendFrame(0x8, payload.subarray(0, 2));
      this.socket.end();
      this._finish();
      return;
    }
    if (opcode === 0x9) { this.isAlive = true; this._sendFrame(0xa, payload); return; } // ping -> pong
    if (opcode === 0xa) { this.isAlive = true; return; } // pong
    if (opcode === 0x1 || opcode === 0x2 || opcode === 0x0) {
      this.fragments.push(payload);
      this.fragmentBytes += payload.length;
      if (this.fragmentBytes > MAX_MESSAGE) { this.close(1009); return; }
      if (fin) {
        const full = Buffer.concat(this.fragments);
        this.fragments = []; this.fragmentBytes = 0;
        if (this.onMessage) this.onMessage(full.toString("utf8"));
      }
    }
  }

  _sendFrame(opcode, payload) {
    if (this.closed || this.socket.destroyed) return;
    const len = payload.length;
    let header;
    if (len < 126) {
      header = Buffer.from([0x80 | opcode, len]);
    } else if (len < 65536) {
      header = Buffer.alloc(4);
      header[0] = 0x80 | opcode; header[1] = 126;
      header.writeUInt16BE(len, 2);
    } else {
      header = Buffer.alloc(10);
      header[0] = 0x80 | opcode; header[1] = 127;
      header.writeBigUInt64BE(BigInt(len), 2);
    }
    try { this.socket.write(Buffer.concat([header, payload])); } catch { this._finish(); }
  }

  sendText(text) { this._sendFrame(0x1, Buffer.from(text, "utf8")); }

  close(code, reason) {
    if (this.closed) return;
    const reasonBuf = reason ? Buffer.from(String(reason), "utf8").subarray(0, 100) : Buffer.alloc(0);
    const payload = Buffer.alloc(2 + reasonBuf.length);
    payload.writeUInt16BE(code || 1000, 0);
    reasonBuf.copy(payload, 2);
    this._sendFrame(0x8, payload);
    try { this.socket.end(); } catch {}
    this._finish();
  }

  // Жёсткое закрытие полуоткрытого соединения (нет pong): без close-фрейма.
  terminate() {
    if (this.closed) return;
    try { this.socket.destroy(); } catch {}
    this._finish();
  }

  _finish() {
    if (this.closed) return;
    this.closed = true;
    clearInterval(this.pingTimer);
    if (this.onClose) this.onClose();
  }
}

server.listen(PORT, HOST, () => {
  console.log(`Минка live: http://${HOST}:${PORT}/  (sergej.html / minka.html, сигналинг /ws)`);
});
