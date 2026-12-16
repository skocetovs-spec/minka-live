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
  // sid: id вкладки (sessionStorage клиента), v: версия страницы (BUILD).
  // Старые вкладки (v7/v8) их не шлют -> sid="", v=0.
  const sid = (url.searchParams.get("sid") || "").slice(0, 64);
  const build = parseInt(url.searchParams.get("v") || "0", 10) || 0;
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
  const existing = room[role] && !room[role].closed ? room[role] : null;
  // Одна активная вкладка роли. Старая версия страницы НЕ выкидывает новую:
  // если текущее соединение новее (build выше) и недавно было живо, а новое
  // подключение — старая вкладка (в т.ч. без v, т.е. v7/v8), отклоняем его.
  // Код 4001 важен: старые клиенты останавливают переподключение только по нему,
  // иначе отклонённая старая вкладка долбилась бы в комнату по кругу.
  if (existing && build < existing.build && Date.now() - existing.lastSeenAt < 60000) {
    console.log(`[ws] ${roomCode} ${role}: отклонено старое подключение build=${build} (активно build=${existing.build})`);
    // handshake всё равно нужен, чтобы клиент получил close-код, а не 1006
    const acceptOld = crypto.createHash("sha1").update(key + WS_GUID).digest("base64");
    socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acceptOld + "\r\n\r\n");
    const reject = new WSConnection(socket);
    reject.close(4001, "old-version");
    return;
  }
  const replaced = existing;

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
  conn.sid = sid;
  conn.build = build;
  conn.iceSeen = new Set(); // дедуп ICE-кандидатов этого соединения
  // Сначала ставим новое соединение в комнату, потом закрываем старое:
  // его onClose увидит r[role] !== conn и не сбросит новую роль
  // и не отправит партнёру ложный peer-left.
  room[role] = conn;
  if (replaced) {
    console.log(`[ws] ${roomCode} ${role}: старое соединение заменено новым`);
    replaced.close(4001, "replaced");
  }
  console.log(`[ws] ${roomCode} ${role}: подключился build=${build} sid=${sid ? sid.slice(0, 6) : "-"}`);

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
    // Дедуп и кап ICE: при флапе клиенты пересылали сотни дублей кандидатов.
    if (msg.type === "ice") {
      const c = msg.candidate && msg.candidate.candidate;
      if (!c || conn.iceSeen.has(c) || conn.iceSeen.size >= 200) return;
      conn.iceSeen.add(c);
    }
    if (msg.type === "offer" || msg.type === "answer") conn.iceSeen.clear();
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
    this.lastSeenAt = Date.now(); // последние данные/pong от клиента
    socket.setTimeout(0); // таймаут держим сами через ping/pong, не через TCP
    socket.on("data", (chunk) => { this.lastSeenAt = Date.now(); this._onData(chunk); });
    socket.on("end", () => { try { socket.end(); } catch {} this._finish(); });
    socket.on("close", () => this._finish());
    socket.on("error", () => this._finish());
    // Keepalive: ping каждые 20 c, terminate ТОЛЬКО если молчание >120 c.
    // Раньше: один пропущенный pong за 25 c = terminate. Фоновая вкладка
    // iPhone Safari (Сергей переключается в WhatsApp) и облачный Chromium
    // тормозят/замораживают страницу — pong запаздывает, и сервер сам убивал
    // живое соединение каждые ~25-50 c. Роль при этом всё равно освобождает
    // замена соединения при переподключении, спешить с terminate незачем.
    this.pingTimer = setInterval(() => {
      if (this.closed) return;
      if (Date.now() - this.lastSeenAt > 120000) {
        console.log(`[ws] ${this.roomCode || "?"} ${this.role || "?"}: terminate, молчание ${Math.round((Date.now() - this.lastSeenAt) / 1000)} c`);
        this.terminate(); return;
      }
      this._sendFrame(0x9, Buffer.alloc(0));
    }, 20000);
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
    if (opcode === 0x9) { this._sendFrame(0xa, payload); return; } // ping -> pong
    if (opcode === 0xa) { return; } // pong (lastSeenAt обновлён в обработчике data)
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

// Render при деплое/замене инстанса шлёт SIGTERM: закрываем WS кодом 1012,
// клиенты переподключатся с backoff, а не получат обрыв 1006.
process.on("SIGTERM", () => {
  for (const room of rooms.values())
    for (const role of ["sergej", "minka"])
      if (room[role] && !room[role].closed) room[role].close(1012, "restart");
  setTimeout(() => process.exit(0), 500).unref();
});

server.listen(PORT, HOST, () => {
  console.log(`Минка live: http://${HOST}:${PORT}/  (sergej.html / minka.html, сигналинг /ws)`);
});
