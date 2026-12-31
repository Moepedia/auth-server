// GrowLite Railway relay: satu egress untuk token login +
// paket ENet UDP. Railway tidak punya UDP publik, hanya TCP
// proxy, jadi app membungkus datagram UDP dalam frame TCP ke
// sini; relay membuka socket UDP asli ke server game.
// Login/server_data lewat frame 'H' dari koneksi TCP yang
// sama (kontrak JSON sama persis gt-relay Vercel) supaya IP
// egress token == IP egress ENet (akar Fail to login:
// egress beda ditolak server).
//
// Frame: [len u32be][type u8][payload], len = 1+payload.
//  C->S 'A' token utf8 (wajib pertama)
//  C->S 'U' flow u32be + ipv4 4B + port u16be + datagram
//  S->C 'U' flow u32be + src ipv4 4B + src port u16be + data
//  C->S 'H' JSON {url,method,headers,bodyBase64}
//  S->C 'H' JSON {ok,status,headers,bodyBase64} / {ok:false,error}
//  'P'->'p' ping. GET / = health HTTP polos.
// NOL logging body/cookie/token/ltoken.
"use strict";
const net = require("net");
const dgram = require("dgram");
const https = require("https");

const TOKEN = process.env.RELAY_TOKEN || "";
if (!TOKEN) { console.log("RELAY_TOKEN belum di-set"); process.exit(1); }
const MAX_FRAME = 4 * 1024 * 1024;
const MAX_CONNS = 32;
const MAX_FLOWS = 64;
const FLOW_IDLE_MS = 120_000;
let connCount = 0;

function isPublicIPv4(b) {
  const [a, c] = [b[0], b[1]];
  if (a === 0 || a === 10 || a === 127) return false;
  if (a === 172 && c >= 16 && c <= 31) return false;
  if (a === 192 && c === 168) return false;
  if (a === 169 && c === 254) return false;
  if (a === 100 && c >= 64 && c <= 127) return false;
  if (a >= 224) return false;
  return true;
}

function isAllowedHost(h) {
  return h === "login.growtopiagame.com" ||
    h === "growtopia1.com" || h.endsWith(".growtopia1.com") ||
    h === "growtopia2.com" || h.endsWith(".growtopia2.com");
}
const STRIP_REQ = new Set(["host", "content-length", "connection",
  "keep-alive", "transfer-encoding", "te", "trailer", "upgrade",
  "proxy-authorization", "proxy-connection", "accept-encoding",
  "forwarded", "via"]);
const STRIP_RES = new Set(["content-length", "content-encoding",
  "transfer-encoding", "connection", "keep-alive"]);

function httpRelay(req, done) {
  let url;
  try { url = new URL(req.url); } catch { return done({ ok: false, error: "BAD_URL" }); }
  if (url.protocol !== "https:" || !isAllowedHost(url.hostname) ||
      (url.port && url.port !== "443") || url.username || url.password)
    return done({ ok: false, error: "HOST_NOT_ALLOWED" });
  const method = String(req.method || "GET").toUpperCase();
  if (!["GET", "POST", "HEAD", "PUT", "PATCH", "DELETE"].includes(method))
    return done({ ok: false, error: "BAD_METHOD" });
  const headers = {};
  for (const [k, v] of Object.entries(req.headers || {})) {
    const name = k.toLowerCase();
    if (STRIP_REQ.has(name) || name.startsWith("x-forwarded-")) continue;
    headers[k] = v;
  }
  const body = req.bodyBase64 ? Buffer.from(req.bodyBase64, "base64") : null;
  if (body && body.length > 1024 * 1024)
    return done({ ok: false, error: "BODY_TOO_BIG" });
  if (body) headers["content-length"] = String(body.length);
  const up = https.request(url, { method, headers, timeout: 20_000 }, (res) => {
    const chunks = [];
    let size = 0;
    res.on("data", (ch) => {
      size += ch.length;
      if (size > 3 * 1024 * 1024) { up.destroy(); done({ ok: false, error: "RESP_TOO_BIG" }); }
      else chunks.push(ch);
    });
    res.on("end", () => {
      const out = {};
      for (const [k, v] of Object.entries(res.headers)) {
        if (STRIP_RES.has(k.toLowerCase())) continue;
        out[k] = Array.isArray(v) ? v : [v];
      }
      // set-cookie mentah wajib utuh (res.headers menggabung sebagian).
      if (res.headers["set-cookie"]) out["set-cookie"] = res.headers["set-cookie"];
      done({ ok: true, status: res.statusCode, headers: out,
        bodyBase64: Buffer.concat(chunks).toString("base64") });
    });
  });
  up.on("timeout", () => { up.destroy(); done({ ok: false, error: "UPSTREAM_TIMEOUT" }); });
  up.on("error", () => done({ ok: false, error: "UPSTREAM_FAIL" }));
  if (body) up.write(body);
  up.end();
}

function frame(type, payload) {
  const head = Buffer.alloc(5);
  head.writeUInt32BE(payload.length + 1, 0);
  head[4] = type.charCodeAt(0);
  return Buffer.concat([head, payload]);
}

function handleConn(sock) {
  if (++connCount > MAX_CONNS) { sock.destroy(); connCount--; return; }
  sock.setNoDelay(true);
  let authed = false;
  let buf = Buffer.alloc(0);
  let httpChecked = false;
  const flows = new Map(); // flowId -> {udp,last}
  const idle = setInterval(() => {
    const now = Date.now();
    for (const [id, f] of flows)
      if (now - f.last > FLOW_IDLE_MS) { f.udp.close(); flows.delete(id); }
  }, 30_000);
  const cleanup = () => {
    clearInterval(idle);
    for (const f of flows.values()) f.udp.close();
    flows.clear();
    connCount--;
  };
  sock.on("close", cleanup);
  sock.on("error", () => sock.destroy());
  sock.setTimeout(300_000, () => sock.destroy());

  sock.on("data", (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    if (!httpChecked) {
      if (buf.length < 4) return;
      httpChecked = true;
      if (buf.subarray(0, 4).toString() === "GET ") {
        const body = JSON.stringify({ ok: true, service: "growlite-relay" });
        sock.end("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n" +
          "content-length: " + body.length + "\r\nconnection: close\r\n\r\n" + body);
        return;
      }
    }
    while (buf.length >= 5) {
      const len = buf.readUInt32BE(0);
      if (len < 1 || len > MAX_FRAME) { sock.destroy(); return; }
      if (buf.length < 4 + len) break;
      const type = String.fromCharCode(buf[4]);
      const payload = buf.subarray(5, 4 + len);
      buf = buf.subarray(4 + len);
      if (!authed) {
        if (type !== "A" || payload.toString() !== TOKEN) {
          sock.end(frame("E", Buffer.from("AUTH")));
          return;
        }
        authed = true;
        sock.write(frame("a", Buffer.alloc(0)));
        continue;
      }
      if (type === "P") { sock.write(frame("p", Buffer.alloc(0))); continue; }
      if (type === "H") {
        let req;
        try { req = JSON.parse(payload.toString()); }
        catch { sock.write(frame("H", Buffer.from('{"ok":false,"error":"BAD_JSON"}'))); continue; }
        httpRelay(req, (resp) => {
          if (!sock.destroyed)
            sock.write(frame("H", Buffer.from(JSON.stringify(resp))));
        });
        continue;
      }
      if (type === "U" && payload.length >= 10) {
        const flowId = payload.readUInt32BE(0);
        const ip = payload.subarray(4, 8);
        const port = payload.readUInt16BE(8);
        const data = payload.subarray(10);
        if (!isPublicIPv4(ip) || port < 1024 || data.length > 2048) continue;
        let f = flows.get(flowId);
        if (!f) {
          if (flows.size >= MAX_FLOWS) continue;
          const udp = dgram.createSocket("udp4");
          f = { udp, last: Date.now() };
          flows.set(flowId, f);
          udp.on("message", (msg, rinfo) => {
            f.last = Date.now();
            const head = Buffer.alloc(10);
            head.writeUInt32BE(flowId, 0);
            rinfo.address.split(".").forEach((o, i) => { head[4 + i] = Number(o); });
            head.writeUInt16BE(rinfo.port, 8);
            if (!sock.destroyed) sock.write(frame("U", Buffer.concat([head, msg])));
          });
          udp.on("error", () => {});
        }
        f.last = Date.now();
        f.udp.send(data, port, [...ip].join("."), () => {});
        continue;
      }
    }
  });
}

const ports = [...new Set([Number(process.env.PORT) || 0, 80, 8080].filter(Boolean))];
let listening = 0;
for (const port of ports) {
  const srv = net.createServer(handleConn);
  srv.on("error", (e) => console.log("listen", port, e.code));
  srv.listen(port, "0.0.0.0", () => {
    listening++;
    console.log("growlite-relay listening", port);
  });
}
setTimeout(() => { if (!listening) process.exit(1); }, 3000);
