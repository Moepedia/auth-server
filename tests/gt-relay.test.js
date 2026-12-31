const test = require("node:test");
const assert = require("node:assert/strict");
const { _test } = require("../api/gt-relay");

test("allowlist host https saja", () => {
  assert.ok(_test.parseTargetUrl("https://login.growtopiagame.com/player/login/dashboard"));
  assert.ok(_test.parseTargetUrl("https://www.growtopia1.com/growtopia/server_data.php"));
  assert.ok(_test.parseTargetUrl("https://www.growtopia2.com/growtopia/server_data.php"));
  assert.equal(_test.parseTargetUrl("http://login.growtopiagame.com/"), null);
  assert.equal(_test.parseTargetUrl("https://evil.example.com/"), null);
  assert.equal(_test.parseTargetUrl("https://login.growtopiagame.com.evil.com/"), null);
  assert.equal(_test.parseTargetUrl("https://user:pass@login.growtopiagame.com/"), null);
  assert.equal(_test.parseTargetUrl("https://login.growtopiagame.com:8443/"), null);
  assert.equal(_test.parseTargetUrl("bukan-url"), null);
  assert.ok(_test.parseTargetUrl("https://api.growtopia1.com/x"));
  assert.ok(_test.parseTargetUrl("https://growtopia2.com/x"));
  assert.equal(_test.parseTargetUrl("https://evilgrowtopia1.com/x"), null);
  assert.equal(_test.parseTargetUrl("https://growtopia1.com.evil.com/x"), null);
});

test("header berbahaya dibuang, cookie/UA diteruskan", () => {
  const h = _test.buildForwardHeaders({
    Cookie: "a=1",
    "User-Agent": "GrowLite",
    Host: "evil",
    "Content-Length": "5",
    "X-Forwarded-For": "1.2.3.4",
    "Accept-Encoding": "gzip",
  });
  assert.equal(h.get("cookie"), "a=1");
  assert.equal(h.get("user-agent"), "GrowLite");
  assert.equal(h.get("host"), null);
  assert.equal(h.get("content-length"), null);
  assert.equal(h.get("x-forwarded-for"), null);
  assert.equal(h.get("accept-encoding"), null);
  assert.equal(_test.buildForwardHeaders({ "X-Test": "a\r\nb" }), null);
});

test("bodyBase64 valid/invalid", () => {
  assert.equal(_test.decodeBodyBase64(null), null);
  assert.equal(_test.decodeBodyBase64(""), null);
  assert.equal(_test.decodeBodyBase64(Buffer.from("halo").toString("base64")).toString(), "halo");
  assert.equal(_test.decodeBodyBase64("!!!bukan-base64!!!"), undefined);
  assert.equal(_test.decodeBodyBase64(123), undefined);
});
