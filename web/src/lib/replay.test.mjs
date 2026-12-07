import assert from "node:assert/strict";
import test from "node:test";
import { parseRawRequest, splitReplayHeaders } from "./replay.ts";

test("parseRawRequest parses CRLF/LF headers, preserves body CRLF, and detects blob preview & binary", () => {
  const raw = "POST /api/login HTTP/1.1\r\nHost: app.example\r\nX-Test: a:b\r\nContent-Length: 9\r\n\r\nline1\r\nline2";
  const parsed = parseRawRequest(raw);
  assert.equal(parsed.method, "POST");
  assert.equal(parsed.target, "/api/login");
  assert.deepEqual(parsed.headers, [
    { name: "Host", value: "app.example" },
    { name: "X-Test", value: "a:b" },
    { name: "Content-Length", value: "9" },
  ]);
  assert.equal(parsed.body, "line1\r\nline2");
  assert.equal(parsed.binary, false);
  assert.equal(parsed.bodyPreviewOnly, false);

  const blobRaw = `POST /upload HTTP/1.1\nHost: app.example\n\npreview\n…[truncated] @blob sha256:${"a".repeat(64)} (len=999999)`;
  const blobParsed = parseRawRequest(blobRaw);
  assert.equal(blobParsed.bodyPreviewOnly, true);
  assert.equal(blobParsed.body, "preview");

  const binParsed = parseRawRequest("POST /bin HTTP/1.1\n\nabc\u0000def");
  assert.equal(binParsed.binary, true);
});

test("splitReplayHeaders omits Host, hop-by-hop, Connection-named, and Upgrade headers", () => {
  const { sent, notSent } = splitReplayHeaders([
    { name: "Host", value: "app.example" },
    { name: "Authorization", value: "Bearer tok" },
    { name: "Connection", value: "keep-alive, X-Custom-Hop" },
    { name: "X-Custom-Hop", value: "dropme" },
    { name: "Content-Length", value: "12" },
    { name: "Upgrade", value: "websocket" },
    { name: "X-Keep", value: "yes" },
  ]);
  assert.deepEqual(sent, [
    { name: "Authorization", value: "Bearer tok" },
    { name: "X-Keep", value: "yes" },
  ]);
  assert.deepEqual(notSent, ["Host", "Connection", "X-Custom-Hop", "Content-Length", "Upgrade"]);
});
