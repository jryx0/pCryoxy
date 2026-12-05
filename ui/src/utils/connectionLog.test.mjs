import assert from "node:assert/strict";
import { test } from "node:test";
import { filterConnectionLogs, formatDurationMs, formatProcess } from "./connectionLog.ts";

const entry = (overrides) => ({
  id: "1", startedAt: "2026-11-29T08:00:00.000Z", endedAt: "2026-11-29T08:00:01.500Z", durationMs: "1500",
  processName: "chrome.exe", pid: 4120, target: "www.example.com:443", network: "tcp", outbound: "自动选择 → Node-A",
  uplinkBytes: "10", downlinkBytes: "20", status: "closed", ...overrides,
});

test("filters by process, source IP, target and outbound keywords case-insensitively", () => {
  const rows = [
    entry({ id: "1" }),
    entry({ id: "2", processName: "unknown", pid: null, target: "203.0.113.8:80", outbound: "直连" }),
    entry({ id: "3", processName: "Code.exe", pid: 77, target: "api.example.org:443", outbound: "拒绝" }),
    entry({ id: "4", clientIp: "192.0.2.28", processName: "unknown", pid: null, target: "cdn.example.net:443", outbound: "Mock-Node-B" }),
  ];
  assert.deepEqual(filterConnectionLogs(rows, "").map((row) => row.id), ["1", "2", "3", "4"]);
  assert.deepEqual(filterConnectionLogs(rows, "CHROME").map((row) => row.id), ["1"]);
  assert.deepEqual(filterConnectionLogs(rows, "example node-a").map((row) => row.id), ["1"]);
  assert.deepEqual(filterConnectionLogs(rows, "直连").map((row) => row.id), ["2"]);
  assert.deepEqual(filterConnectionLogs(rows, "(77)").map((row) => row.id), ["3"]);
  assert.deepEqual(filterConnectionLogs(rows, "192.0.2.28").map((row) => row.id), ["4"]);
});

test("formats durations, LAN client IPs and missing processes", () => {
  assert.equal(formatDurationMs(entry({ durationMs: "32" })), "32 ms");
  assert.equal(formatDurationMs(entry({ durationMs: "1500" })), "1.50 s");
  assert.equal(formatDurationMs(entry({ durationMs: "65000" })), "1m 05s");
  const now = Date.parse("2026-11-29T08:00:12.000Z");
  assert.equal(formatDurationMs(entry({ status: "active", durationMs: "0", endedAt: null }), now), "12.0 s");
  assert.equal(formatProcess(entry({ processName: "unknown", pid: null })), "-");
  assert.equal(formatProcess(entry({ processName: "", pid: null })), "-");
  assert.equal(formatProcess(entry({ processName: "UNKNOWN", pid: 4120 })), "-");
  assert.equal(formatProcess(entry({ clientIp: "127.0.0.1", processName: "unknown", pid: null })), "-");
  assert.equal(formatProcess(entry({ clientIp: "::ffff:127.1.2.3", processName: "unknown", pid: null })), "-");
  assert.equal(formatProcess(entry({ clientIp: "192.0.2.28", processName: "unknown", pid: null })), "192.0.2.28");
  assert.equal(formatProcess(entry({ clientIp: "192.0.2.28", processName: "curl.exe", pid: 9001 })), "curl.exe (9001)");
  assert.equal(formatProcess(entry({ processName: "curl.exe", pid: null })), "curl.exe");
  assert.equal(formatProcess(entry({ processName: "chrome.exe", pid: 4120 })), "chrome.exe (4120)");
});
