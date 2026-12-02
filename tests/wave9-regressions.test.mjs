import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_POLICY,
  evaluateToolCall,
  isPrivateOrInternalHost,
} from '../js/capability-gate.mjs';

const NET = { ...DEFAULT_POLICY, allowNetwork: true };
const sh = (command, policy = NET) => evaluateToolCall({ tool: 'shell_exec', args: { command } }, policy);

test('wave9: an empty URL port cannot hide a loopback host', () => {
  assert.equal(isPrivateOrInternalHost('127.0.0.1:'), true);
  assert.equal(isPrivateOrInternalHost('[::1]:'), true);
  for (const url of ['http://127.0.0.1:/admin', 'http://user@127.0.0.1:/admin']) {
    const ev = evaluateToolCall({ tool: 'http_fetch', args: { url } }, NET);
    assert.equal(ev.decision, 'DENY', url);
    assert.ok(ev.findings.some((f) => f.ruleId === 'CAP-SSRF-01'), url);
  }
  const shell = sh('curl http://127.0.0.1:/admin');
  assert.equal(shell.decision, 'DENY');
  assert.ok(shell.findings.some((f) => f.ruleId === 'CAP-SSRF-01'));
});

test('wave9: curl proxy destinations are inspected in separate, equals, and glued forms', () => {
  for (const command of [
    'curl --proxy 127.0.0.1:8080 https://example.com/',
    'curl --proxy=127.0.0.1:8080 https://example.com/',
    'curl -x127.0.0.1:8080 https://example.com/',
    'curl --preproxy=127.0.0.1:8080 https://example.com/',
    'curl --socks5-hostname=127.0.0.1:8080 https://example.com/',
  ]) {
    const ev = sh(command);
    assert.equal(ev.decision, 'DENY', command);
    assert.ok(ev.findings.some((f) => f.ruleId === 'CAP-SSRF-01'), command);
  }
});

test('wave9: public proxy and connect overrides are held instead of trusted', () => {
  const proxy = sh('curl --proxy=proxy.example.com https://api.github.com/', DEFAULT_POLICY);
  assert.equal(proxy.decision, 'ESCALATE');
  assert.ok(proxy.findings.some((f) => f.ruleId === 'CAP-SSRF-05'));

  const resolve = sh('curl --resolve api.github.com:443:8.8.8.8 https://api.github.com/', DEFAULT_POLICY);
  assert.equal(resolve.decision, 'ESCALATE');
  assert.ok(resolve.findings.some((f) => f.ruleId === 'CAP-SSRF-05'));

  const connectTo = sh('curl --connect-to api.github.com:443:8.8.8.8:443 https://api.github.com/', DEFAULT_POLICY);
  assert.equal(connectTo.decision, 'ESCALATE');
  assert.ok(connectTo.findings.some((f) => f.ruleId === 'CAP-SSRF-05'));
});
