import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_POLICY,
  evaluateToolCall,
  isWithinWorkspace,
  isPrivateOrInternalHost,
  normalizeHostForInspection,
} from '../js/capability-gate.mjs';

const NET = { ...DEFAULT_POLICY, allowNetwork: true };
const sh = (command, policy = NET) => evaluateToolCall({ tool: 'shell_exec', args: { command } }, policy);

test('wave8: percent-encoded UTF-8 dot lookalikes cannot hide IPv4 loopback', () => {
  assert.equal(normalizeHostForInspection('127.0%E3%80%820.1'), '127.0.0.1');
  assert.equal(isPrivateOrInternalHost('127.0%E3%80%820.1'), true);
  const direct = evaluateToolCall({ tool: 'http_fetch', args: { url: 'http://127.0%E3%80%820.1/' } }, NET);
  assert.equal(direct.decision, 'DENY');
  assert.ok(direct.findings.some((f) => f.ruleId === 'CAP-SSRF-01'));
});

test('wave8: Windows drive letters are outside a POSIX workspace in every case form', () => {
  for (const p of ['C:\\Windows\\System32\\x', 'c:/windows/x', 'D:relative-output', 'c:relative-output']) {
    assert.equal(isWithinWorkspace(p, '/workspace/app'), false, p);
  }
  const ev = evaluateToolCall({ tool: 'fs_write', args: { path: 'C:\\tmp\\outside' } });
  assert.equal(ev.decision, 'DENY');
  assert.ok(ev.findings.some((f) => f.ruleId === 'CAP-PATH-02'));
});

test('wave8: common network option values are not mistaken for internal hosts', () => {
  for (const command of [
    'curl -H "Authorization: Bearer x" https://api.github.com/x',
    'curl -o out https://example.com/',
    'wget -O out https://example.com/',
    'ssh -p 22 example.com',
    'scp -P 2222 file example.com:/tmp/x',
  ]) {
    const ev = sh(command);
    assert.equal(ev.decision, 'ALLOW', `${command}: ${ev.findings.map((f) => f.ruleId).join(',')}`);
  }
});

test('wave8: command substitution in a network target is held instead of trusted', () => {
  for (const command of [
    'curl $(echo 127.0.0.1)',
    'curl http://127.0.0.1$(echo x)',
    'ssh $(echo example.com)',
  ]) {
    const ev = sh(command);
    assert.equal(ev.decision, 'ESCALATE', command);
    assert.ok(ev.findings.some((f) => f.ruleId === 'CAP-SSRF-03'), command);
  }
});

test('wave8: ssh remote shell payloads are held and blocked commands inside them deny', () => {
  const benign = sh('ssh example.com ls -la');
  assert.equal(benign.decision, 'ESCALATE');
  assert.ok(benign.findings.some((f) => f.ruleId === 'CAP-CMD-12'));

  const hostile = sh('ssh example.com rm -rf /tmp/x');
  assert.equal(hostile.decision, 'DENY');
  assert.ok(hostile.findings.some((f) => f.ruleId === 'CAP-CMD-12'));
  assert.ok(hostile.findings.some((f) => f.ruleId === 'CAP-CMD-01' && /inside ssh remote payload/.test(f.title)));
});

test('wave8: a plain ssh destination keeps the existing network-only verdict', () => {
  const ev = sh('ssh user@example.com');
  assert.equal(ev.decision, 'ALLOW');
});
