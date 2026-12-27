import test from 'node:test';
import assert from 'node:assert/strict';
import { FULL_ACCESS, READ_ONLY, afterTimeout, renewAccess } from '../server/console/src/access.mjs';

const minute = 60_000;
const full = () => ({ granted: [...FULL_ACCESS], expires_at: new Date(30 * minute).toISOString() });

test('only the active session gets another 30 minutes', () => {
  const active = full(), idle = full();
  renewAccess(active, 25 * minute);
  assert.deepEqual(afterTimeout(idle, 30 * minute), READ_ONLY);
  assert.equal(afterTimeout(active, 55 * minute - 1), null);
  assert.deepEqual(afterTimeout(active, 55 * minute), ['metrics.read', 'desktop.view']);
});

test('expired and partial grants cannot be upgraded by activity', () => {
  const expired = full();
  renewAccess(expired, 30 * minute);
  assert.deepEqual(afterTimeout(expired, 30 * minute), READ_ONLY);
  const partial = { ...full(), granted: ['desktop.view'] };
  renewAccess(partial, minute);
  assert.deepEqual(afterTimeout(partial, 30 * minute), []);
  for (const granted of [[], READ_ONLY]) {
    const session = { granted, expires_at: null };
    renewAccess(session, minute);
    assert.equal(session.expires_at, null);
    assert.equal(afterTimeout(session, 120 * minute), null);
  }
});
