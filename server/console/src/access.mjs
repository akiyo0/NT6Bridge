// A grant lives only for the current authenticated session.
export const READ_ONLY = ['metrics.read', 'desktop.view'];
export const FULL_ACCESS = [...READ_ONLY, 'desktop.control', 'files.read', 'files.export'];
export const IDLE_MS = 30 * 60_000;

export function isFull(granted) {
  return FULL_ACCESS.every(cap => granted.includes(cap));
}

export function afterTimeout(session, now = Date.now()) {
  if (!session.expires_at || now < Date.parse(session.expires_at)) return null;
  // A partial timed grant must never gain additional permissions.
  return isFull(session.granted) ? [...READ_ONLY] : [];
}

export function renewAccess(session, now = Date.now()) {
  if (!isFull(session.granted) || afterTimeout(session, now) !== null) return;
  session.expires_at = new Date(now + IDLE_MS).toISOString();
}
