export interface Observation {
  presence: 'present' | 'absent' | 'unknown';
  integrity: 'valid' | 'invalid' | 'unknown';
  trust: 'trusted' | 'untrusted' | 'unknown';
  execution: 'ok' | 'error';
}

export function observedLoss(before: Observation, after: Observation): boolean {
  return before.execution === 'ok' && after.execution === 'ok' && before.presence === 'present' && after.presence === 'absent';
}
