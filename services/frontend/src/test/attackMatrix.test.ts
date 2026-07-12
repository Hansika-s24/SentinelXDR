import { describe, expect, it } from 'vitest';
import { buildMatrix, TACTIC_ORDER, TECHNIQUES } from '../components/AttackMatrix';

describe('buildMatrix', () => {
  it('groups every known technique under its tactic', () => {
    const matrix = buildMatrix({});
    const total = Object.values(matrix).reduce((n, cells) => n + cells.length, 0);
    expect(total).toBe(TECHNIQUES.length);
    for (const tactic of TACTIC_ORDER) {
      expect(matrix[tactic]).toBeDefined();
    }
  });

  it('reflects hit counts from the coverage map', () => {
    const matrix = buildMatrix({ T1071: 3, T1110: 1 });
    const cc = matrix['Command & Control'].find((c) => c.id === 'T1071');
    const cred = matrix['Credential Access'].find((c) => c.id === 'T1110');
    expect(cc?.hits).toBe(3);
    expect(cred?.hits).toBe(1);
  });

  it('defaults unobserved techniques to zero hits', () => {
    const matrix = buildMatrix({ T1071: 2 });
    const exec = matrix['Execution'].find((c) => c.id === 'T1059.001');
    expect(exec?.hits).toBe(0);
  });
});
