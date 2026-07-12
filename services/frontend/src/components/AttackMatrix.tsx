import { Card, Text, Tooltip, Box, Group } from '@mantine/core';

// A compact ATT&CK coverage matrix: tactics as columns, known techniques as
// cells, highlighted by how many incidents hit each. Mirrors the technique set
// the correlation service ships rules for.

export const TECHNIQUES: { id: string; name: string; tactic: string }[] = [
  { id: 'T1190', name: 'Exploit Public-Facing App', tactic: 'Initial Access' },
  { id: 'T1566', name: 'Phishing', tactic: 'Initial Access' },
  { id: 'T1059', name: 'Command & Scripting', tactic: 'Execution' },
  { id: 'T1059.001', name: 'PowerShell', tactic: 'Execution' },
  { id: 'T1204', name: 'User Execution', tactic: 'Execution' },
  { id: 'T1547', name: 'Autostart Execution', tactic: 'Persistence' },
  { id: 'T1053', name: 'Scheduled Task', tactic: 'Persistence' },
  { id: 'T1055', name: 'Process Injection', tactic: 'Defense Evasion' },
  { id: 'T1218', name: 'System Binary Proxy', tactic: 'Defense Evasion' },
  { id: 'T1003', name: 'OS Credential Dumping', tactic: 'Credential Access' },
  { id: 'T1110', name: 'Brute Force', tactic: 'Credential Access' },
  { id: 'T1046', name: 'Network Service Discovery', tactic: 'Discovery' },
  { id: 'T1082', name: 'System Info Discovery', tactic: 'Discovery' },
  { id: 'T1021', name: 'Remote Services', tactic: 'Lateral Movement' },
  { id: 'T1071', name: 'App Layer Protocol', tactic: 'Command & Control' },
  { id: 'T1105', name: 'Ingress Tool Transfer', tactic: 'Command & Control' },
  { id: 'T1048', name: 'Exfil Over Alt Protocol', tactic: 'Exfiltration' },
  { id: 'T1486', name: 'Data Encrypted for Impact', tactic: 'Impact' },
];

export const TACTIC_ORDER = [
  'Initial Access', 'Execution', 'Persistence', 'Defense Evasion',
  'Credential Access', 'Discovery', 'Lateral Movement', 'Command & Control',
  'Exfiltration', 'Impact',
];

export interface MatrixCell {
  id: string;
  name: string;
  hits: number;
}

// Pure: turn a coverage map into per-tactic columns of technique cells.
export function buildMatrix(coverage: Record<string, number>): Record<string, MatrixCell[]> {
  const columns: Record<string, MatrixCell[]> = {};
  for (const tactic of TACTIC_ORDER) columns[tactic] = [];
  for (const t of TECHNIQUES) {
    columns[t.tactic]?.push({ id: t.id, name: t.name, hits: coverage[t.id] ?? 0 });
  }
  return columns;
}

function cellColor(hits: number): string {
  if (hits === 0) return 'var(--mantine-color-default-border)';
  if (hits >= 3) return 'var(--mantine-color-red-6)';
  if (hits === 2) return 'var(--mantine-color-orange-5)';
  return 'var(--mantine-color-indigo-5)';
}

export function AttackMatrix({ coverage }: { coverage: Record<string, number> }) {
  const columns = buildMatrix(coverage);
  return (
    <Card withBorder radius="md" padding="lg">
      <Group justify="space-between" mb="md">
        <Text fw={600}>MITRE ATT&CK coverage</Text>
        <Text size="xs" c="dimmed">highlighted = observed in incidents</Text>
      </Group>
      <Box style={{ display: 'flex', gap: 8, overflowX: 'auto', paddingBottom: 8 }}>
        {TACTIC_ORDER.map((tactic) => (
          <Box key={tactic} style={{ minWidth: 120, flex: '0 0 auto' }}>
            <Text size="10px" fw={700} tt="uppercase" c="dimmed" mb={6} style={{ height: 28 }}>
              {tactic}
            </Text>
            {columns[tactic].map((cell) => (
              <Tooltip key={cell.id} label={`${cell.id} · ${cell.name} · ${cell.hits} hit(s)`} withArrow>
                <Box
                  data-testid={`cell-${cell.id}`}
                  data-hits={cell.hits}
                  style={{
                    background: cellColor(cell.hits),
                    color: cell.hits > 0 ? '#fff' : 'var(--mantine-color-dimmed)',
                    borderRadius: 4,
                    padding: '4px 6px',
                    marginBottom: 4,
                    fontSize: 10,
                    fontWeight: cell.hits > 0 ? 600 : 400,
                    whiteSpace: 'nowrap',
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                  }}
                >
                  {cell.name}
                </Box>
              </Tooltip>
            ))}
          </Box>
        ))}
      </Box>
    </Card>
  );
}
