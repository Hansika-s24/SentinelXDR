import { Card, Text } from '@mantine/core';
import {
  Bar,
  BarChart,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { ReportStats } from '../api/types';
import { severityColor } from '../theme';

const MANTINE_HEX: Record<string, string> = {
  red: '#fa5252', orange: '#fd7e14', yellow: '#f59f00', teal: '#12b886', gray: '#adb5bd',
};

// Incident volume broken down by severity — the "how bad is today" glance.
export function RiskChart({ stats }: { stats: ReportStats }) {
  const data = Object.entries(stats.by_severity).map(([severity, count]) => ({
    severity,
    count,
    fill: MANTINE_HEX[severityColor[severity] ?? 'gray'],
  }));

  return (
    <Card withBorder radius="md" padding="lg" h="100%">
      <Text fw={600} mb="md">Incidents by severity</Text>
      <ResponsiveContainer width="100%" height={220}>
        <BarChart data={data}>
          <XAxis dataKey="severity" tick={{ fontSize: 12 }} />
          <YAxis allowDecimals={false} tick={{ fontSize: 12 }} width={28} />
          <Tooltip cursor={{ fill: 'rgba(0,0,0,0.04)' }} />
          <Bar dataKey="count" radius={[4, 4, 0, 0]}>
            {data.map((d) => (
              <Cell key={d.severity} fill={d.fill} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </Card>
  );
}
