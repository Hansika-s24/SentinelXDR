import { Badge, Card, Group, Text } from '@mantine/core';
import { severityColor } from '../theme';

export function SeverityBadge({ severity }: { severity: string }) {
  return (
    <Badge color={severityColor[severity] ?? 'gray'} variant="light" tt="capitalize">
      {severity}
    </Badge>
  );
}

export function RiskPill({ score }: { score: number }) {
  const color = score >= 80 ? 'red' : score >= 60 ? 'orange' : score >= 40 ? 'yellow' : 'teal';
  return (
    <Badge color={color} variant="filled" radius="sm">
      {score}
    </Badge>
  );
}

export function StatCard({ label, value, hint }: { label: string; value: string | number; hint?: string }) {
  return (
    <Card withBorder radius="md" padding="lg">
      <Text size="xs" c="dimmed" tt="uppercase" fw={600}>{label}</Text>
      <Group align="baseline" gap={6} mt={4}>
        <Text fw={700} size="28px">{value}</Text>
        {hint && <Text size="xs" c="dimmed">{hint}</Text>}
      </Group>
    </Card>
  );
}
