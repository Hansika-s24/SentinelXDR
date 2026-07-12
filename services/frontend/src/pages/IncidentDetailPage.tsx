import {
  Alert, Badge, Card, Center, Group, List, Loader, Stack, Text, Timeline, Title, Code,
} from '@mantine/core';
import { IconRobot, IconTimeline } from '@tabler/icons-react';
import { useQuery } from '@tanstack/react-query';
import { useParams } from 'react-router-dom';
import { api } from '../api/client';
import { RiskPill, SeverityBadge } from '../components/common';

export function IncidentDetailPage() {
  const { id = '' } = useParams();
  const { data, isLoading, isError } = useQuery({
    queryKey: ['incident', id],
    queryFn: () => api.incident(id),
    enabled: Boolean(id),
  });

  if (isLoading) return <Center h="60vh"><Loader /></Center>;
  if (isError || !data) return <Text c="red">Failed to load incident.</Text>;

  const { incident, analysis } = data;

  return (
    <Stack gap="lg">
      <Group justify="space-between" align="flex-start">
        <div>
          <Title order={2}>{incident.title}</Title>
          <Group gap="xs" mt="xs">
            <SeverityBadge severity={incident.severity} />
            <RiskPill score={incident.risk_score} />
            <Badge variant="light" tt="capitalize">{incident.status.replace('_', ' ')}</Badge>
            {incident.asset_hostname && <Badge variant="outline">{incident.asset_hostname}</Badge>}
          </Group>
        </div>
      </Group>

      {/* AI analyst summary */}
      <Card withBorder radius="md" padding="lg">
        <Group gap="xs" mb="sm">
          <IconRobot size={18} />
          <Text fw={600}>AI analyst summary</Text>
          <Badge size="sm" variant="light" color={analysis.generated_by_fallback ? 'gray' : 'indigo'}>
            {analysis.generated_by_fallback ? 'templated' : 'llm'} · conf {Math.round(analysis.confidence * 100)}%
          </Badge>
        </Group>
        <Text size="sm" mb="md">{analysis.summary}</Text>
        {analysis.likely_attack_path.length > 0 && (
          <>
            <Text size="xs" fw={600} c="dimmed" tt="uppercase" mb={4}>Likely attack path</Text>
            <Group gap={6} mb="md">
              {analysis.likely_attack_path.map((step, idx) => (
                <Badge key={idx} variant="dot">{step}</Badge>
              ))}
            </Group>
          </>
        )}
        <Text size="xs" fw={600} c="dimmed" tt="uppercase" mb={4}>Recommended actions</Text>
        <List size="sm" spacing={4}>
          {analysis.recommended_actions.map((a, idx) => <List.Item key={idx}>{a}</List.Item>)}
        </List>
      </Card>

      <Group align="flex-start" grow>
        {/* Timeline */}
        <Card withBorder radius="md" padding="lg">
          <Group gap="xs" mb="md"><IconTimeline size={18} /><Text fw={600}>Timeline</Text></Group>
          <Timeline active={incident.timeline.length} bulletSize={16} lineWidth={2}>
            {incident.timeline.map((entry, idx) => (
              <Timeline.Item key={idx} title={entry.kind}>
                <Text size="sm">{entry.summary}</Text>
                <Text size="xs" c="dimmed">{new Date(entry.timestamp).toLocaleString()}</Text>
              </Timeline.Item>
            ))}
          </Timeline>
        </Card>

        {/* Signals + observables */}
        <Card withBorder radius="md" padding="lg">
          <Text fw={600} mb="md">Signals</Text>
          <Stack gap="sm">
            {incident.signals.map((s) => (
              <div key={s.signal_id}>
                <Group gap="xs">
                  <SeverityBadge severity={s.severity} />
                  <Text size="sm" fw={500}>{s.title}</Text>
                  <RiskPill score={s.risk_score} />
                </Group>
                {s.mitre.length > 0 && (
                  <Group gap={4} mt={4}>
                    {s.mitre.map((m) => (
                      <Badge key={m.technique_id} size="xs" variant="light">
                        {m.technique_id}{m.technique_name ? ` · ${m.technique_name}` : ''}
                      </Badge>
                    ))}
                  </Group>
                )}
              </div>
            ))}
          </Stack>
          {incident.observables.length > 0 && (
            <Alert mt="md" variant="light" title="Observables">
              <Group gap={6}>
                {incident.observables.map((o) => <Code key={o}>{o}</Code>)}
              </Group>
            </Alert>
          )}
        </Card>
      </Group>
    </Stack>
  );
}
