import { SimpleGrid, Stack, Title, Card, Text, Group, Loader, Center, Badge } from '@mantine/core';
import { useQuery } from '@tanstack/react-query';
import { api } from '../api/client';
import { AttackMatrix } from '../components/AttackMatrix';
import { IncidentTable } from '../components/IncidentTable';
import { RiskChart } from '../components/RiskChart';
import { StatCard } from '../components/common';
import { useLiveIncidents } from '../useLiveIncidents';

export function DashboardPage() {
  const { data, isLoading, isError } = useQuery({
    queryKey: ['dashboard'],
    queryFn: api.dashboard,
    refetchInterval: 15000,
  });
  const live = useLiveIncidents();

  if (isLoading) return <Center h="60vh"><Loader /></Center>;
  if (isError || !data) return <Text c="red">Failed to load dashboard.</Text>;

  const { stats, recent_incidents, open_count } = data;

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={2}>Security overview</Title>
        {live.length > 0 && (
          <Badge color="green" variant="dot" size="lg">{live.length} live update(s)</Badge>
        )}
      </Group>

      <SimpleGrid cols={{ base: 2, sm: 4 }}>
        <StatCard label="Incidents" value={stats.total_incidents} />
        <StatCard label="Open" value={open_count} hint="need attention" />
        <StatCard label="Avg risk" value={stats.average_risk} hint="/ 100" />
        <StatCard
          label="ATT&CK techniques"
          value={Object.keys(stats.attack_coverage).length}
          hint="observed"
        />
      </SimpleGrid>

      <SimpleGrid cols={{ base: 1, md: 2 }}>
        <RiskChart stats={stats} />
        <Card withBorder radius="md" padding="lg">
          <Text fw={600} mb="md">Top affected assets</Text>
          <Stack gap="xs">
            {stats.top_assets.length === 0 && <Text c="dimmed" size="sm">None yet.</Text>}
            {stats.top_assets.map(([host, count]) => (
              <Group key={host} justify="space-between">
                <Text size="sm">{host}</Text>
                <Badge variant="light">{count} incident(s)</Badge>
              </Group>
            ))}
          </Stack>
        </Card>
      </SimpleGrid>

      <AttackMatrix coverage={stats.attack_coverage} />

      <Card withBorder radius="md" padding="lg">
        <Text fw={600} mb="md">Recent incidents</Text>
        <IncidentTable incidents={live.length > 0 ? [...live, ...recent_incidents].slice(0, 10) : recent_incidents} />
      </Card>
    </Stack>
  );
}
