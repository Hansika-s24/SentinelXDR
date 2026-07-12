import { Card, Center, Loader, Stack, Text, Title } from '@mantine/core';
import { useQuery } from '@tanstack/react-query';
import { api } from '../api/client';
import { IncidentTable } from '../components/IncidentTable';

export function IncidentsPage() {
  const { data, isLoading, isError } = useQuery({
    queryKey: ['incidents'],
    queryFn: api.incidents,
    refetchInterval: 15000,
  });

  return (
    <Stack gap="lg">
      <Title order={2}>Incidents</Title>
      <Card withBorder radius="md" padding="lg">
        {isLoading && <Center py="xl"><Loader /></Center>}
        {isError && <Text c="red">Failed to load incidents.</Text>}
        {data && <IncidentTable incidents={data} />}
      </Card>
    </Stack>
  );
}
