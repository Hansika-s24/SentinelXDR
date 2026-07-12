import { Badge, Card, Center, Loader, Stack, Table, Text, Title } from '@mantine/core';
import { useQuery } from '@tanstack/react-query';
import { api } from '../api/client';

const CRIT_COLOR: Record<string, string> = {
  crown_jewel: 'red', high: 'orange', medium: 'yellow', low: 'gray',
};

export function AssetsPage() {
  const { data, isLoading, isError } = useQuery({ queryKey: ['assets'], queryFn: api.assets });

  return (
    <Stack gap="lg">
      <Title order={2}>Asset inventory</Title>
      <Card withBorder radius="md" padding="lg">
        {isLoading && <Center py="xl"><Loader /></Center>}
        {isError && <Text c="red">Failed to load assets.</Text>}
        {data && data.length === 0 && <Text c="dimmed" size="sm">No assets registered.</Text>}
        {data && data.length > 0 && (
          <Table verticalSpacing="sm" highlightOnHover>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Hostname</Table.Th>
                <Table.Th>IP</Table.Th>
                <Table.Th>Criticality</Table.Th>
                <Table.Th>Owner</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {data.map((a) => (
                <Table.Tr key={a.hostname}>
                  <Table.Td fw={500}>{a.hostname}</Table.Td>
                  <Table.Td>{a.ip ?? '—'}</Table.Td>
                  <Table.Td>
                    <Badge color={CRIT_COLOR[a.criticality] ?? 'gray'} variant="light" tt="capitalize">
                      {a.criticality.replace('_', ' ')}
                    </Badge>
                  </Table.Td>
                  <Table.Td>{a.owner ?? '—'}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </Card>
    </Stack>
  );
}
