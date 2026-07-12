import { Table, Text, Anchor } from '@mantine/core';
import { Link } from 'react-router-dom';
import type { Incident } from '../api/types';
import { RiskPill, SeverityBadge } from './common';

export function IncidentTable({ incidents }: { incidents: Incident[] }) {
  if (incidents.length === 0) {
    return <Text c="dimmed" size="sm" py="lg" ta="center">No incidents yet.</Text>;
  }
  return (
    <Table highlightOnHover verticalSpacing="sm" striped="odd">
      <Table.Thead>
        <Table.Tr>
          <Table.Th>Title</Table.Th>
          <Table.Th>Severity</Table.Th>
          <Table.Th>Risk</Table.Th>
          <Table.Th>Asset</Table.Th>
          <Table.Th>Status</Table.Th>
        </Table.Tr>
      </Table.Thead>
      <Table.Tbody>
        {incidents.map((i) => (
          <Table.Tr key={i.incident_id}>
            <Table.Td>
              <Anchor component={Link} to={`/incidents/${i.incident_id}`} fw={500}>
                {i.title}
              </Anchor>
            </Table.Td>
            <Table.Td><SeverityBadge severity={i.severity} /></Table.Td>
            <Table.Td><RiskPill score={i.risk_score} /></Table.Td>
            <Table.Td>{i.asset_hostname ?? '—'}</Table.Td>
            <Table.Td tt="capitalize">{i.status.replace('_', ' ')}</Table.Td>
          </Table.Tr>
        ))}
      </Table.Tbody>
    </Table>
  );
}
