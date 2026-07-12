import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MantineProvider } from '@mantine/core';
import { MemoryRouter } from 'react-router-dom';
import { IncidentTable } from '../components/IncidentTable';
import type { Incident } from '../api/types';

function wrap(ui: React.ReactNode) {
  return render(
    <MantineProvider>
      <MemoryRouter>{ui}</MemoryRouter>
    </MantineProvider>,
  );
}

const incident = (over: Partial<Incident> = {}): Incident => ({
  incident_id: 'i1',
  title: 'Malicious outbound',
  status: 'new',
  severity: 'critical',
  risk_score: 90,
  signals: [],
  timeline: [],
  asset_hostname: 'web01',
  observables: [],
  tags: [],
  created_at: '2024-01-01T00:00:00Z',
  updated_at: '2024-01-01T00:00:00Z',
  ...over,
});

describe('IncidentTable', () => {
  it('renders a row per incident with its title and asset', () => {
    wrap(<IncidentTable incidents={[incident(), incident({ incident_id: 'i2', title: 'Recon', asset_hostname: 'db01' })]} />);
    expect(screen.getByText('Malicious outbound')).toBeInTheDocument();
    expect(screen.getByText('Recon')).toBeInTheDocument();
    expect(screen.getByText('db01')).toBeInTheDocument();
  });

  it('shows an empty state when there are no incidents', () => {
    wrap(<IncidentTable incidents={[]} />);
    expect(screen.getByText(/no incidents/i)).toBeInTheDocument();
  });
});
