import { AppShell, Group, NavLink, Text, Button, Badge } from '@mantine/core';
import { IconShieldHalf, IconDashboard, IconAlertTriangle, IconServer } from '@tabler/icons-react';
import { Link, Outlet, useLocation } from 'react-router-dom';
import { useAuth } from '../auth';

const NAV = [
  { to: '/', label: 'Dashboard', icon: IconDashboard },
  { to: '/incidents', label: 'Incidents', icon: IconAlertTriangle },
  { to: '/assets', label: 'Assets', icon: IconServer },
];

export function AppLayout() {
  const location = useLocation();
  const { logout } = useAuth();

  return (
    <AppShell header={{ height: 56 }} navbar={{ width: 220, breakpoint: 'sm' }} padding="lg">
      <AppShell.Header>
        <Group h="100%" px="md" justify="space-between">
          <Group gap="xs">
            <IconShieldHalf size={24} color="var(--mantine-color-indigo-6)" />
            <Text fw={700} size="lg">SentinelXDR</Text>
            <Badge variant="light" color="indigo" size="sm">SOC</Badge>
          </Group>
          <Button variant="subtle" size="xs" onClick={logout}>Sign out</Button>
        </Group>
      </AppShell.Header>
      <AppShell.Navbar p="sm">
        {NAV.map(({ to, label, icon: Icon }) => (
          <NavLink
            key={to}
            component={Link}
            to={to}
            label={label}
            leftSection={<Icon size={18} />}
            active={to === '/' ? location.pathname === '/' : location.pathname.startsWith(to)}
          />
        ))}
      </AppShell.Navbar>
      <AppShell.Main><Outlet /></AppShell.Main>
    </AppShell>
  );
}
