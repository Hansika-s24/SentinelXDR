import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Button, Card, Center, Group, PasswordInput, Stack, Text, TextInput, Title,
} from '@mantine/core';
import { IconShieldHalf } from '@tabler/icons-react';
import { useAuth } from '../auth';

export function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError('');
    try {
      await login(username, password);
      navigate('/');
    } catch {
      setError('Invalid credentials');
    } finally {
      setLoading(false);
    }
  };

  return (
    <Center h="100vh">
      <Card withBorder radius="lg" padding="xl" w={380} shadow="sm">
        <Group gap="xs" mb="lg">
          <IconShieldHalf size={28} color="var(--mantine-color-indigo-6)" />
          <Title order={3}>SentinelXDR</Title>
        </Group>
        <Text size="sm" c="dimmed" mb="lg">Sign in to the SOC console.</Text>
        <form onSubmit={submit}>
          <Stack>
            <TextInput
              label="Username"
              value={username}
              onChange={(e) => setUsername(e.currentTarget.value)}
              required
            />
            <PasswordInput
              label="Password"
              value={password}
              onChange={(e) => setPassword(e.currentTarget.value)}
              required
            />
            {error && <Text c="red" size="sm">{error}</Text>}
            <Button type="submit" loading={loading} fullWidth mt="sm">Sign in</Button>
            <Text size="xs" c="dimmed" ta="center">Demo: admin / sentinel</Text>
          </Stack>
        </form>
      </Card>
    </Center>
  );
}
