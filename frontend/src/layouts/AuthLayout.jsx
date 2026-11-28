import {
  ActionIcon,
  Box,
  Center,
  Container,
  Group,
  Paper,
  Text,
  ThemeIcon,
  Tooltip,
  useComputedColorScheme,
  useMantineColorScheme,
} from '@mantine/core';
import { Suspense } from 'react';
import { IconMoon, IconShieldCheck, IconSun } from '@tabler/icons-react';
import { Navigate, Outlet, useLocation } from 'react-router-dom';
import RouteFallback from '../components/common/RouteFallback';
import { useAuth } from '../hooks/useAuth';
import { resolvePostLoginRedirect } from '../utils/redirects';

const AuthLayout = () => {
  const { isAuthenticated, isLoading, permissions } = useAuth();
  const location = useLocation();
  const { setColorScheme } = useMantineColorScheme();
  const computedColorScheme = useComputedColorScheme('light', { getInitialValueInEffect: true });

  const toggleColorScheme = () => setColorScheme(computedColorScheme === 'dark' ? 'light' : 'dark');

  // Redirect already-authenticated users away from /login and /register (including after a
  // cross-tab login even if `location.state.from` was populated by ProtectedRoute).
  if (!isLoading && isAuthenticated) {
    const redirectTo = resolvePostLoginRedirect(location.state?.from, permissions || []);
    return <Navigate to={redirectTo} replace />;
  }

  return (
    <Box mih="100vh" bg="var(--mantine-color-body)" py="md" px="md">
      <Group component="header" justify="flex-end">
        <Tooltip label="Toggle color scheme">
          <ActionIcon
            variant="default"
            size="lg"
            onClick={toggleColorScheme}
            aria-label="Toggle color scheme"
          >
            {computedColorScheme === 'dark' ? <IconSun size={18} /> : <IconMoon size={18} />}
          </ActionIcon>
        </Tooltip>
      </Group>
      <Center component="main" mih="calc(100vh - 96px)">
        <Container size={440} w="100%">
          <Group justify="center" mb="lg" gap="xs">
            <ThemeIcon size="lg" radius="md" color="indigo">
              <IconShieldCheck size={22} />
            </ThemeIcon>
            <Text fw={700} size="xl">
              CodeDead IAM
            </Text>
          </Group>
          <Paper withBorder shadow="md" p="xl" radius="md">
            <Suspense fallback={<RouteFallback minHeight="240px" />}>
              <Outlet />
            </Suspense>
          </Paper>
        </Container>
      </Center>
    </Box>
  );
};

export default AuthLayout;
