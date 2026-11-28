import {
  ActionIcon,
  AppShell,
  Avatar,
  Burger,
  Button,
  Group,
  Menu,
  ScrollArea,
  Text,
  ThemeIcon,
  Tooltip,
  UnstyledButton,
  useComputedColorScheme,
  useMantineColorScheme,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import {
  IconLogout,
  IconMoon,
  IconShieldCheck,
  IconSun,
  IconUserCircle,
} from '@tabler/icons-react';
import { Suspense, useState } from 'react';
import { Outlet, useNavigate } from 'react-router-dom';
import RouteFallback from '../components/common/RouteFallback';
import SidebarNav from '../components/navigation/SidebarNav';
import { useAuth } from '../hooks/useAuth';
import { usePermissions } from '../hooks/usePermissions';
import { formatUserName } from '../utils/formatters';

const DashboardLayout = () => {
  const [opened, { toggle, close }] = useDisclosure();
  const [loggingOut, setLoggingOut] = useState(false);
  const { user, logout } = useAuth();
  const { hasPermission } = usePermissions();
  const navigate = useNavigate();
  const { setColorScheme } = useMantineColorScheme();
  const computedColorScheme = useComputedColorScheme('light', { getInitialValueInEffect: true });
  const toggleColorScheme = () => setColorScheme(computedColorScheme === 'dark' ? 'light' : 'dark');

  const handleLogout = async () => {
    if (loggingOut) return;
    setLoggingOut(true);
    close();
    try {
      await logout();
      navigate('/login', { replace: true, state: null });
    } finally {
      setLoggingOut(false);
    }
  };

  const fullName = formatUserName(user);
  const initials =
    `${user?.first_name?.[0] || ''}${user?.last_name?.[0] || ''}`.toUpperCase() || 'U';

  return (
    <AppShell
      header={{ height: 60 }}
      navbar={{ width: 260, breakpoint: 'sm', collapsed: { mobile: !opened } }}
      padding="md"
    >
      <AppShell.Header>
        <Group h="100%" px="md" justify="space-between">
          <Group gap="sm">
            <Burger
              opened={opened}
              onClick={toggle}
              hiddenFrom="sm"
              size="sm"
              aria-label="Toggle navigation menu"
            />
            <ThemeIcon size="md" radius="md" color="indigo">
              <IconShieldCheck size={18} />
            </ThemeIcon>
            <Text fw={700} size="lg">
              CodeDead IAM
            </Text>
          </Group>

          <Group gap="sm">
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

            <Menu shadow="md" width={220} position="bottom-end">
              <Menu.Target>
                <UnstyledButton aria-label="Account menu" style={{ cursor: 'pointer' }}>
                  <Group gap="xs">
                    <Avatar color="indigo" radius="xl" size="sm">
                      {initials}
                    </Avatar>
                    <Text size="sm" fw={500} visibleFrom="xs">
                      {fullName || user?.email}
                    </Text>
                  </Group>
                </UnstyledButton>
              </Menu.Target>
              <Menu.Dropdown>
                <Menu.Label>{user?.email}</Menu.Label>
                {hasPermission('profile.read') && (
                  <>
                    <Menu.Item
                      leftSection={<IconUserCircle size={16} />}
                      onClick={() => navigate('/profile')}
                    >
                      My Profile
                    </Menu.Item>
                    <Menu.Divider />
                  </>
                )}
                <Menu.Item
                  color="red"
                  leftSection={<IconLogout size={16} />}
                  onClick={handleLogout}
                >
                  Sign Out
                </Menu.Item>
              </Menu.Dropdown>
            </Menu>
          </Group>
        </Group>
      </AppShell.Header>

      <AppShell.Navbar p="md">
        <AppShell.Section grow component={ScrollArea} mx="-xs" px="xs" type="auto">
          <SidebarNav onNavigate={close} />
        </AppShell.Section>
        <AppShell.Section
          pt="sm"
          mt="sm"
          style={{ borderTop: '1px solid var(--mantine-color-default-border)' }}
        >
          <Button
            variant="light"
            color="red"
            fullWidth
            justify="flex-start"
            leftSection={<IconLogout size={18} stroke={1.7} />}
            loading={loggingOut}
            onClick={handleLogout}
          >
            Log Out
          </Button>
        </AppShell.Section>
      </AppShell.Navbar>

      <AppShell.Main>
        <Suspense fallback={<RouteFallback minHeight="50vh" />}>
          <Outlet />
        </Suspense>
      </AppShell.Main>
    </AppShell>
  );
};

export default DashboardLayout;
