import { Box, NavLink, Stack, Text } from '@mantine/core';
import {
  IconBuilding,
  IconDashboard,
  IconHistory,
  IconKey,
  IconLockAccess,
  IconShieldLock,
  IconUserCircle,
  IconUsers,
  IconUsersGroup,
} from '@tabler/icons-react';
import { useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { usePermissions } from '../../hooks/usePermissions';
import classes from './SidebarNav.module.css';

const NAV_CATEGORIES = [
  {
    id: 'overview',
    label: 'Overview',
    items: [
      {
        label: 'Dashboard',
        path: '/',
        icon: IconDashboard,
        permission: null,
      },
    ],
  },
  {
    id: 'identity-access',
    label: 'Identity & Access',
    items: [
      {
        id: 'directory',
        label: 'Directory',
        icon: IconUsersGroup,
        children: [
          {
            label: 'Users',
            path: '/users',
            icon: IconUsers,
            permission: 'users.read',
          },
          {
            label: 'Organisations',
            path: '/organisations',
            icon: IconBuilding,
            permission: null,
          },
        ],
      },
      {
        id: 'access-control',
        label: 'Access Control',
        icon: IconLockAccess,
        children: [
          {
            label: 'Roles',
            path: '/roles',
            icon: IconShieldLock,
            permission: 'roles.read',
          },
          {
            label: 'Permissions',
            path: '/permissions',
            icon: IconKey,
            permission: 'permissions.read',
          },
        ],
      },
    ],
  },
  {
    id: 'security',
    label: 'Security',
    items: [
      {
        label: 'Audit Logs',
        path: '/audit-logs',
        icon: IconHistory,
        permission: 'audit_logs.read',
      },
    ],
  },
  {
    id: 'account',
    label: 'Account',
    items: [
      {
        label: 'My Profile',
        path: '/profile',
        icon: IconUserCircle,
        permission: 'profile.read',
      },
    ],
  },
];

function isPathActive(pathname, targetPath) {
  return targetPath === '/'
    ? pathname === '/'
    : pathname === targetPath || pathname.startsWith(`${targetPath}/`);
}

const SidebarNav = ({ onNavigate }) => {
  const location = useLocation();
  const navigate = useNavigate();
  const { hasPermission } = usePermissions();
  const [groupOverrides, setGroupOverrides] = useState({});

  const handleLinkClick = (event, path) => {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) {
      return;
    }
    event.preventDefault();
    navigate(path);
    if (onNavigate) onNavigate();
  };

  const handleGroupToggle = (groupId, nextOpened) => {
    setGroupOverrides((prev) => ({
      ...prev,
      [groupId]: {
        opened: nextOpened,
        pathname: location.pathname,
      },
    }));
  };

  const visibleCategories = NAV_CATEGORIES.map((category) => {
    const visibleItems = category.items.flatMap((item) => {
      if (item.children) {
        const visibleChildren = item.children.filter(
          (child) => !child.permission || hasPermission(child.permission)
        );
        if (visibleChildren.length === 0) {
          return [];
        }
        // Avoid rendering a collapsible sub-menu for a single permitted item
        if (visibleChildren.length === 1) {
          return visibleChildren;
        }
        return [{ ...item, children: visibleChildren }];
      }

      if (item.permission && !hasPermission(item.permission)) {
        return [];
      }

      return [item];
    });

    return { ...category, items: visibleItems };
  }).filter((category) => category.items.length > 0);

  const renderLeafLink = (item, nested = false) => {
    const Icon = item.icon;
    const active = isPathActive(location.pathname, item.path);

    return (
      <NavLink
        key={item.path}
        href={item.path}
        label={item.label}
        leftSection={<Icon size={nested ? 16 : 18} stroke={1.7} />}
        active={active}
        aria-current={active ? 'page' : undefined}
        classNames={{
          root: classes.navLink,
          label: classes.navLabel,
        }}
        onClick={(event) => handleLinkClick(event, item.path)}
      />
    );
  };

  return (
    <Stack gap="md">
      {visibleCategories.map((category) => (
        <Box key={category.id} className={classes.category}>
          <Text component="p" className={classes.categoryLabel} mb={0}>
            {category.label}
          </Text>
          {category.items.map((item) => {
            if (!item.children) {
              return renderLeafLink(item);
            }

            const GroupIcon = item.icon;
            const hasActiveChild = item.children.some((child) =>
              isPathActive(location.pathname, child.path)
            );
            const override = groupOverrides[item.id];
            const isOpen =
              override && (!hasActiveChild || override.pathname === location.pathname)
                ? override.opened
                : true;

            return (
              <NavLink
                key={item.id}
                component="button"
                type="button"
                label={item.label}
                leftSection={<GroupIcon size={18} stroke={1.7} />}
                opened={isOpen}
                active={hasActiveChild && !isOpen}
                mod={{ 'has-active': hasActiveChild || undefined }}
                classNames={{
                  root: `${classes.navLink} ${classes.groupLink}`,
                  label: classes.navLabel,
                  children: classes.children,
                }}
                childrenOffset={0}
                onChange={(nextOpened) => handleGroupToggle(item.id, nextOpened)}
              >
                {item.children.map((child) => renderLeafLink(child, true))}
              </NavLink>
            );
          })}
        </Box>
      ))}
    </Stack>
  );
};

export default SidebarNav;
