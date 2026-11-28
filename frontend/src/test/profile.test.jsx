import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import AppRoutes from '../routes/AppRoutes';
import { authService } from '../services/authService';
import { profileService } from '../services/profileService';
import { renderWithProviders } from './testUtils';

vi.mock('../services/authService', () => ({
  authService: {
    login: vi.fn(),
    register: vi.fn(),
    logout: vi.fn(),
    logoutAll: vi.fn(),
    refresh: vi.fn(),
    me: vi.fn(),
  },
}));

vi.mock('../services/profileService', () => ({
  profileService: {
    getProfile: vi.fn(),
    updateProfile: vi.fn(),
    changePassword: vi.fn(),
    deleteAccount: vi.fn(),
  },
}));

const regularUser = {
  id: 'u-self',
  first_name: 'Jane',
  last_name: 'Member',
  email: 'jane@example.com',
  status: 'active',
  roles: [{ id: 'r4', name: 'User' }],
  profile: {},
};

describe('ProfilePage account deletion', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    profileService.getProfile.mockResolvedValue(regularUser);
  });

  it('allows a user with profile.delete to confirm password and permanently delete their account', async () => {
    const user = userEvent.setup();
    profileService.deleteAccount.mockResolvedValue({ success: true });

    renderWithProviders(<AppRoutes />, {
      initialEntries: ['/profile'],
      initialSession: {
        user: regularUser,
        permissions: ['profile.read', 'profile.update', 'profile.delete'],
      },
    });

    await user.click(await screen.findByRole('button', { name: /delete my account/i }));
    expect(await screen.findByText(/confirm account deletion/i)).toBeInTheDocument();

    await user.type(
      screen.getByLabelText(/^enter your current password to confirm/i),
      'StrongPass123!'
    );
    await user.click(screen.getByRole('button', { name: /permanently delete account/i }));

    await waitFor(() => {
      expect(profileService.deleteAccount).toHaveBeenCalledWith('StrongPass123!');
    });
    expect(await screen.findByRole('heading', { name: /sign in/i })).toBeInTheDocument();
  });

  it('shows API error message inside the confirmation modal when deletion fails', async () => {
    const user = userEvent.setup();
    profileService.deleteAccount.mockRejectedValue({
      response: {
        status: 400,
        data: {
          success: false,
          error: { code: 'INVALID_CURRENT_PASSWORD', message: 'Current password is incorrect' },
        },
      },
    });

    renderWithProviders(<AppRoutes />, {
      initialEntries: ['/profile'],
      initialSession: {
        user: regularUser,
        permissions: ['profile.read', 'profile.update', 'profile.delete'],
      },
    });

    await user.click(await screen.findByRole('button', { name: /delete my account/i }));
    await user.type(
      await screen.findByLabelText(/^enter your current password to confirm/i),
      'WrongPass123!'
    );
    await user.click(screen.getByRole('button', { name: /permanently delete account/i }));

    expect(
      (await screen.findAllByText(/current password is incorrect/i)).length
    ).toBeGreaterThanOrEqual(1);
  });

  it('displays LAST_SUPER_ADMIN_PROTECTED error message when deletion is rejected', async () => {
    const user = userEvent.setup();
    profileService.deleteAccount.mockRejectedValue({
      response: {
        status: 409,
        data: {
          code: 'LAST_SUPER_ADMIN_PROTECTED',
          message: 'Cannot delete the last active Super Administrator account',
        },
      },
    });

    renderWithProviders(<AppRoutes />, {
      initialEntries: ['/profile'],
      initialSession: {
        user: regularUser,
        permissions: ['profile.read', 'profile.update', 'profile.delete'],
      },
    });

    await user.click(await screen.findByRole('button', { name: /delete my account/i }));
    await user.type(
      await screen.findByLabelText(/^enter your current password to confirm/i),
      'SuperAdmin123!'
    );
    await user.click(screen.getByRole('button', { name: /permanently delete account/i }));

    expect(
      (await screen.findAllByText(/cannot delete the last active super administrator account/i))
        .length
    ).toBeGreaterThanOrEqual(1);
  });

  it('hides the delete account section when the user lacks profile.delete', async () => {
    renderWithProviders(<AppRoutes />, {
      initialEntries: ['/profile'],
      initialSession: {
        user: regularUser,
        permissions: ['profile.read', 'profile.update'],
      },
    });

    expect(await screen.findByText(/personal information/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /delete my account/i })).not.toBeInTheDocument();
  });

  it('requires current password when changing email and revokes local session afterward', async () => {
    const user = userEvent.setup();
    profileService.updateProfile.mockResolvedValue({
      ...regularUser,
      email: 'jane.new@example.com',
      email_verified: false,
    });

    renderWithProviders(<AppRoutes />, {
      initialEntries: ['/profile'],
      initialSession: {
        user: regularUser,
        permissions: ['profile.read', 'profile.update'],
      },
    });

    const emailInput = await screen.findByLabelText(/email address/i);
    await user.clear(emailInput);
    await user.type(emailInput, 'jane.new@example.com');

    const pwConfirm = await screen.findByLabelText(
      /current password \(required to change email\)/i
    );
    await user.type(pwConfirm, 'StrongPass123!');
    await user.click(screen.getByRole('button', { name: /save changes/i }));

    await waitFor(() => {
      expect(profileService.updateProfile).toHaveBeenCalledWith(
        expect.objectContaining({
          email: 'jane.new@example.com',
          current_password: 'StrongPass123!',
        })
      );
    });
    expect(await screen.findByRole('heading', { name: /sign in/i })).toBeInTheDocument();
  });

  it('informs the user when email change transitions account to pending_verification', async () => {
    const user = userEvent.setup();
    profileService.updateProfile.mockResolvedValue({
      ...regularUser,
      email: 'jane.verify@example.com',
      email_verified: false,
      status: 'pending_verification',
    });

    renderWithProviders(<AppRoutes />, {
      initialEntries: ['/profile'],
      initialSession: {
        user: regularUser,
        permissions: ['profile.read', 'profile.update'],
      },
    });

    const emailInput = await screen.findByLabelText(/email address/i);
    await user.clear(emailInput);
    await user.type(emailInput, 'jane.verify@example.com');

    const pwConfirm = await screen.findByLabelText(
      /current password \(required to change email\)/i
    );
    await user.type(pwConfirm, 'StrongPass123!');
    await user.click(screen.getByRole('button', { name: /save changes/i }));

    await waitFor(() => {
      expect(profileService.updateProfile).toHaveBeenCalledWith(
        expect.objectContaining({
          email: 'jane.verify@example.com',
          current_password: 'StrongPass123!',
        })
      );
    });
    expect(
      await screen.findByText(/verify your new email address before signing in again/i)
    ).toBeInTheDocument();
    expect(await screen.findByRole('heading', { name: /sign in/i })).toBeInTheDocument();
  });

  it('allows signing out all devices via logoutAll', async () => {
    const user = userEvent.setup();
    authService.logoutAll.mockResolvedValue();

    renderWithProviders(<AppRoutes />, {
      initialEntries: ['/profile'],
      initialSession: {
        user: regularUser,
        permissions: ['profile.read', 'profile.update'],
      },
    });

    await user.click(await screen.findByRole('button', { name: /sign out all devices/i }));

    await waitFor(() => {
      expect(authService.logoutAll).toHaveBeenCalled();
    });
    expect(await screen.findByRole('heading', { name: /sign in/i })).toBeInTheDocument();
  });

  it('keeps user on ProfilePage and shows an error when logoutAll fails', async () => {
    const user = userEvent.setup();
    authService.logoutAll.mockRejectedValue({
      response: {
        status: 503,
        data: {
          success: false,
          error: { code: 'SERVICE_UNAVAILABLE', message: 'Backend temporarily unavailable' },
        },
      },
    });

    renderWithProviders(<AppRoutes />, {
      initialEntries: ['/profile'],
      initialSession: {
        user: regularUser,
        permissions: ['profile.read', 'profile.update'],
      },
    });

    await user.click(await screen.findByRole('button', { name: /sign out all devices/i }));

    expect(await screen.findByText(/backend temporarily unavailable/i)).toBeInTheDocument();
    expect(screen.getByText(/personal information/i)).toBeInTheDocument();
  });
});
