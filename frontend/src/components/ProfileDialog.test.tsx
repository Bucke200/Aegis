import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { fetchMe, updateMe } from '../api/auth'
import type { MeResponse } from '../api/types'
import { AuthProvider } from '../auth/AuthContext'
import { ProfileDialog } from './ProfileDialog'

vi.mock('../api/auth', () => ({
  login: vi.fn(),
  logout: vi.fn(),
  fetchMe: vi.fn(),
  updateMe: vi.fn(),
  enrollMfa: vi.fn(),
  verifyMfa: vi.fn(),
}))

function meWithSlack(slackUserId: string | null): MeResponse {
  return {
    user: {
      id: 'user-1',
      email: 'user@example.test',
      display_name: 'User',
      role: 'analyst',
      mfa_enabled: false,
      slack_user_id: slackUserId,
      is_active: true,
      created_at: '2026-10-05T12:00:00Z',
    },
    scopes: [],
  }
}

function renderDialog() {
  return render(
    <AuthProvider>
      <ProfileDialog />
    </AuthProvider>,
  )
}

describe('ProfileDialog', () => {
  beforeEach(() => {
    vi.mocked(updateMe).mockResolvedValue(meWithSlack(null))
  })

  it('saves and re-renders the stored Slack user ID', async () => {
    const user = userEvent.setup()
    vi.mocked(fetchMe)
      .mockResolvedValueOnce(meWithSlack(null))
      .mockResolvedValue(meWithSlack('U12345678'))
    renderDialog()

    await user.click(await screen.findByRole('button', { name: 'Profile' }))
    await user.type(screen.getByLabelText('Slack user ID'), 'U12345678')
    await user.click(screen.getByRole('button', { name: 'Save' }))

    await waitFor(() => expect(updateMe).toHaveBeenCalledWith({ slack_user_id: 'U12345678' }))
    await waitFor(() => expect(screen.queryByLabelText('Slack user ID')).not.toBeInTheDocument())

    await user.click(screen.getByRole('button', { name: 'Profile' }))
    expect(await screen.findByLabelText('Slack user ID')).toHaveValue('U12345678')
  })

  it('validates the Slack user ID client-side', async () => {
    const user = userEvent.setup()
    vi.mocked(fetchMe).mockResolvedValue(meWithSlack(null))
    renderDialog()

    await user.click(await screen.findByRole('button', { name: 'Profile' }))
    await user.type(screen.getByLabelText('Slack user ID'), 'bad')
    await user.click(screen.getByRole('button', { name: 'Save' }))

    expect(await screen.findByRole('alert')).toHaveTextContent('slack_user_id must match ^[UW][A-Z0-9]{8,16}$')
    expect(updateMe).not.toHaveBeenCalled()
  })

  it('sends an empty string to clear a stored Slack user ID', async () => {
    const user = userEvent.setup()
    vi.mocked(fetchMe).mockResolvedValue(meWithSlack('U12345678'))
    renderDialog()

    await user.click(await screen.findByRole('button', { name: 'Profile' }))
    const input = await screen.findByLabelText('Slack user ID')
    expect(input).toHaveValue('U12345678')
    await user.clear(input)
    await user.click(screen.getByRole('button', { name: 'Save' }))

    await waitFor(() => expect(updateMe).toHaveBeenCalledWith({ slack_user_id: '' }))
  })
})
