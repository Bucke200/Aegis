import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { fetchOfficialAccounts } from '../../api/vips'
import type { AccountSummary, Incident, OfficialAccount } from '../../api/types'
import { ProfilesPanel } from './ProfilesPanel'

vi.mock('../../api/vips', () => ({
  fetchOfficialAccounts: vi.fn(),
}))

const suspect: AccountSummary = {
  id: 'account-1',
  source: 'telegram',
  platform_account_id: 'acct-9',
  handle: 'fake_official',
  display_name: 'Fake Official',
  bio: 'suspect bio',
  followers: 10,
  verified: false,
  avatar_object_key: null,
  created_at_platform: null,
  self_labels: [],
}

const official: OfficialAccount = {
  id: 'official-1',
  vip_id: 'vip-1',
  source: 'telegram',
  platform_account_id: 'official-9',
  handle: 'real_official',
  display_name: 'Real Official',
  bio: 'official bio',
  verification_evidence: 'press page',
  profile_refreshed_at: null,
  verified_at: null,
}

const incident = {
  id: 'incident-1',
  vip_ids: ['vip-1'],
} as Incident

function renderPanel() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={queryClient}>
      <ProfilesPanel incident={incident} suspect={suspect} />
    </QueryClientProvider>,
  )
}

describe('ProfilesPanel', () => {
  beforeEach(() => {
    vi.mocked(fetchOfficialAccounts).mockReset()
  })

  it('shows suspect and official profiles side by side', async () => {
    vi.mocked(fetchOfficialAccounts).mockResolvedValue([official])
    renderPanel()

    expect(screen.getByText('Suspect profile')).toBeInTheDocument()
    expect(screen.getByText(/@fake_official/)).toBeInTheDocument()
    expect(await screen.findByText(/@real_official/)).toBeInTheDocument()
    expect(screen.getByText('Real Official')).toBeInTheDocument()
    expect(fetchOfficialAccounts).toHaveBeenCalledWith('vip-1')
  })

  it('shows an unavailable state when the officials fetch fails', async () => {
    vi.mocked(fetchOfficialAccounts).mockRejectedValue(new Error('unavailable'))
    renderPanel()

    expect(await screen.findByRole('alert')).toHaveTextContent('Official accounts unavailable.')
    expect(screen.queryByText('No official accounts recorded for this VIP.')).not.toBeInTheDocument()
  })

  it('shows a fallback when the VIP has no official accounts', async () => {
    vi.mocked(fetchOfficialAccounts).mockResolvedValue([])
    renderPanel()

    expect(
      await screen.findByText('No official accounts recorded for this VIP.'),
    ).toBeInTheDocument()
  })
})
