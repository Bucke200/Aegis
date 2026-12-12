import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { fetchMe } from '../api/auth'
import { fetchEvidenceDetail } from '../api/evidence'
import { fetchIncident } from '../api/incidents'
import type { AccountSummary, Incident, IncidentDetail, MeResponse } from '../api/types'
import { fetchDirectory } from '../api/users'
import { fetchOfficialAccounts } from '../api/vips'
import { AuthProvider } from '../auth/AuthContext'
import { IncidentDetailPage } from './IncidentDetailPage'

vi.mock('../api/incidents', () => ({
  fetchIncident: vi.fn(),
  changeStatus: vi.fn(),
  assignIncident: vi.fn(),
  addNote: vi.fn(),
}))

vi.mock('../api/evidence', () => ({
  fetchEvidenceDetail: vi.fn(),
  fetchArtifactBlob: vi.fn(),
  fetchManifestBlob: vi.fn(),
  exportEvidence: vi.fn(),
}))

vi.mock('../api/users', () => ({
  fetchDirectory: vi.fn(),
}))

vi.mock('../api/vips', () => ({
  fetchOfficialAccounts: vi.fn(),
}))

vi.mock('../api/auth', () => ({
  login: vi.fn(),
  logout: vi.fn(),
  fetchMe: vi.fn(),
  updateMe: vi.fn(),
  enrollMfa: vi.fn(),
  verifyMfa: vi.fn(),
}))

const incident: Incident = {
  id: 'incident-1',
  subject_type: 'item',
  item_id: 'item-1',
  account_id: null,
  source: 'manual',
  language: 'en',
  risk_score: 0.8,
  severity: 'high',
  threat_types: ['violent_threat'],
  explanation: 'test',
  status: 'new',
  assignee_id: null,
  campaign_id: null,
  outcome: null,
  source_removed: false,
  below_threshold: false,
  merged_into_id: null,
  created_at: '2026-10-05T12:00:00Z',
  updated_at: '2026-10-05T12:00:00Z',
  vip_ids: [],
  item: {
    id: 'item-1',
    source: 'manual',
    platform_item_id: 'post-1',
    url: 'https://example.test/post',
    text: 'threat text',
    language: 'en',
    collected_at: '2026-10-05T12:00:00Z',
  },
  assignee: null,
  account: null,
}

function detailFor(sourceRemoved: boolean): IncidentDetail {
  return {
    incident: { ...incident, source_removed: sourceRemoved },
    detections: [],
    account: null,
    campaign: null,
    history: [],
    notes: [],
    evidence: [],
    attached_items: [],
  }
}

const suspectAccount: AccountSummary = {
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

function accountDetail(): IncidentDetail {
  return {
    incident: {
      ...incident,
      subject_type: 'account',
      item_id: null,
      account_id: 'account-1',
      language: null,
      vip_ids: ['vip-1'],
      item: null,
      account: suspectAccount,
      predecessor_id: 'predecessor-1',
    },
    detections: [
      {
        id: 'detection-1',
        detector: 'impersonation',
        model_version: 'impersonation-v1',
        input_variant: 'text',
        score: 0.82,
        label: 'impersonation',
        spans: [],
        details: {
          components: { handle: 0.95, display_name: 0.9, metadata: 0.6, avatar: 0, bio: 0.75 },
          discount: 1,
          threshold: 0.7,
          prescreen_score: 0.65,
          state: 'scored',
        },
        created_at: '2026-10-05T12:00:00Z',
      },
    ],
    account: suspectAccount,
    campaign: null,
    history: [],
    notes: [],
    evidence: [],
    attached_items: [
      {
        item: {
          id: 'item-9',
          source: 'telegram',
          platform_item_id: 'tg-9',
          url: 'https://example.test/tg-9',
          text: 'attached impersonator post',
          language: 'en',
          collected_at: '2026-10-05T11:00:00Z',
        },
        item_risk: 0.66,
        attached_at: '2026-10-05T12:00:00Z',
        merged_into_id: 'incident-1',
        item_incident_id: 'merged-item-1',
      },
    ],
  }
}

function meFor(): MeResponse {
  return {
    user: {
      id: 'user-1',
      email: 'user@example.test',
      display_name: 'User',
      role: 'viewer',
      mfa_enabled: false,
      slack_user_id: null,
      is_active: true,
      created_at: '2026-10-05T12:00:00Z',
    },
    scopes: [],
  }
}

function renderPage() {
  vi.mocked(fetchMe).mockResolvedValue(meFor())
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={['/incidents/incident-1']}>
        <AuthProvider>
          <Routes>
            <Route path="/incidents/:incidentId" element={<IncidentDetailPage />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('IncidentDetailPage source removed badge', () => {
  beforeEach(() => {
    vi.mocked(fetchDirectory).mockResolvedValue([])
    vi.mocked(fetchOfficialAccounts).mockResolvedValue([])
    vi.mocked(fetchEvidenceDetail).mockResolvedValue({
      incident_id: 'incident-1',
      artifacts: [],
      manifests: [],
      captures: [],
    })
  })

  it('shows the badge when source_removed is true', async () => {
    vi.mocked(fetchIncident).mockResolvedValue(detailFor(true))
    renderPage()

    expect(await screen.findByTestId('source-removed-badge')).toHaveTextContent('Source removed')
  })

  it('hides the badge when source_removed is false', async () => {
    vi.mocked(fetchIncident).mockResolvedValue(detailFor(false))
    renderPage()

    expect(await screen.findByText('threat text')).toBeInTheDocument()
    expect(screen.queryByTestId('source-removed-badge')).not.toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Open source' })).toHaveAttribute('href', 'https://example.test/post')
  })

  it('shows the impersonation pending badge only while the author is being scored', async () => {
    vi.mocked(fetchIncident).mockResolvedValue({
      ...detailFor(false),
      incident: { ...incident, author_impersonation_pending: true },
    })
    renderPage()

    expect(await screen.findByTestId('impersonation-pending')).toHaveTextContent('Impersonation check pending')
  })

  it('shows the merged banner and read-only workflow notices with a link to the account incident', async () => {
    vi.mocked(fetchIncident).mockResolvedValue({
      ...detailFor(false),
      incident: { ...incident, merged_into_id: 'account-incident-1' },
    })
    renderPage()

    const banner = await screen.findByTestId('merged-banner')
    expect(banner).toHaveTextContent(/merged into an account incident/i)
    expect(screen.getAllByRole('link', { name: 'View account incident' }).length).toBeGreaterThan(0)
    expect(screen.getAllByRole('link', { name: 'View account incident' })[0]).toHaveAttribute(
      'href',
      '/incidents/account-incident-1',
    )
    expect(screen.queryByRole('button', { name: 'Under review' })).not.toBeInTheDocument()
  })

  it('renders account profiles, component scores, attached timeline, and predecessor link', async () => {
    vi.mocked(fetchOfficialAccounts).mockResolvedValue([
      {
        id: 'official-1',
        vip_id: 'vip-1',
        source: 'telegram',
        platform_account_id: 'official-9',
        handle: 'real_official',
        display_name: 'Real Official',
        bio: 'official bio',
        verification_evidence: null,
        profile_refreshed_at: null,
        verified_at: null,
      },
    ])
    vi.mocked(fetchIncident).mockResolvedValue(accountDetail())
    renderPage()

    expect((await screen.findAllByText(/@fake_official/)).length).toBeGreaterThan(0)
    expect(await screen.findByText(/@real_official/)).toBeInTheDocument()
    expect(screen.getAllByTestId('component-score')).toHaveLength(5)
    expect(screen.getByText('handle')).toBeInTheDocument()
    expect(await screen.findByText('attached impersonator post')).toBeInTheDocument()
    expect(screen.getByText('risk 0.66')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'View merged incident' })).toHaveAttribute(
      'href',
      '/incidents/merged-item-1',
    )
    expect(screen.getByRole('link', { name: 'view predecessor' })).toHaveAttribute('href', '/incidents/predecessor-1')
  })
})
