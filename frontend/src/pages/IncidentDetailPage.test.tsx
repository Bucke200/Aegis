import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { fetchMe } from '../api/auth'
import { fetchEvidenceDetail } from '../api/evidence'
import { fetchIncident } from '../api/incidents'
import type { Incident, IncidentDetail, MeResponse } from '../api/types'
import { fetchDirectory } from '../api/users'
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
  })
})
