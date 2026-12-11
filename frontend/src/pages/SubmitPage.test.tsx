import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { fetchMe } from '../api/auth'
import { ApiError } from '../api/client'
import {
  createSubmission,
  fetchSubmission,
  fetchSubmissions,
  patchSubmissionText,
} from '../api/submissions'
import type { Incident, MeResponse, Submission, SubmissionDetail, SubmissionStatus, UserRole } from '../api/types'
import { fetchVips } from '../api/vips'
import { AuthProvider } from '../auth/AuthContext'
import { SubmitPage } from './SubmitPage'

vi.mock('../api/submissions', () => ({
  createSubmission: vi.fn(),
  fetchSubmissions: vi.fn(),
  fetchSubmission: vi.fn(),
  patchSubmissionText: vi.fn(),
}))

vi.mock('../api/vips', () => ({
  fetchVips: vi.fn(),
}))

vi.mock('../api/auth', () => ({
  login: vi.fn(),
  logout: vi.fn(),
  fetchMe: vi.fn(),
  updateMe: vi.fn(),
  enrollMfa: vi.fn(),
  verifyMfa: vi.fn(),
}))

function submission(status: SubmissionStatus, overrides: Partial<Submission> = {}): Submission {
  return {
    id: 'submission-1',
    url: 'https://example.test/post',
    normalized_url: 'https://example.test/post',
    kind: 'post',
    submitted_by: 'user-1',
    vip_id: 'vip-1',
    note: null,
    analyst_text: null,
    status,
    extractor: null,
    error: null,
    item_dedup_key: null,
    account_id: null,
    created_at: '2026-10-05T12:00:00Z',
    updated_at: '2026-10-05T12:00:00Z',
    ...overrides,
  }
}

const incident = { id: 'incident-9' } as Incident

function detail(status: SubmissionStatus, incidentValue: Incident | null = null, overrides: Partial<Submission> = {}): SubmissionDetail {
  return {
    submission: submission(status, overrides),
    item: null,
    incident: incidentValue,
    account: null,
  }
}

function meFor(role: UserRole): MeResponse {
  return {
    user: {
      id: 'user-1',
      email: 'user@example.test',
      display_name: 'User',
      role,
      mfa_enabled: false,
      slack_user_id: null,
      is_active: true,
      created_at: '2026-10-05T12:00:00Z',
    },
    scopes: [],
  }
}

function renderSubmit(role: UserRole = 'analyst') {
  vi.mocked(fetchMe).mockResolvedValue(meFor(role))
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={['/submit']}>
        <AuthProvider>
          <SubmitPage />
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('SubmitPage', () => {
  beforeEach(() => {
    vi.mocked(fetchVips).mockResolvedValue([
      {
        id: 'vip-1',
        name: 'E2E VIP',
        sensitivity: 'high',
        monitoring_active: true,
        config_version: 1,
        created_at: '2026-10-05T12:00:00Z',
      },
    ])
    vi.mocked(fetchSubmissions).mockResolvedValue([])
    vi.mocked(createSubmission).mockReset()
    vi.mocked(patchSubmissionText).mockReset()
    vi.mocked(fetchSubmission).mockReset()
  })

  it('creates a submission with the right payload and shows the queued status', async () => {
    const user = userEvent.setup()
    vi.mocked(createSubmission).mockResolvedValue(submission('queued'))
    vi.mocked(fetchSubmission).mockResolvedValue(detail('queued'))
    renderSubmit()

    await user.type(await screen.findByLabelText('URL'), 'https://example.test/post')
    await user.selectOptions(screen.getByLabelText('VIP'), 'vip-1')
    await user.type(screen.getByLabelText('Note'), '  check this  ')
    await user.type(screen.getByLabelText('Analyst text'), '  threat text  ')
    await user.click(screen.getByRole('button', { name: 'Submit' }))

    await waitFor(() =>
      expect(createSubmission).toHaveBeenCalledWith({
        url: 'https://example.test/post',
        vip_id: 'vip-1',
        note: 'check this',
        analyst_text: 'threat text',
      }),
    )
    expect(await screen.findByTestId('submission-status')).toHaveTextContent('queued')
  })

  it('moves through needs_text, PATCHes the text, and then shows published with an incident link', async () => {
    const user = userEvent.setup()
    let phase: 'needs_text' | 'published' = 'needs_text'
    vi.mocked(createSubmission).mockResolvedValue(submission('queued'))
    vi.mocked(fetchSubmission).mockImplementation(async () =>
      phase === 'needs_text' ? detail('needs_text') : detail('published', incident),
    )
    vi.mocked(patchSubmissionText).mockImplementation(async () => {
      phase = 'published'
      return submission('published')
    })
    vi.mocked(fetchSubmissions).mockResolvedValue([submission('published')])
    renderSubmit()

    await user.type(await screen.findByLabelText('URL'), 'https://example.test/post')
    await user.click(screen.getByRole('button', { name: 'Submit' }))

    const textBox = await screen.findByLabelText('Provide the post text')
    await user.type(textBox, 'the missing text')
    await user.click(screen.getByRole('button', { name: 'Submit text' }))

    await waitFor(() => expect(patchSubmissionText).toHaveBeenCalledWith('submission-1', 'the missing text'))
    const link = await screen.findAllByRole('link', { name: 'View incident' })
    expect(link[0]).toHaveAttribute('href', '/incidents/incident-9')
    expect(screen.getAllByTestId('submission-status').map((chip) => chip.textContent)).toContain('published')
  })

  it('renders submitted rows with statuses and incident links from detail resolution', async () => {
    vi.mocked(fetchSubmissions).mockResolvedValue([submission('published'), submission('queued', { id: 'submission-2' })])
    vi.mocked(fetchSubmission).mockImplementation(async (id: string) =>
      id === 'submission-1' ? detail('published', incident) : detail('queued', null, { id }),
    )
    renderSubmit()

    const link = await screen.findByRole('link', { name: 'View incident' })
    expect(link).toHaveAttribute('href', '/incidents/incident-9')
    const statuses = screen.getAllByTestId('submission-status').map((chip) => chip.textContent)
    expect(statuses).toContain('published')
    expect(statuses).toContain('queued')
  })

  it('surfaces create errors via the API detail', async () => {
    const user = userEvent.setup()
    vi.mocked(createSubmission).mockRejectedValue(new ApiError(422, 'blocked url'))
    renderSubmit()

    await user.type(await screen.findByLabelText('URL'), 'https://example.test/post')
    await user.click(screen.getByRole('button', { name: 'Submit' }))

    expect(await screen.findByRole('alert')).toHaveTextContent('blocked url')
  })

  it('surfaces needs_text PATCH errors such as a missing profile handle', async () => {
    const user = userEvent.setup()
    vi.mocked(createSubmission).mockResolvedValue(submission('queued'))
    vi.mocked(fetchSubmission).mockResolvedValue(detail('needs_text'))
    vi.mocked(patchSubmissionText).mockRejectedValue(new ApiError(422, 'missing profile handle'))
    renderSubmit()

    await user.type(await screen.findByLabelText('URL'), 'https://example.test/profile')
    await user.click(screen.getByRole('button', { name: 'Submit' }))

    await user.type(await screen.findByLabelText('Provide the post text'), 'some text')
    await user.click(screen.getByRole('button', { name: 'Submit text' }))

    expect(await screen.findByRole('alert')).toHaveTextContent('missing profile handle')
  })

  it('shows a failed submission error from the detail payload', async () => {
    const user = userEvent.setup()
    vi.mocked(createSubmission).mockResolvedValue(submission('queued'))
    vi.mocked(fetchSubmission).mockResolvedValue(detail('failed', null, { error: 'fetch failed badly' }))
    renderSubmit()

    await user.type(await screen.findByLabelText('URL'), 'https://example.test/post')
    await user.click(screen.getByRole('button', { name: 'Submit' }))

    expect(await screen.findByRole('alert')).toHaveTextContent('fetch failed badly')
  })
})
