import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { fetchMe } from '../../api/auth'
import { exportEvidence, fetchArtifactBlob, fetchEvidenceDetail, fetchManifestBlob } from '../../api/evidence'
import type { EvidenceDetail, MeResponse, UserRole } from '../../api/types'
import { AuthProvider } from '../../auth/AuthContext'
import { EvidencePanel } from './EvidencePanel'

vi.mock('../../api/evidence', () => ({
  fetchEvidenceDetail: vi.fn(),
  fetchArtifactBlob: vi.fn(),
  fetchManifestBlob: vi.fn(),
  exportEvidence: vi.fn(),
}))

vi.mock('../../api/auth', () => ({
  login: vi.fn(),
  logout: vi.fn(),
  fetchMe: vi.fn(),
  updateMe: vi.fn(),
  enrollMfa: vi.fn(),
  verifyMfa: vi.fn(),
}))

const detail: EvidenceDetail = {
  incident_id: 'incident-1',
  captures: [
    {
      id: 'capture-2',
      incident_id: 'incident-1',
      request_id: 'req-2',
      trigger: 'recapture',
      status: 'failed',
      attempts: 3,
      last_error: 'renderer timeout',
      manifest_version: null,
      requested_at: '2026-10-05T12:02:00Z',
      started_at: '2026-10-05T12:02:01Z',
      finished_at: '2026-10-05T12:02:05Z',
    },
    {
      id: 'capture-1',
      incident_id: 'incident-1',
      request_id: 'req-1',
      trigger: 'created',
      status: 'succeeded',
      attempts: 1,
      last_error: null,
      manifest_version: 1,
      requested_at: '2026-10-05T12:00:00Z',
      started_at: '2026-10-05T12:00:01Z',
      finished_at: '2026-10-05T12:00:03Z',
    },
  ],
  artifacts: [
    {
      id: 'artifact-shot',
      kind: 'screenshot',
      object_key: 'evidence/shot.png',
      sha256: 'aaaabbbbccccddddeeee',
      size: 2048,
      captured_at: '2026-10-05T12:00:03Z',
    },
    {
      id: 'artifact-html',
      kind: 'html',
      object_key: 'evidence/page.html',
      sha256: '11112222333344445555',
      size: 512,
      captured_at: '2026-10-05T12:00:04Z',
    },
  ],
  manifests: [
    {
      incident_id: 'incident-1',
      version: 2,
      manifest_sha256: 'ffff0000111122223333',
      prev_manifest_sha256: 'aaaabbbbccccddddeeee',
      created_at: '2026-10-05T12:00:05Z',
    },
  ],
}

const mediaDetail: EvidenceDetail = {
  ...detail,
  artifacts: [
    {
      id: 'artifact-media',
      kind: 'media',
      object_key: 'evidence/clip.mp4',
      sha256: '99998888777766665555',
      size: 4096,
      captured_at: '2026-10-05T12:00:06Z',
    },
  ],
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

function renderPanel(role: UserRole) {
  vi.mocked(fetchMe).mockResolvedValue(meFor(role))
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <EvidencePanel incidentId="incident-1" />
      </AuthProvider>
    </QueryClientProvider>,
  )
}

describe('EvidencePanel', () => {
  beforeEach(() => {
    vi.mocked(fetchEvidenceDetail).mockResolvedValue(detail)
    vi.mocked(fetchArtifactBlob).mockResolvedValue({ blob: new Blob(['bytes']), filename: 'file.png' })
    vi.mocked(fetchManifestBlob).mockResolvedValue({ blob: new Blob(['{}']), filename: 'manifest-v2.json' })
    vi.mocked(exportEvidence).mockResolvedValue({ blob: new Blob(['zip']), filename: 'evidence-incident-1.zip' })
    URL.createObjectURL = vi.fn(() => 'blob:preview-1')
    URL.revokeObjectURL = vi.fn()
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
  })

  it('renders capture statuses with last_error, artifacts, and manifests', async () => {
    renderPanel('analyst')

    expect(await screen.findByText('failed')).toBeInTheDocument()
    expect(screen.getByText('renderer timeout')).toBeInTheDocument()
    expect(screen.getByText('succeeded')).toBeInTheDocument()
    expect(screen.getByText('screenshot')).toBeInTheDocument()
    expect(screen.getByText('html')).toBeInTheDocument()
    expect(screen.getByTitle('aaaabbbbccccddddeeee')).toHaveTextContent('aaaabbbbcccc…')
    expect(screen.getByText('v2')).toBeInTheDocument()
    expect(screen.getByTitle('ffff0000111122223333')).toBeInTheDocument()
    // Preview only for screenshot/avatar/media: only the screenshot artifact qualifies.
    expect(screen.getAllByRole('button', { name: 'Preview' })).toHaveLength(1)
  })

  it('previews inline and revokes the blob URL on close', async () => {
    const user = userEvent.setup()
    renderPanel('analyst')

    const preview = await screen.findByRole('button', { name: 'Preview' })
    await user.click(preview)

    expect(fetchArtifactBlob).toHaveBeenCalledWith(
      'artifact-shot',
      'inline',
      expect.objectContaining({ id: 'artifact-shot', kind: 'screenshot' }),
    )
    const img = await screen.findByAltText('screenshot preview')
    expect(img).toHaveAttribute('src', 'blob:preview-1')

    await user.click(screen.getByRole('button', { name: 'Close preview' }))
    await waitFor(() => expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:preview-1'))
    expect(screen.queryByAltText('screenshot preview')).not.toBeInTheDocument()
  })

  it('revokes the preview blob URL on unmount', async () => {
    const user = userEvent.setup()
    const { unmount } = renderPanel('analyst')

    await user.click(await screen.findByRole('button', { name: 'Preview' }))
    await screen.findByAltText('screenshot preview')

    unmount()
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:preview-1')
  })

  it('downloads artifacts as attachment, manifests as JSON, and exports for analysts', async () => {
    const user = userEvent.setup()
    renderPanel('analyst')

    const downloadButtons = await screen.findAllByRole('button', { name: 'Download' })
    await user.click(downloadButtons[1])
    await waitFor(() =>
      expect(fetchArtifactBlob).toHaveBeenCalledWith(
        'artifact-html',
        'attachment',
        expect.objectContaining({ id: 'artifact-html', kind: 'html' }),
      ),
    )

    await user.click(screen.getByRole('button', { name: 'Download JSON' }))
    await waitFor(() => expect(fetchManifestBlob).toHaveBeenCalledWith('incident-1', 2))

    await user.click(screen.getByRole('button', { name: 'Export evidence' }))
    await waitFor(() => expect(exportEvidence).toHaveBeenCalledWith('incident-1'))
  })

  it('disables export for viewers with an Analysts and above hint', async () => {
    renderPanel('viewer')

    const button = await screen.findByRole('button', { name: 'Export evidence' })
    expect(button).toBeDisabled()
    expect(screen.getByText(/Analysts and above/)).toBeInTheDocument()
  })

  it('previews video media with a video element and no img', async () => {
    const user = userEvent.setup()
    vi.mocked(fetchEvidenceDetail).mockResolvedValue(mediaDetail)
    vi.mocked(fetchArtifactBlob).mockResolvedValue({
      blob: new Blob(['bytes'], { type: 'video/mp4' }),
      filename: 'clip.mp4',
    })
    const { container } = renderPanel('analyst')

    await user.click(await screen.findByRole('button', { name: 'Preview' }))

    const video = await waitFor(() => {
      const element = container.querySelector('video')
      expect(element).not.toBeNull()
      return element as HTMLVideoElement
    })
    expect(video).toHaveAttribute('src', 'blob:preview-1')
    expect(screen.queryByAltText('media preview')).not.toBeInTheDocument()
    expect(container.querySelector('img')).toBeNull()
  })

  it('previews image media with an img element', async () => {
    const user = userEvent.setup()
    vi.mocked(fetchEvidenceDetail).mockResolvedValue(mediaDetail)
    vi.mocked(fetchArtifactBlob).mockResolvedValue({
      blob: new Blob(['bytes'], { type: 'image/png' }),
      filename: 'clip.png',
    })
    const { container } = renderPanel('analyst')

    await user.click(await screen.findByRole('button', { name: 'Preview' }))

    expect(await screen.findByAltText('media preview')).toHaveAttribute('src', 'blob:preview-1')
    expect(container.querySelector('video')).toBeNull()
  })

  it('shows preview unavailable for an unsupported media blob type', async () => {
    const user = userEvent.setup()
    vi.mocked(fetchEvidenceDetail).mockResolvedValue(mediaDetail)
    vi.mocked(fetchArtifactBlob).mockResolvedValue({
      blob: new Blob(['bytes'], { type: 'application/pdf' }),
      filename: 'clip.pdf',
    })
    const { container } = renderPanel('analyst')

    await user.click(await screen.findByRole('button', { name: 'Preview' }))

    expect(await screen.findByText(/preview unavailable/i)).toBeInTheDocument()
    expect(container.querySelector('img')).toBeNull()
    expect(container.querySelector('video')).toBeNull()
  })

  it('defers revoking the download blob URL until 1000ms after the click', async () => {
    vi.useFakeTimers()
    try {
      renderPanel('analyst')
      const flush = async () => {
        for (let i = 0; i < 25; i += 1) {
          await act(async () => {
            await vi.advanceTimersByTimeAsync(1)
          })
        }
      }
      await flush()

      fireEvent.click(screen.getAllByRole('button', { name: 'Download' })[0])
      await flush()

      expect(fetchArtifactBlob).toHaveBeenCalledWith(
        'artifact-shot',
        'attachment',
        expect.objectContaining({ id: 'artifact-shot', kind: 'screenshot' }),
      )
      expect(URL.createObjectURL).toHaveBeenCalled()
      expect(URL.revokeObjectURL).not.toHaveBeenCalledWith('blob:preview-1')

      await act(async () => {
        await vi.advanceTimersByTimeAsync(1000)
      })
      expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:preview-1')
    } finally {
      vi.useRealTimers()
    }
  })

  it('revokes the blob URL and renders nothing when a preview fetch resolves after unmount', async () => {
    const user = userEvent.setup()
    let resolveBlob: (result: { blob: Blob; filename?: string }) => void = () => {}
    vi.mocked(fetchArtifactBlob).mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveBlob = resolve
        }),
    )
    const { unmount } = renderPanel('analyst')

    await user.click(await screen.findByRole('button', { name: 'Preview' }))
    unmount()
    resolveBlob({ blob: new Blob(['bytes'], { type: 'image/png' }) })

    await waitFor(() => expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:preview-1'))
    expect(screen.queryByAltText('screenshot preview')).not.toBeInTheDocument()
  })

  it('shows empty states when there are no captures or artifacts', async () => {
    vi.mocked(fetchEvidenceDetail).mockResolvedValue({
      incident_id: 'incident-1',
      captures: [],
      artifacts: [],
      manifests: [],
    })
    renderPanel('analyst')

    expect(await screen.findByText('No captures yet.')).toBeInTheDocument()
    expect(screen.getByText('No evidence captured.')).toBeInTheDocument()
    expect(screen.getByText('No manifests.')).toBeInTheDocument()
  })
})
