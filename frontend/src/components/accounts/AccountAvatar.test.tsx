import { render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { fetchArtifactBlob } from '../../api/evidence'
import { AccountAvatar } from './AccountAvatar'

vi.mock('../../api/evidence', () => ({
  fetchArtifactBlob: vi.fn(),
}))

describe('AccountAvatar', () => {
  beforeEach(() => {
    vi.mocked(fetchArtifactBlob).mockReset()
    URL.createObjectURL = vi.fn(() => 'blob:avatar-1')
    URL.revokeObjectURL = vi.fn()
  })

  it('falls back to initials without a fetch when there is no avatar key', () => {
    render(<AccountAvatar objectKey={null} label="Fake Official" />)
    expect(screen.getByTestId('avatar-fallback')).toHaveTextContent('FO')
    expect(fetchArtifactBlob).not.toHaveBeenCalled()
  })

  it('loads the avatar through the authed evidence blob fetch', async () => {
    vi.mocked(fetchArtifactBlob).mockResolvedValue({ blob: new Blob(['png'], { type: 'image/png' }) })
    render(<AccountAvatar objectKey="avatar-key-1" label="Fake Official" />)

    const img = await screen.findByAltText('Fake Official avatar')
    expect(fetchArtifactBlob).toHaveBeenCalledWith('avatar-key-1', 'inline', expect.objectContaining({ kind: 'avatar' }))
    expect(img).toHaveAttribute('src', 'blob:avatar-1')
  })

  it('shares one blob fetch across mounts and revokes it after the last unmount', async () => {
    vi.mocked(fetchArtifactBlob).mockResolvedValue({ blob: new Blob(['png'], { type: 'image/png' }) })
    const first = render(<AccountAvatar objectKey="avatar-key-2" label="Fake Official" />)
    const second = render(<AccountAvatar objectKey="avatar-key-2" label="Fake Official" />)

    await waitFor(() => expect(screen.getAllByAltText('Fake Official avatar')).toHaveLength(2))
    expect(fetchArtifactBlob).toHaveBeenCalledTimes(1)

    first.unmount()
    expect(URL.revokeObjectURL).not.toHaveBeenCalled()
    second.unmount()
    await waitFor(() => expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:avatar-1'))
  })

  it('falls back to initials when the blob fetch fails', async () => {
    vi.mocked(fetchArtifactBlob).mockRejectedValue(new Error('missing'))
    render(<AccountAvatar objectKey="avatar-key-3" label="@fake_official" />)

    await waitFor(() => expect(fetchArtifactBlob).toHaveBeenCalledTimes(1))
    expect(screen.getByTestId('avatar-fallback')).toHaveTextContent('FO')
  })
})
