import { render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { fetchArtifactBlob } from '../../api/evidence'
import { AccountAvatar } from './AccountAvatar'

vi.mock('../../api/evidence', () => ({
  fetchArtifactBlob: vi.fn(),
}))

const AVATAR_UUID_1 = '11111111-1111-4111-8111-111111111111'
const AVATAR_UUID_2 = '22222222-2222-4222-8222-222222222222'
const AVATAR_UUID_3 = '33333333-3333-4333-8333-333333333333'
const AVATAR_UUID_4 = '44444444-4444-4444-8444-444444444444'
const AVATAR_UUID_5 = '55555555-5555-4555-8555-555555555555'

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

  it('falls back to initials without a fetch for a non-UUID media object key', () => {
    render(<AccountAvatar objectKey="avatars/suspect.png" label="Fake Official" />)
    expect(screen.getByTestId('avatar-fallback')).toHaveTextContent('FO')
    expect(fetchArtifactBlob).not.toHaveBeenCalled()
  })

  it('loads the avatar through the authed evidence blob fetch for a UUID artifact id', async () => {
    vi.mocked(fetchArtifactBlob).mockResolvedValue({ blob: new Blob(['png'], { type: 'image/png' }) })
    render(<AccountAvatar objectKey={AVATAR_UUID_1} label="Fake Official" />)

    const img = await screen.findByAltText('Fake Official avatar')
    expect(fetchArtifactBlob).toHaveBeenCalledWith(
      AVATAR_UUID_1,
      'inline',
      expect.objectContaining({ kind: 'avatar' }),
    )
    expect(img).toHaveAttribute('src', 'blob:avatar-1')
  })

  it('shares one blob fetch across mounts and revokes it after the last unmount', async () => {
    vi.mocked(fetchArtifactBlob).mockResolvedValue({ blob: new Blob(['png'], { type: 'image/png' }) })
    const first = render(<AccountAvatar objectKey={AVATAR_UUID_2} label="Fake Official" />)
    const second = render(<AccountAvatar objectKey={AVATAR_UUID_2} label="Fake Official" />)

    await waitFor(() => expect(screen.getAllByAltText('Fake Official avatar')).toHaveLength(2))
    expect(fetchArtifactBlob).toHaveBeenCalledTimes(1)

    first.unmount()
    expect(URL.revokeObjectURL).not.toHaveBeenCalled()
    second.unmount()
    await waitFor(() => expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:avatar-1'))
  })

  it('falls back to initials when the blob fetch fails', async () => {
    vi.mocked(fetchArtifactBlob).mockRejectedValue(new Error('missing'))
    render(<AccountAvatar objectKey={AVATAR_UUID_3} label="@fake_official" />)

    await waitFor(() => expect(fetchArtifactBlob).toHaveBeenCalledTimes(1))
    expect(screen.getByTestId('avatar-fallback')).toHaveTextContent('FO')
  })

  it('revokes the blob URL when the fetch resolves after the last unmount', async () => {
    let resolveBlob: (result: { blob: Blob; filename?: string }) => void = () => {}
    vi.mocked(fetchArtifactBlob).mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveBlob = resolve
        }),
    )
    const { unmount } = render(<AccountAvatar objectKey={AVATAR_UUID_4} label="Fake Official" />)
    unmount()

    resolveBlob({ blob: new Blob(['png'], { type: 'image/png' }) })

    await waitFor(() => expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:avatar-1'))
    expect(screen.queryByAltText('Fake Official avatar')).not.toBeInTheDocument()
  })

  it('clears the old avatar and revokes its URL when the key changes', async () => {
    let counter = 0
    URL.createObjectURL = vi.fn(() => `blob:avatar-${++counter}`)
    vi.mocked(fetchArtifactBlob).mockImplementation(async (key) => ({
      blob: new Blob([String(key)], { type: 'image/png' }),
    }))
    const { rerender } = render(<AccountAvatar objectKey={AVATAR_UUID_5} label="Fake Official" />)
    const firstImg = await screen.findByAltText('Fake Official avatar')
    expect(firstImg).toHaveAttribute('src', 'blob:avatar-1')

    rerender(<AccountAvatar objectKey={AVATAR_UUID_1} label="Fake Official" />)
    expect(screen.queryByAltText('Fake Official avatar')).not.toBeInTheDocument()
    expect(screen.getByTestId('avatar-fallback')).toBeInTheDocument()
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:avatar-1')

    const secondImg = await screen.findByAltText('Fake Official avatar')
    expect(secondImg).toHaveAttribute('src', 'blob:avatar-2')
  })
})
