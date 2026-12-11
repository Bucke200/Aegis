import { beforeEach, describe, expect, it, vi } from 'vitest'

import { apiFetchBlob } from './client'
import { artifactFallbackFilename, fetchArtifactBlob, fetchManifestBlob, manifestFallbackFilename } from './evidence'

vi.mock('./client', () => ({
  apiFetch: vi.fn(),
  apiFetchBlob: vi.fn(),
}))

const sha = 'aaaabbbbccccddddeeee'

describe('artifactFallbackFilename', () => {
  it.each([
    ['screenshot', '.png'],
    ['avatar', '.png'],
    ['html', '.html'],
    ['json', '.json'],
    ['manifest', '.json'],
    ['raw', '.json'],
    ['account_snapshot', '.json'],
  ])('uses the %s kind default extension', (kind, ext) => {
    expect(artifactFallbackFilename({ kind, sha256: sha })).toBe(`${kind}-aaaabbbb${ext}`)
  })

  it('uses a sanitized content_type subtype extension', () => {
    expect(artifactFallbackFilename({ kind: 'media', sha256: sha, content_type: 'video/mp4' })).toBe(
      'media-aaaabbbb.mp4',
    )
    expect(artifactFallbackFilename({ kind: 'screenshot', sha256: sha, content_type: 'image/png; charset=binary' })).toBe(
      'screenshot-aaaabbbb.png',
    )
    expect(artifactFallbackFilename({ kind: 'media', sha256: sha, content_type: ' VIDEO/WEBM ' })).toBe(
      'media-aaaabbbb.webm',
    )
  })

  it('falls back to .bin for a weird content_type subtype', () => {
    const name = artifactFallbackFilename({ kind: 'media', sha256: sha, content_type: 'image/svg+xml' })
    expect(name).toBe('media-aaaabbbb.bin')
    expect(artifactFallbackFilename({ kind: 'media', sha256: sha, content_type: 'evil"/slash' })).toBe(
      'media-aaaabbbb.bin',
    )
  })

  it('never emits a slash or quote in the filename', () => {
    const names = [
      artifactFallbackFilename({ kind: 'me/dia"x', sha256: sha, content_type: 'image/svg+xml' }),
      artifactFallbackFilename({ kind: 'media', sha256: 'aaa"/bbbb', content_type: 'video/mp4' }),
      artifactFallbackFilename({ kind: 'media', sha256: sha, content_type: 'a/b/c"d' }),
    ]
    for (const name of names) {
      expect(name).not.toContain('/')
      expect(name).not.toContain('"')
      expect(name).not.toContain('\\')
    }
  })

  it('falls back to the artifact id token when sha256 is missing', () => {
    expect(artifactFallbackFilename({ kind: 'html', id: 'artifact-1234567890' })).toBe('html-artifact.html')
  })
})

describe('manifestFallbackFilename', () => {
  it('builds manifest-v<N>.json', () => {
    expect(manifestFallbackFilename(3)).toBe('manifest-v3.json')
  })
})

describe('fetchArtifactBlob fallback wiring', () => {
  beforeEach(() => {
    vi.mocked(apiFetchBlob).mockResolvedValue({ blob: new Blob(['bytes']), filename: undefined })
  })

  it('passes an extension-aware fallback from artifact metadata', async () => {
    await fetchArtifactBlob('artifact-1', 'attachment', { kind: 'screenshot', sha256: sha })
    expect(apiFetchBlob).toHaveBeenCalledWith('/evidence/artifacts/artifact-1?disposition=attachment', {
      fallbackFilename: 'screenshot-aaaabbbb.png',
    })
  })

  it('passes the manifest fallback', async () => {
    await fetchManifestBlob('incident-1', 2)
    expect(apiFetchBlob).toHaveBeenCalledWith('/evidence/manifests/incident-1/2', {
      fallbackFilename: 'manifest-v2.json',
    })
  })
})
