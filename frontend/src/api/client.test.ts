import { afterEach, describe, expect, it, vi } from 'vitest'

import { ApiError, apiFetch, apiFetchBlob, parseContentDispositionFilename, setAccessToken } from './client'

function stubErrorResponse(body: unknown, status = 422): void {
  const response = {
    ok: false,
    status,
    statusText: 'Unprocessable Entity',
    json: async () => body,
  } as Response
  vi.stubGlobal('fetch', vi.fn(async () => response))
}

describe('apiFetch error detail', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    setAccessToken(null)
  })

  it('returns a string detail unchanged', async () => {
    stubErrorResponse({ detail: "unknown timezone 'Nowhere/Special'" })

    await expect(apiFetch('/alert-rules', { auth: false })).rejects.toEqual(
      new ApiError(422, "unknown timezone 'Nowhere/Special'"),
    )
  })

  it('joins FastAPI validation array details as field messages', async () => {
    stubErrorResponse({
      detail: [
        { loc: ['body', 'scope_id'], msg: 'Field required', type: 'missing' },
        { loc: ['body', 'timezone'], msg: "unknown timezone 'Nowhere/Special'", type: 'value_error' },
      ],
    })

    await expect(apiFetch('/alert-rules', { auth: false })).rejects.toEqual(
      new ApiError(422, "body.scope_id: Field required; body.timezone: unknown timezone 'Nowhere/Special'"),
    )
  })

  it('falls back to the JSON body for other error shapes', async () => {
    stubErrorResponse({ message: 'nope' }, 500)

    await expect(apiFetch('/alert-rules', { auth: false })).rejects.toEqual(new ApiError(500, '{"message":"nope"}'))
  })
})

describe('apiFetchBlob', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    setAccessToken(null)
  })

  it('sends the bearer token and returns the blob with the disposition filename', async () => {
    setAccessToken('token-1')
    const blob = new Blob(['hello'], { type: 'text/plain' })
    const fetchMock = vi.fn(async () => ({
      ok: true,
      status: 200,
      statusText: 'OK',
      blob: async () => blob,
      headers: { get: (name: string) => (name === 'Content-Disposition' ? 'attachment; filename="report.zip"' : null) },
    }))
    vi.stubGlobal('fetch', fetchMock)

    const result = await apiFetchBlob('/incidents/inc-1/evidence/export', { method: 'POST', fallbackFilename: 'fallback.zip' })

    expect(result.blob).toBe(blob)
    expect(result.filename).toBe('report.zip')
    const [, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit]
    expect(init.method).toBe('POST')
    expect((init.headers as Record<string, string>).Authorization).toBe('Bearer token-1')
  })

  it('uses the fallback filename when the disposition header is absent', async () => {
    setAccessToken('token-1')
    const blob = new Blob(['x'])
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({
        ok: true,
        status: 200,
        statusText: 'OK',
        blob: async () => blob,
        headers: { get: () => null },
      })),
    )

    const result = await apiFetchBlob('/evidence/manifests/inc-1/2', { fallbackFilename: 'manifest-v2.json' })
    expect(result.filename).toBe('manifest-v2.json')
  })

  it('parses quoted, unquoted, and RFC 5987 filenames', () => {
    expect(parseContentDispositionFilename('attachment; filename="a b.zip"')).toBe('a b.zip')
    expect(parseContentDispositionFilename('attachment; filename=a.zip')).toBe('a.zip')
    expect(parseContentDispositionFilename("attachment; filename*=UTF-8''caf%C3%A9.zip")).toBe('café.zip')
    expect(parseContentDispositionFilename('attachment')).toBeUndefined()
    expect(parseContentDispositionFilename(null)).toBeUndefined()
  })

  it('surfaces ApiError detail on failure', async () => {
    setAccessToken('token-1')
    stubErrorResponse({ detail: 'evidence not found' }, 404)

    await expect(apiFetchBlob('/evidence/artifacts/missing')).rejects.toEqual(new ApiError(404, 'evidence not found'))
  })
})
