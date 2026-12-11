import { afterEach, describe, expect, it, vi } from 'vitest'

import { ApiError, apiFetch, setAccessToken } from './client'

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
