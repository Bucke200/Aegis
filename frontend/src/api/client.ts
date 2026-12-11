import type { TokenResponse } from './types'

const configuredUrl = import.meta.env.VITE_API_URL as string | undefined
const API_URL = (configuredUrl ?? 'http://localhost:8000').replace(/\/$/, '')

export class ApiError extends Error {
  readonly status: number
  readonly detail: string

  constructor(status: number, detail: string) {
    super(detail)
    this.name = 'ApiError'
    this.status = status
    this.detail = detail
  }
}

let accessToken: string | null = null
let refreshPromise: Promise<string | null> | null = null
let unauthorizedHandler: (() => void) | null = null

export function apiBaseUrl(): string {
  return API_URL
}

export function websocketUrl(): string {
  return `${API_URL.replace(/^http/, 'ws')}/ws/incidents`
}

export function getAccessToken(): string | null {
  return accessToken
}

export function setAccessToken(token: string | null): void {
  accessToken = token
}

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler
}

async function parseDetail(response: Response): Promise<string> {
  try {
    const body: unknown = await response.json()
    if (body && typeof body === 'object' && 'detail' in body && typeof body.detail === 'string') {
      return body.detail
    }
    if (body && typeof body === 'object' && 'detail' in body && Array.isArray(body.detail) && body.detail.length > 0) {
      const messages: string[] = []
      for (const item of body.detail) {
        if (!item || typeof item !== 'object' || typeof (item as { msg?: unknown }).msg !== 'string') {
          return JSON.stringify(body)
        }
        const msg = (item as { msg: string }).msg
        const loc = (item as { loc?: unknown }).loc
        const field = Array.isArray(loc) && loc.length > 0 ? loc.map((part) => String(part)).join('.') : ''
        messages.push(field ? `${field}: ${msg}` : msg)
      }
      return messages.join('; ')
    }
    return JSON.stringify(body)
  } catch {
    return response.statusText || 'request failed'
  }
}

async function requestRefresh(): Promise<string | null> {
  const response = await fetch(`${API_URL}/auth/refresh`, {
    method: 'POST',
    credentials: 'include',
  })
  if (!response.ok) {
    setAccessToken(null)
    return null
  }
  const body = (await response.json()) as TokenResponse
  setAccessToken(body.access_token)
  return body.access_token
}

function refreshOnce(): Promise<string | null> {
  refreshPromise ??= requestRefresh().finally(() => {
    refreshPromise = null
  })
  return refreshPromise
}

export async function ensureAccessToken(): Promise<string | null> {
  if (accessToken) {
    return accessToken
  }
  return refreshOnce()
}

export interface BlobResult {
  blob: Blob
  filename?: string
}

export interface BlobRequestOptions {
  method?: string
  fallbackFilename?: string
}

export function parseContentDispositionFilename(header: string | null): string | undefined {
  if (!header) {
    return undefined
  }
  const star = /filename\*\s*=\s*(?:UTF-8'')?([^;]+)/i.exec(header)
  if (star?.[1]) {
    try {
      const decoded = decodeURIComponent(star[1].trim().replace(/^"|"$/g, ''))
      if (decoded) {
        return decoded
      }
    } catch {
      return star[1].trim().replace(/^"|"$/g, '') || undefined
    }
  }
  const plain = /filename\s*=\s*(?:"([^"]+)"|([^;]+))/i.exec(header)
  const value = plain?.[1] ?? plain?.[2]
  return value?.trim() || undefined
}

function blobFilename(response: Response, fallbackFilename?: string): string | undefined {
  return parseContentDispositionFilename(response.headers.get('Content-Disposition')) ?? fallbackFilename
}

export async function apiFetchBlob(path: string, options: BlobRequestOptions = {}): Promise<BlobResult> {
  const { method = 'GET', fallbackFilename } = options
  const headers: Record<string, string> = {}
  const token = await ensureAccessToken()
  if (token) {
    headers.Authorization = `Bearer ${token}`
  }
  let response = await fetch(`${API_URL}${path}`, {
    method,
    headers,
    credentials: 'include',
  })
  if (response.status === 401) {
    setAccessToken(null)
    const refreshed = await refreshOnce()
    if (refreshed) {
      response = await fetch(`${API_URL}${path}`, {
        method,
        headers: { Authorization: `Bearer ${refreshed}` },
        credentials: 'include',
      })
    } else {
      unauthorizedHandler?.()
      throw new ApiError(401, 'session expired')
    }
  }
  if (!response.ok) {
    throw new ApiError(response.status, await parseDetail(response))
  }
  return { blob: await response.blob(), filename: blobFilename(response, fallbackFilename) }
}

export interface RequestOptions {
  method?: string
  body?: unknown
  formData?: FormData
  auth?: boolean
  retryOnUnauthorized?: boolean
}

export async function apiFetch<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = 'GET', body, formData, auth = true, retryOnUnauthorized = true } = options
  const headers: Record<string, string> = {}
  if (auth) {
    const token = await ensureAccessToken()
    if (token) {
      headers.Authorization = `Bearer ${token}`
    }
  }
  let payload: BodyInit | undefined
  if (formData) {
    payload = formData
  } else if (body !== undefined) {
    headers['Content-Type'] = 'application/json'
    payload = JSON.stringify(body)
  }

  const response = await fetch(`${API_URL}${path}`, {
    method,
    headers,
    body: payload,
    credentials: 'include',
  })

  if (response.status === 401 && auth && retryOnUnauthorized) {
    setAccessToken(null)
    const token = await refreshOnce()
    if (token) {
      return apiFetch<T>(path, { ...options, retryOnUnauthorized: false })
    }
    unauthorizedHandler?.()
    throw new ApiError(401, 'session expired')
  }
  if (!response.ok) {
    throw new ApiError(response.status, await parseDetail(response))
  }
  if (response.status === 204) {
    return undefined as T
  }
  return (await response.json()) as T
}
