import { apiFetch } from './client'
import type { SourceHealth } from './types'

export async function fetchSourceHealth(): Promise<SourceHealth[]> {
  return apiFetch<SourceHealth[]>('/sources/health')
}
