import { apiFetch } from './client'
import type { Submission, SubmissionDetail } from './types'

export interface SubmissionCreateInput {
  url: string
  vip_id?: string | null
  note?: string | null
  analyst_text?: string | null
}

export async function createSubmission(input: SubmissionCreateInput): Promise<Submission> {
  return apiFetch<Submission>('/submissions', { method: 'POST', body: input })
}

export async function fetchSubmissions(limit = 50): Promise<Submission[]> {
  return apiFetch<Submission[]>(`/submissions?limit=${limit}`)
}

export async function fetchSubmission(submissionId: string): Promise<SubmissionDetail> {
  return apiFetch<SubmissionDetail>(`/submissions/${submissionId}`)
}

export async function patchSubmissionText(submissionId: string, analystText: string): Promise<Submission> {
  return apiFetch<Submission>(`/submissions/${submissionId}`, {
    method: 'PATCH',
    body: { analyst_text: analystText },
  })
}
