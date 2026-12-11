import { useQuery } from '@tanstack/react-query'
import { useEffect, useRef } from 'react'

import { fetchSubmission } from '../api/submissions'
import type { SubmissionDetail } from '../api/types'

export const SUBMISSION_POLL_MS = 5_000
export const PUBLISHED_NULL_INCIDENT_POLL_MS = 120_000

export function shouldPollSubmission(
  data: SubmissionDetail | undefined | null,
  nowMs: number,
  firstPublishedNullAt: number | null,
): boolean {
  if (!data) {
    return true
  }
  const { status } = data.submission
  if (status === 'queued' || status === 'fetched' || status === 'needs_text') {
    return true
  }
  if (status === 'published' && !data.incident) {
    if (firstPublishedNullAt === null) {
      return true
    }
    return nowMs - firstPublishedNullAt < PUBLISHED_NULL_INCIDENT_POLL_MS
  }
  return false
}

export function useSubmissionDetail(submissionId: string | null, enabled = true) {
  const firstPublishedNullAtById = useRef(new Map<string, number>())

  const query = useQuery({
    queryKey: ['submission', submissionId],
    queryFn: () => fetchSubmission(submissionId as string),
    enabled: enabled && Boolean(submissionId),
    refetchInterval: (query) => {
      const data = query.state.data
      if (!submissionId) {
        return false
      }
      if (data?.submission.status === 'published' && !data.incident) {
        if (!firstPublishedNullAtById.current.has(submissionId)) {
          firstPublishedNullAtById.current.set(submissionId, Date.now())
        }
      } else if (data) {
        firstPublishedNullAtById.current.delete(submissionId)
      }
      const firstPublishedNullAt = firstPublishedNullAtById.current.get(submissionId) ?? null
      return shouldPollSubmission(data, Date.now(), firstPublishedNullAt) ? SUBMISSION_POLL_MS : false
    },
  })

  useEffect(() => {
    if (!submissionId || !query.data) {
      return
    }
    if (query.data.submission.status === 'published' && !query.data.incident) {
      if (!firstPublishedNullAtById.current.has(submissionId)) {
        firstPublishedNullAtById.current.set(submissionId, Date.now())
      }
    } else {
      firstPublishedNullAtById.current.delete(submissionId)
    }
  }, [submissionId, query.data])

  return query
}
