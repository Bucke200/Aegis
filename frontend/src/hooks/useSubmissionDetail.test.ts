import { describe, expect, it } from 'vitest'

import type { Incident, Submission, SubmissionDetail, SubmissionStatus } from '../api/types'
import { shouldPollSubmission } from './useSubmissionDetail'

function submission(status: SubmissionStatus): Submission {
  return {
    id: 'submission-1',
    url: 'https://example.test/post',
    normalized_url: 'https://example.test/post',
    kind: 'post',
    submitted_by: 'user-1',
    vip_id: null,
    note: null,
    analyst_text: null,
    status,
    extractor: null,
    error: null,
    item_dedup_key: null,
    account_id: null,
    created_at: '2026-10-05T12:00:00Z',
    updated_at: '2026-10-05T12:00:00Z',
  }
}

function detail(status: SubmissionStatus, incident: Incident | null = null): SubmissionDetail {
  return { submission: submission(status), item: null, incident, account: null }
}

const incident = { id: 'incident-9' } as Incident
const firstSeen = 100_000

describe('shouldPollSubmission', () => {
  it('polls while queued, fetched, or needs_text', () => {
    expect(shouldPollSubmission(detail('queued'), firstSeen, null)).toBe(true)
    expect(shouldPollSubmission(detail('fetched'), firstSeen, null)).toBe(true)
    expect(shouldPollSubmission(detail('needs_text'), firstSeen, null)).toBe(true)
  })

  it('stops polling once published with an incident', () => {
    expect(shouldPollSubmission(detail('published', incident), firstSeen, firstSeen)).toBe(false)
  })

  it('polls published without an incident before the 120s bound', () => {
    expect(shouldPollSubmission(detail('published'), firstSeen + 119_999, firstSeen)).toBe(true)
    expect(shouldPollSubmission(detail('published'), firstSeen, null)).toBe(true)
  })

  it('stops polling published without an incident at and after 120s', () => {
    expect(shouldPollSubmission(detail('published'), firstSeen + 120_000, firstSeen)).toBe(false)
    expect(shouldPollSubmission(detail('published'), firstSeen + 180_000, firstSeen)).toBe(false)
  })

  it('stops polling when failed', () => {
    expect(shouldPollSubmission(detail('failed'), firstSeen, null)).toBe(false)
  })

  it('polls when no data has loaded yet', () => {
    expect(shouldPollSubmission(undefined, firstSeen, null)).toBe(true)
  })
})
