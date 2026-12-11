import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'

import { ApiError } from '../api/client'
import { createSubmission, fetchSubmissions, patchSubmissionText } from '../api/submissions'
import type { SubmissionStatus } from '../api/types'
import { fetchVips } from '../api/vips'
import { useAuth } from '../auth/AuthContext'
import { useSubmissionDetail } from '../hooks/useSubmissionDetail'
import { canEditIncidents, formatDateTime } from '../lib/format'

const TERMINAL_STATUSES: SubmissionStatus[] = ['published', 'needs_text', 'failed']

function errorMessage(caught: unknown, fallback: string): string {
  return caught instanceof ApiError ? caught.detail : fallback
}

function StatusChip({ status }: { status: SubmissionStatus }) {
  const styles: Record<SubmissionStatus, string> = {
    queued: 'bg-slate-200 text-slate-700',
    fetched: 'bg-indigo-100 text-indigo-800',
    published: 'bg-emerald-100 text-emerald-800',
    needs_text: 'bg-amber-100 text-amber-800',
    failed: 'bg-red-100 text-red-800',
  }
  return (
    <span
      data-testid="submission-status"
      className={`inline-flex items-center rounded px-2 py-0.5 text-xs font-medium ${styles[status]}`}
    >
      {status}
    </span>
  )
}

function SubmissionIncidentLink({ submissionId }: { submissionId: string }) {
  const query = useSubmissionDetail(submissionId, true)
  const incident = query.data?.incident
  if (!incident) {
    return null
  }
  return (
    <Link to={`/incidents/${incident.id}`} className="text-sm text-blue-700 hover:underline">
      View incident
    </Link>
  )
}

export function SubmitPage() {
  const { role } = useAuth()
  const queryClient = useQueryClient()
  const [url, setUrl] = useState('')
  const [vipId, setVipId] = useState('')
  const [note, setNote] = useState('')
  const [analystText, setAnalystText] = useState('')
  const [activeSubmissionId, setActiveSubmissionId] = useState<string | null>(null)
  const [missingText, setMissingText] = useState('')
  const [createError, setCreateError] = useState<string | null>(null)
  const [patchError, setPatchError] = useState<string | null>(null)
  const activeRefreshKeyRef = useRef<string | null>(null)

  const canSubmit = canEditIncidents(role)

  const vipsQuery = useQuery({
    queryKey: ['vips'],
    queryFn: fetchVips,
    enabled: canSubmit,
  })

  const listQuery = useQuery({
    queryKey: ['submissions'],
    queryFn: () => fetchSubmissions(50),
    enabled: canSubmit,
  })

  const detailQuery = useSubmissionDetail(activeSubmissionId, Boolean(activeSubmissionId))

  useEffect(() => {
    const status = detailQuery.data?.submission.status
    if (!activeSubmissionId || !status) {
      return
    }
    const refreshKey = `${activeSubmissionId}:${status}:${detailQuery.data?.incident?.id ?? ''}`
    if (activeRefreshKeyRef.current === refreshKey) {
      return
    }
    activeRefreshKeyRef.current = refreshKey
    if (TERMINAL_STATUSES.includes(status)) {
      void queryClient.invalidateQueries({ queryKey: ['submissions'] })
    }
  }, [activeSubmissionId, detailQuery.data, queryClient])

  const createMutation = useMutation({
    mutationFn: () =>
      createSubmission({
        url: url.trim(),
        vip_id: vipId || null,
        note: note.trim() || null,
        analyst_text: analystText.trim() || null,
      }),
    onSuccess: async (created) => {
      setCreateError(null)
      setPatchError(null)
      setMissingText('')
      setActiveSubmissionId(created.id)
      await queryClient.invalidateQueries({ queryKey: ['submissions'] })
    },
    onError: (caught) => setCreateError(errorMessage(caught, 'Could not create the submission')),
  })

  const patchMutation = useMutation({
    mutationFn: (text: string) => patchSubmissionText(activeSubmissionId as string, text),
    onSuccess: () => {
      setPatchError(null)
      setMissingText('')
    },
    onError: (caught) => setPatchError(errorMessage(caught, 'Could not save the text')),
    onSettled: async () => {
      if (activeSubmissionId) {
        await queryClient.invalidateQueries({ queryKey: ['submission', activeSubmissionId] })
      }
      await queryClient.invalidateQueries({ queryKey: ['submissions'] })
    },
  })

  const handleSubmit = (event: FormEvent) => {
    event.preventDefault()
    if (url.trim()) {
      setCreateError(null)
      createMutation.mutate()
    }
  }

  const handlePatch = (event: FormEvent) => {
    event.preventDefault()
    if (missingText.trim() && activeSubmissionId) {
      setPatchError(null)
      patchMutation.mutate(missingText.trim())
    }
  }

  if (role && !canSubmit) {
    return (
      <div className="rounded-lg bg-white p-6 shadow-sm">
        <h1 className="text-lg font-semibold">Submit a post</h1>
        <p className="mt-2 text-sm text-slate-600">Analysts and above can submit posts for review.</p>
      </div>
    )
  }

  const active = detailQuery.data?.submission ?? null
  const activeIncident = detailQuery.data?.incident ?? null

  return (
    <div className="space-y-6">
      <h1 className="text-xl font-semibold">Submit a post</h1>

      <section className="rounded-lg bg-white p-4 shadow-sm">
        <form onSubmit={handleSubmit} className="space-y-3">
          <div>
            <label className="block text-sm font-medium" htmlFor="submission-url">
              URL
            </label>
            <input
              id="submission-url"
              value={url}
              onChange={(event) => setUrl(event.target.value)}
              placeholder="https://example.test/post"
              className="mt-1 w-full rounded border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label className="block text-sm font-medium" htmlFor="submission-vip">
              VIP
            </label>
            <select
              id="submission-vip"
              value={vipId}
              onChange={(event) => setVipId(event.target.value)}
              className="mt-1 w-full rounded border border-slate-300 bg-white px-3 py-2 text-sm"
            >
              <option value="">No VIP</option>
              {(vipsQuery.data ?? []).map((vip) => (
                <option key={vip.id} value={vip.id}>
                  {vip.name}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-sm font-medium" htmlFor="submission-note">
              Note
            </label>
            <input
              id="submission-note"
              value={note}
              onChange={(event) => setNote(event.target.value)}
              className="mt-1 w-full rounded border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label className="block text-sm font-medium" htmlFor="submission-analyst-text">
              Analyst text
            </label>
            <textarea
              id="submission-analyst-text"
              value={analystText}
              onChange={(event) => setAnalystText(event.target.value)}
              rows={4}
              className="mt-1 w-full rounded border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <button
            type="submit"
            disabled={createMutation.isPending || url.trim().length === 0}
            className="rounded bg-slate-800 px-3 py-1.5 text-sm font-medium text-white disabled:opacity-50"
          >
            Submit
          </button>
          {createError ? (
            <p role="alert" className="text-sm text-red-600">
              {createError}
            </p>
          ) : null}
        </form>
      </section>

      {active ? (
        <section className="rounded-lg bg-white p-4 shadow-sm">
          <h2 className="mb-3 text-sm font-semibold uppercase tracking-wide text-slate-500">Submission status</h2>
          <div className="flex flex-wrap items-center gap-2">
            <StatusChip status={active.status} />
            <span className="truncate text-sm text-slate-600">{active.normalized_url}</span>
          </div>
          {active.status === 'failed' && active.error ? (
            <p role="alert" className="mt-2 text-sm text-red-600">
              {active.error}
            </p>
          ) : null}
          {active.status === 'needs_text' ? (
            <form onSubmit={handlePatch} className="mt-3 space-y-2">
              <label className="block text-sm font-medium" htmlFor="submission-missing-text">
                Provide the post text
              </label>
              <textarea
                id="submission-missing-text"
                value={missingText}
                onChange={(event) => setMissingText(event.target.value)}
                rows={4}
                className="w-full rounded border border-slate-300 px-3 py-2 text-sm"
              />
              <button
                type="submit"
                disabled={patchMutation.isPending || missingText.trim().length === 0}
                className="rounded bg-slate-800 px-3 py-1.5 text-sm font-medium text-white disabled:opacity-50"
              >
                Submit text
              </button>
              {patchError ? (
                <p role="alert" className="text-sm text-red-600">
                  {patchError}
                </p>
              ) : null}
            </form>
          ) : null}
          {patchError && active.status !== 'needs_text' && !(active.status === 'failed' && active.error) ? (
            <p role="alert" className="mt-2 text-sm text-red-600">
              {patchError}
            </p>
          ) : null}
          {activeIncident ? (
            <p className="mt-3">
              <Link to={`/incidents/${activeIncident.id}`} className="text-sm text-blue-700 hover:underline">
                View incident
              </Link>
            </p>
          ) : null}
        </section>
      ) : null}

      <section className="rounded-lg bg-white p-4 shadow-sm">
        <h2 className="mb-3 text-sm font-semibold uppercase tracking-wide text-slate-500">My submissions</h2>
        {listQuery.isLoading ? <p className="text-sm text-slate-500">Loading submissions…</p> : null}
        {listQuery.isError ? (
          <p role="alert" className="text-sm text-red-600">
            {errorMessage(listQuery.error, 'Could not load submissions')}
          </p>
        ) : null}
        {!listQuery.isLoading && !listQuery.isError && (listQuery.data ?? []).length === 0 ? (
          <p className="text-sm text-slate-500">No submissions yet.</p>
        ) : null}
        <ul className="space-y-2">
          {(listQuery.data ?? []).map((submission) => (
            <li
              key={submission.id}
              className="flex flex-wrap items-center gap-2 rounded border border-slate-200 px-3 py-2 text-sm"
            >
              <StatusChip status={submission.status} />
              <span className="min-w-0 flex-1 truncate text-slate-700">{submission.normalized_url}</span>
              <span className="text-xs text-slate-400">{formatDateTime(submission.created_at)}</span>
              <SubmissionIncidentLink submissionId={submission.id} />
            </li>
          ))}
        </ul>
      </section>
    </div>
  )
}
