import { useQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'

import { ApiError, type BlobResult } from '../../api/client'
import { exportEvidence, fetchArtifactBlob, fetchEvidenceDetail, fetchManifestBlob } from '../../api/evidence'
import type { EvidenceArtifact, EvidenceManifest } from '../../api/types'
import { useAuth } from '../../auth/AuthContext'
import { canEditIncidents, formatBytes, formatDateTime } from '../../lib/format'

const PREVIEW_KINDS = new Set(['screenshot', 'avatar', 'media'])

const CAPTURE_STATUS_STYLES: Record<string, string> = {
  queued: 'bg-slate-200 text-slate-700',
  running: 'bg-indigo-100 text-indigo-800',
  succeeded: 'bg-emerald-100 text-emerald-800',
  partial: 'bg-amber-100 text-amber-800',
  failed: 'bg-red-100 text-red-800',
}

function truncateHash(value: string): string {
  return value.length > 12 ? `${value.slice(0, 12)}…` : value
}

function triggerDownload(result: BlobResult, fallbackFilename: string): void {
  const url = URL.createObjectURL(result.blob)
  const link = document.createElement('a')
  link.href = url
  link.download = result.filename ?? fallbackFilename
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}

function errorMessage(caught: unknown, fallback: string): string {
  return caught instanceof ApiError ? caught.detail : fallback
}

export function EvidencePanel({ incidentId }: { incidentId: string }) {
  const { role } = useAuth()
  const canExport = canEditIncidents(role)
  const [error, setError] = useState<string | null>(null)
  const [preview, setPreview] = useState<{ artifactId: string; kind: string; url: string } | null>(null)
  const [previewingId, setPreviewingId] = useState<string | null>(null)
  const [downloadingId, setDownloadingId] = useState<string | null>(null)
  const [downloadingManifestVersion, setDownloadingManifestVersion] = useState<number | null>(null)
  const [exporting, setExporting] = useState(false)
  const previewUrlRef = useRef<string | null>(null)

  const query = useQuery({
    queryKey: ['incident', incidentId, 'evidence'],
    queryFn: () => fetchEvidenceDetail(incidentId),
    enabled: Boolean(incidentId),
  })

  useEffect(() => {
    return () => {
      if (previewUrlRef.current) {
        URL.revokeObjectURL(previewUrlRef.current)
        previewUrlRef.current = null
      }
    }
  }, [])

  const closePreview = () => {
    if (previewUrlRef.current) {
      URL.revokeObjectURL(previewUrlRef.current)
      previewUrlRef.current = null
    }
    setPreview(null)
  }

  const handlePreview = async (artifact: EvidenceArtifact) => {
    setPreviewingId(artifact.id)
    setError(null)
    try {
      const result = await fetchArtifactBlob(artifact.id, 'inline')
      if (previewUrlRef.current) {
        URL.revokeObjectURL(previewUrlRef.current)
      }
      const url = URL.createObjectURL(result.blob)
      previewUrlRef.current = url
      setPreview({ artifactId: artifact.id, kind: artifact.kind, url })
    } catch (caught) {
      setError(errorMessage(caught, 'Could not preview the artifact'))
    } finally {
      setPreviewingId(null)
    }
  }

  const handleDownload = async (artifact: EvidenceArtifact) => {
    setDownloadingId(artifact.id)
    setError(null)
    try {
      const result = await fetchArtifactBlob(artifact.id, 'attachment')
      triggerDownload(result, `artifact-${artifact.id}`)
    } catch (caught) {
      setError(errorMessage(caught, 'Could not download the artifact'))
    } finally {
      setDownloadingId(null)
    }
  }

  const handleManifestDownload = async (manifest: EvidenceManifest) => {
    setDownloadingManifestVersion(manifest.version)
    setError(null)
    try {
      const result = await fetchManifestBlob(incidentId, manifest.version)
      triggerDownload(result, `manifest-v${manifest.version}.json`)
    } catch (caught) {
      setError(errorMessage(caught, 'Could not download the manifest'))
    } finally {
      setDownloadingManifestVersion(null)
    }
  }

  const handleExport = async () => {
    setExporting(true)
    setError(null)
    try {
      const result = await exportEvidence(incidentId)
      triggerDownload(result, `evidence-${incidentId}.zip`)
    } catch (caught) {
      setError(errorMessage(caught, 'Could not export the evidence'))
    } finally {
      setExporting(false)
    }
  }

  if (query.isLoading) {
    return <p className="text-sm text-slate-500">Loading evidence…</p>
  }
  if (query.isError || !query.data) {
    return (
      <p role="alert" className="text-sm text-red-600">
        {errorMessage(query.error, 'Could not load the evidence')}
      </p>
    )
  }

  const { artifacts, manifests, captures } = query.data

  return (
    <div className="space-y-4">
      <div>
        <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">Captures</h3>
        {captures.length === 0 ? (
          <p className="text-sm text-slate-500">No captures yet.</p>
        ) : (
          <ul className="space-y-2">
            {captures.map((capture) => (
              <li key={capture.id} className="rounded border border-slate-200 p-2 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`inline-flex items-center rounded px-2 py-0.5 font-medium ${CAPTURE_STATUS_STYLES[capture.status] ?? 'bg-slate-200 text-slate-700'}`}
                  >
                    {capture.status}
                  </span>
                  <span className="text-slate-600">{capture.trigger}</span>
                  <span className="text-slate-400">
                    {formatDateTime(capture.requested_at)} · attempts {capture.attempts}
                  </span>
                </div>
                {(capture.status === 'failed' || capture.status === 'partial') && capture.last_error ? (
                  <p className="mt-1 text-red-600">{capture.last_error}</p>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </div>

      <div>
        <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">Artifacts</h3>
        {artifacts.length === 0 ? (
          <p className="text-sm text-slate-500">No evidence captured.</p>
        ) : (
          <ul className="space-y-2">
            {artifacts.map((artifact) => (
              <li key={artifact.id} className="rounded border border-slate-200 p-2 text-xs">
                <p className="font-medium text-slate-700">{artifact.kind}</p>
                <p className="mt-0.5 text-slate-500">
                  sha256{' '}
                  <span title={artifact.sha256}>{truncateHash(artifact.sha256)}</span>
                </p>
                <p className="text-slate-400">
                  {formatBytes(artifact.size)} · {formatDateTime(artifact.captured_at)}
                </p>
                <div className="mt-2 flex flex-wrap gap-2">
                  {PREVIEW_KINDS.has(artifact.kind) ? (
                    <button
                      type="button"
                      disabled={previewingId === artifact.id}
                      onClick={() => void handlePreview(artifact)}
                      className="rounded border border-slate-300 px-2 py-1 text-xs text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                    >
                      Preview
                    </button>
                  ) : null}
                  <button
                    type="button"
                    disabled={downloadingId === artifact.id}
                    onClick={() => void handleDownload(artifact)}
                    className="rounded border border-slate-300 px-2 py-1 text-xs text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                  >
                    Download
                  </button>
                </div>
                {preview && preview.artifactId === artifact.id ? (
                  <div className="mt-2 space-y-2">
                    <img src={preview.url} alt={`${artifact.kind} preview`} className="max-h-96 w-full rounded border border-slate-200 object-contain" />
                    <button
                      type="button"
                      onClick={closePreview}
                      className="rounded border border-slate-300 px-2 py-1 text-xs text-slate-700 hover:bg-slate-100"
                    >
                      Close preview
                    </button>
                  </div>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </div>

      <div>
        <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">Manifests</h3>
        {manifests.length === 0 ? (
          <p className="text-sm text-slate-500">No manifests.</p>
        ) : (
          <ul className="space-y-2">
            {manifests.map((manifest) => (
              <li key={manifest.version} className="rounded border border-slate-200 p-2 text-xs">
                <p className="font-medium text-slate-700">v{manifest.version}</p>
                <p className="mt-0.5 text-slate-500">
                  manifest_sha256{' '}
                  <span title={manifest.manifest_sha256}>{truncateHash(manifest.manifest_sha256)}</span>
                </p>
                <p className="text-slate-400">{formatDateTime(manifest.created_at)}</p>
                <button
                  type="button"
                  disabled={downloadingManifestVersion === manifest.version}
                  onClick={() => void handleManifestDownload(manifest)}
                  className="mt-2 rounded border border-slate-300 px-2 py-1 text-xs text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                >
                  Download JSON
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="border-t border-slate-200 pt-3">
        <button
          type="button"
          disabled={!canExport || exporting}
          title={canExport ? undefined : 'Analysts and above can export evidence'}
          onClick={() => void handleExport()}
          className="rounded bg-slate-800 px-3 py-1.5 text-sm text-white disabled:opacity-50"
        >
          Export evidence
        </button>
        {canExport ? null : <p className="mt-1 text-xs text-slate-500">Analysts and above can export evidence.</p>}
      </div>

      {error ? (
        <p role="alert" className="text-sm text-red-600">
          {error}
        </p>
      ) : null}
    </div>
  )
}
