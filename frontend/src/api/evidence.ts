import { apiFetch, apiFetchBlob, type BlobResult } from './client'
import type { EvidenceArtifact, EvidenceDetail } from './types'

export type ArtifactDisposition = 'inline' | 'attachment'

export interface ArtifactFallbackInput {
  kind: string
  sha256?: string | null
  content_type?: string | null
  id?: string | null
}

const KIND_EXTENSIONS: Record<string, string> = {
  screenshot: '.png',
  avatar: '.png',
  html: '.html',
  json: '.json',
  manifest: '.json',
  raw: '.json',
  account_snapshot: '.json',
}

function sanitizedKind(kind: string): string {
  const cleaned = kind
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
  return cleaned || 'artifact'
}

function sanitizedToken(value: string | null | undefined): string {
  return (value ?? '').replace(/[^a-zA-Z0-9_-]+/g, '').slice(0, 8)
}

function extensionForContentType(contentType: string | null | undefined): string | null {
  if (!contentType) {
    return null
  }
  const mime = contentType.split(';')[0]?.trim().toLowerCase() ?? ''
  const subtype = /^([a-z0-9]+)\/([a-z0-9]+)$/.exec(mime)?.[2]
  if (!subtype) {
    return '.bin'
  }
  return `.${subtype}`
}

export function artifactFallbackFilename(artifact: ArtifactFallbackInput): string {
  const kind = sanitizedKind(artifact.kind)
  const ext = extensionForContentType(artifact.content_type) ?? KIND_EXTENSIONS[artifact.kind.toLowerCase()] ?? '.bin'
  const token = sanitizedToken(artifact.sha256) || sanitizedToken(artifact.id) || 'artifact'
  return `${kind}-${token}${ext}`
}

export function manifestFallbackFilename(version: number): string {
  return `manifest-v${version}.json`
}

export async function fetchEvidenceDetail(incidentId: string): Promise<EvidenceDetail> {
  return apiFetch<EvidenceDetail>(`/incidents/${incidentId}/evidence`)
}

export async function fetchArtifactBlob(
  artifactId: string,
  disposition: ArtifactDisposition,
  artifact?: ArtifactFallbackInput | EvidenceArtifact,
): Promise<BlobResult> {
  return apiFetchBlob(`/evidence/artifacts/${artifactId}?disposition=${disposition}`, {
    fallbackFilename: artifact
      ? artifactFallbackFilename(artifact)
      : `artifact-${artifactId.replace(/[^a-zA-Z0-9_-]+/g, '')}.bin`,
  })
}

export async function fetchManifestBlob(incidentId: string, version: number): Promise<BlobResult> {
  return apiFetchBlob(`/evidence/manifests/${incidentId}/${version}`, {
    fallbackFilename: manifestFallbackFilename(version),
  })
}

export async function exportEvidence(incidentId: string): Promise<BlobResult> {
  return apiFetchBlob(`/incidents/${incidentId}/evidence/export`, {
    method: 'POST',
    fallbackFilename: `evidence-${incidentId}.zip`,
  })
}
