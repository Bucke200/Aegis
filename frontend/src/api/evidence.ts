import { apiFetch, apiFetchBlob, type BlobResult } from './client'
import type { EvidenceDetail } from './types'

export type ArtifactDisposition = 'inline' | 'attachment'

export async function fetchEvidenceDetail(incidentId: string): Promise<EvidenceDetail> {
  return apiFetch<EvidenceDetail>(`/incidents/${incidentId}/evidence`)
}

export async function fetchArtifactBlob(artifactId: string, disposition: ArtifactDisposition): Promise<BlobResult> {
  return apiFetchBlob(`/evidence/artifacts/${artifactId}?disposition=${disposition}`, {
    fallbackFilename: `artifact-${artifactId}`,
  })
}

export async function fetchManifestBlob(incidentId: string, version: number): Promise<BlobResult> {
  return apiFetchBlob(`/evidence/manifests/${incidentId}/${version}`, {
    fallbackFilename: `manifest-v${version}.json`,
  })
}

export async function exportEvidence(incidentId: string): Promise<BlobResult> {
  return apiFetchBlob(`/incidents/${incidentId}/evidence/export`, {
    method: 'POST',
    fallbackFilename: `evidence-${incidentId}.zip`,
  })
}
