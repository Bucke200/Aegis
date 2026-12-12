import { useEffect, useState } from 'react'

import { fetchArtifactBlob } from '../../api/evidence'

interface AvatarEntry {
  url: string | null
  refs: number
  promise: Promise<string | null> | null
}

const cache = new Map<string, AvatarEntry>()

const ARTIFACT_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

function acquire(objectKey: string): AvatarEntry {
  let entry = cache.get(objectKey)
  if (!entry) {
    const created: AvatarEntry = { url: null, refs: 0, promise: null }
    created.promise = fetchArtifactBlob(objectKey, 'inline', { kind: 'avatar' })
      .then((result) => {
        const url = URL.createObjectURL(result.blob)
        if (cache.get(objectKey) === created) {
          created.url = url
          return url
        }
        URL.revokeObjectURL(url)
        return null
      })
      .catch(() => null)
    cache.set(objectKey, created)
    entry = created
  }
  entry.refs += 1
  return entry
}

function release(objectKey: string, entry: AvatarEntry): void {
  entry.refs -= 1
  if (entry.refs <= 0 && cache.get(objectKey) === entry) {
    cache.delete(objectKey)
    if (entry.url) {
      URL.revokeObjectURL(entry.url)
    }
  }
}

function initialsFor(label: string): string {
  const name = label.trim().replace(/^@+/, '')
  if (!name) {
    return '?'
  }
  const parts = name.split(/[\s_-]+/).filter(Boolean)
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase()
  }
  return name.slice(0, 2).toUpperCase()
}

interface AccountAvatarProps {
  objectKey: string | null | undefined
  label: string
  className?: string
}

export function AccountAvatar({ objectKey, label, className }: AccountAvatarProps) {
  const [url, setUrl] = useState<string | null>(null)

  useEffect(() => {
    setUrl(null)
    if (!objectKey || !ARTIFACT_ID_PATTERN.test(objectKey)) {
      return
    }
    let cancelled = false
    const entry = acquire(objectKey)
    if (entry.url) {
      setUrl(entry.url)
    }
    void entry.promise?.then((loaded) => {
      if (!cancelled && loaded) {
        setUrl(loaded)
      }
    })
    return () => {
      cancelled = true
      release(objectKey, entry)
    }
  }, [objectKey])

  const sizeClass = className ?? 'h-10 w-10'
  if (url) {
    return <img src={url} alt={`${label} avatar`} className={`${sizeClass} rounded-full object-cover`} />
  }
  return (
    <span
      data-testid="avatar-fallback"
      aria-label={`${label} avatar`}
      className={`${sizeClass} inline-flex shrink-0 items-center justify-center rounded-full bg-slate-200 text-xs font-semibold text-slate-600`}
    >
      {initialsFor(label)}
    </span>
  )
}
