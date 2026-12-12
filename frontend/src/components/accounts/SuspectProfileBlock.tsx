import type { Source } from '../../api/types'
import { formatDateTime } from '../../lib/format'
import { Chip } from '../Badges'
import { AccountAvatar } from './AccountAvatar'

export interface ProfileSummary {
  source: Source
  platform_account_id: string
  handle: string | null
  display_name: string | null
  bio?: string | null
  followers?: number | null
  verified?: boolean | null
  avatar_object_key?: string | null
  created_at_platform?: string | null
  self_labels?: string[]
}

export function SuspectProfileBlock({ profile }: { profile: ProfileSummary }) {
  const label = profile.display_name ?? profile.handle ?? 'Unknown'
  return (
    <div className="flex items-start gap-3">
      <AccountAvatar objectKey={profile.avatar_object_key} label={label} />
      <div className="min-w-0">
        <p className="text-sm font-medium text-slate-800">
          {profile.display_name ?? 'Unknown'} <span className="text-slate-500">@{profile.handle ?? 'unknown'}</span>
        </p>
        <p className="text-xs text-slate-500">
          {profile.source} · {profile.platform_account_id}
        </p>
        {profile.bio ? <p className="mt-1 line-clamp-2 text-xs text-slate-600">{profile.bio}</p> : null}
        <div className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-slate-500">
          {profile.verified ? <Chip>verified</Chip> : null}
          {profile.followers != null ? <span>{profile.followers.toLocaleString()} followers</span> : null}
          {profile.created_at_platform ? <span>joined {formatDateTime(profile.created_at_platform)}</span> : null}
          {(profile.self_labels ?? []).map((selfLabel) => (
            <Chip key={selfLabel}>{selfLabel}</Chip>
          ))}
        </div>
      </div>
    </div>
  )
}
