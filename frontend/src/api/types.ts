export type Severity = 'low' | 'medium' | 'high' | 'critical'
export type IncidentStatus = 'new' | 'under_review' | 'escalated' | 'resolved' | 'false_positive'
export type IncidentSubject = 'item' | 'account'
export type IncidentOutcome =
  | 'reported_to_platform'
  | 'taken_down'
  | 'referred_to_authorities'
  | 'no_action_needed'
  | 'below_threshold'
export type IncidentEventType =
  | 'status_change'
  | 'assign'
  | 'note'
  | 'severity_override'
  | 'rescore'
  | 'item_attached'
  | 'merged_into'
  | 'campaign_linked'
export type UserRole = 'admin' | 'lead' | 'analyst' | 'viewer'
export type AlertKind = 'immediate' | 'digest' | 'escalation' | 'assignment'
export type AlertChannel = 'email' | 'slack'
export type AlertDeliveryStatus = 'pending' | 'sending' | 'sent' | 'failed' | 'acknowledged'
export type AlertDeliveryKind = 'initial' | 'update' | 'escalation' | 'digest' | 'assignment'
export type AlertScope = 'vip' | 'user'
export type DigestInterval = 'hourly' | 'daily'
export type Source =
  | 'replay'
  | 'manual'
  | 'telegram'
  | 'github'
  | 'x'
  | 'facebook'
  | 'instagram'
  | 'youtube'
  | 'discord'
  | 'pastebin'
export type Sensitivity = 'low' | 'normal' | 'high'
export type AliasKind = 'name' | 'nickname' | 'transliteration' | 'handle' | 'hashtag'
export type ReferenceMediaKind = 'portrait' | 'avatar' | 'official_media'
export type FingerprintKind = 'phone' | 'email' | 'address_token' | 'other'
export type InputVariant = 'text' | 'ocr_text' | 'media'

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low']
export const INCIDENT_STATUSES: IncidentStatus[] = [
  'new',
  'under_review',
  'escalated',
  'resolved',
  'false_positive',
]
export const THREAT_TYPES = [
  'violent_threat',
  'harassment',
  'incitement',
  'doxxing',
  'impersonation',
  'solicitation',
  'leak',
  'repurposed_media',
  'campaign',
] as const
export const SOURCES: Source[] = [
  'replay',
  'manual',
  'telegram',
  'github',
  'x',
  'facebook',
  'instagram',
  'youtube',
  'discord',
  'pastebin',
]
export const LANGUAGES = ['en', 'hi', 'hi-Latn', 'none']
export const ALIAS_KINDS: AliasKind[] = ['name', 'nickname', 'transliteration', 'handle', 'hashtag']
export const FINGERPRINT_KINDS: FingerprintKind[] = ['phone', 'email', 'address_token', 'other']
export const ALERT_KINDS: AlertKind[] = ['immediate', 'digest', 'escalation', 'assignment']
export const ALERT_CHANNELS: AlertChannel[] = ['email', 'slack']

export interface TokenResponse {
  access_token: string
  token_type: string
  role: UserRole
}

export interface UserSummary {
  id: string
  email: string
  display_name: string | null
  role: UserRole
}

export interface UserRead extends UserSummary {
  mfa_enabled: boolean
  slack_user_id: string | null
  is_active: boolean
  created_at: string
}

export interface UserScope {
  user_id: string
  vip_id: string
  can_reveal_sensitive: boolean
}

export interface MeResponse {
  user: UserRead
  scopes: UserScope[]
}

export interface MfaEnrollResponse {
  secret: string
  otpauth_url: string
}

export interface MfaVerifyResponse {
  enabled: boolean
}

export interface AccountSummary {
  id: string
  source: Source
  platform_account_id: string
  handle: string | null
  display_name: string | null
  bio: string | null
  followers: number | null
  verified: boolean | null
  avatar_object_key: string | null
  created_at_platform: string | null
  self_labels: string[]
}

export interface ItemSummary {
  id: string
  source: Source
  platform_item_id: string
  url: string | null
  text: string | null
  language: string | null
  collected_at: string
}

export interface Incident {
  id: string
  subject_type: IncidentSubject
  item_id: string | null
  account_id: string | null
  source: Source
  language: string | null
  risk_score: number
  severity: Severity
  threat_types: string[]
  explanation: string | null
  status: IncidentStatus
  assignee_id: string | null
  campaign_id: string | null
  outcome: IncidentOutcome | null
  source_removed?: boolean
  below_threshold: boolean
  merged_into_id: string | null
  predecessor_id?: string | null
  author_impersonation_pending?: boolean
  created_at: string
  updated_at: string
  vip_ids: string[]
  item: ItemSummary | null
  assignee: UserSummary | null
  account: AccountSummary | null
  attached_items?: AttachedItem[]
}

export interface AttachedItem {
  item: ItemSummary | null
  item_risk: number | null
  attached_at: string | null
  merged_into_id: string | null
  item_incident_id: string | null
}

export interface Detection {
  id: string
  detector: string
  model_version: string
  input_variant: InputVariant
  score: number
  label: string | null
  spans: DetectionSpan[]
  details: Record<string, unknown>
  revealable?: boolean[]
  created_at: string
}

export interface RevealResponse {
  value: string
  masked: string
  category: string
}

export interface DetectionSpan {
  start?: number
  end?: number
  text?: string
  category?: string
  [key: string]: unknown
}

export interface IncidentEvent {
  id: string
  event_type: IncidentEventType
  actor_id: string | null
  from_value: Record<string, unknown> | null
  to_value: Record<string, unknown> | null
  reason: string | null
  at: string
}

export interface IncidentNote {
  id: string
  author_id: string | null
  body: string
  created_at: string
}

export interface EvidenceArtifact {
  id: string
  kind: string
  object_key: string
  sha256: string
  size: number
  captured_at: string
  content_type?: string | null
}

export interface CampaignSummary {
  id: string
  status: string
  coordination_score: number | null
  account_count: number
  item_count: number
}

export interface IncidentDetail {
  incident: Incident
  detections: Detection[]
  account: AccountSummary | null
  campaign: CampaignSummary | null
  history: IncidentEvent[]
  notes: IncidentNote[]
  evidence: EvidenceArtifact[]
  attached_items: AttachedItem[]
}

export interface IncidentListResponse {
  items: Incident[]
  next_cursor: string | null
}

export interface Vip {
  id: string
  name: string
  sensitivity: Sensitivity
  monitoring_active: boolean
  config_version: number
  created_at: string
}

export interface Alias {
  vip_id: string
  alias: string
  kind: AliasKind
  is_ambiguous: boolean
}

export interface ContextKeyword {
  vip_id: string
  keyword: string
}

export interface OfficialAccount {
  id: string
  vip_id: string
  source: Source
  platform_account_id: string
  handle: string | null
  display_name: string | null
  bio: string | null
  verification_evidence: string | null
  profile_refreshed_at: string | null
  verified_at: string | null
}

export interface ReferenceMedia {
  id: string
  vip_id: string
  object_key: string
  kind: ReferenceMediaKind
  phash: string | null
  dhash: string | null
  created_at: string
}

export interface Fingerprint {
  id: string
  vip_id: string
  kind: FingerprintKind
  salt_id: string
  created_at: string
}

export interface AlertDelivery {
  id: string
  channel: AlertChannel
  status: AlertDeliveryStatus
  kind: AlertDeliveryKind | null
  attempts: number
  sent_at: string | null
}

export interface Alert {
  id: string
  rule_id: string | null
  incident_ids: string[]
  group_key: string
  vip_id: string | null
  user_id: string | null
  severity: Severity | null
  threat_type: string | null
  kind: AlertKind | null
  window_ends_at: string | null
  created_at: string
  acknowledged_at: string | null
  acknowledged_by: string | null
  escalated_at: string | null
  digest_sent_at: string | null
  deliveries: AlertDelivery[]
}

export interface AlertRuleRecipient {
  channel: AlertChannel
  address: string
}

export interface QuietHours {
  start: string
  end: string
}

export interface AlertRule {
  id: string
  scope: AlertScope
  scope_id: string | null
  min_severity: Severity
  channels: string[]
  quiet_hours: QuietHours | null
  escalation_after: number | null
  secondary_recipient: string | null
  name: string
  enabled: boolean
  recipients: AlertRuleRecipient[]
  digest_severities: string[]
  digest_interval: DigestInterval | null
  timezone: string
  created_by: string | null
  created_at: string
}

export interface AlertRuleCreate {
  name: string
  scope: AlertScope
  scope_id: string
  min_severity: Severity
  channels: AlertChannel[]
  quiet_hours: QuietHours | null
  escalation_after: number | null
  secondary_recipient: string | null
  enabled: boolean
  recipients: AlertRuleRecipient[]
  digest_severities: Severity[]
  digest_interval: DigestInterval | null
  timezone: string
}

export type AlertRuleUpdate = Partial<AlertRuleCreate>

export type CaptureStatus = 'queued' | 'running' | 'succeeded' | 'partial' | 'failed'
export type CaptureTrigger = 'created' | 'rescored' | 'item_attached' | 'recapture'

export interface EvidenceManifest {
  incident_id: string
  version: number
  manifest_sha256: string
  prev_manifest_sha256: string | null
  created_at: string
}

export interface EvidenceCapture {
  id: string
  incident_id: string
  request_id: string
  trigger: CaptureTrigger
  status: CaptureStatus
  attempts: number
  last_error: string | null
  manifest_version: number | null
  requested_at: string
  started_at: string | null
  finished_at: string | null
}

export interface EvidenceDetail {
  incident_id: string
  artifacts: EvidenceArtifact[]
  manifests: EvidenceManifest[]
  captures: EvidenceCapture[]
}

export type SubmissionKind = 'post' | 'profile' | 'unknown'
export type SubmissionStatus = 'queued' | 'fetched' | 'published' | 'needs_text' | 'failed'

export interface Submission {
  id: string
  url: string
  normalized_url: string
  kind: SubmissionKind
  submitted_by: string
  vip_id: string | null
  note: string | null
  analyst_text: string | null
  status: SubmissionStatus
  extractor: string | null
  error: string | null
  item_dedup_key: string | null
  account_id: string | null
  created_at: string
  updated_at: string
}

export interface SubmissionDetail {
  submission: Submission
  item: ItemSummary | null
  incident: Incident | null
  account: AccountSummary | null
}

export type SourceHealthStatus = 'healthy' | 'degraded' | 'auth_failed' | 'stale'

export interface SourceHealth {
  source: Source
  status: SourceHealthStatus
  last_item_at: string | null
  last_error: string | null
  consecutive_failures: number
  checked_at: string
}

export interface Domain {
  vip_id: string
  domain: string
}

export interface SocketEvent {
  type: 'ready' | 'created' | 'updated' | 'merged'
  incident_id?: string
  severity?: Severity
  risk_score?: number
  vip_ids?: string[]
  merged_into_id?: string
}
