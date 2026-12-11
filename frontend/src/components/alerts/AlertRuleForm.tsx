import { useState, type FormEvent } from 'react'

import { ApiError } from '../../api/client'
import type {
  AlertChannel,
  AlertRule,
  AlertRuleCreate,
  AlertRuleRecipient,
  AlertRuleUpdate,
  AlertScope,
  DigestInterval,
  Severity,
  UserRole,
  UserSummary,
  Vip,
} from '../../api/types'
import { ALERT_CHANNELS, SEVERITIES } from '../../api/types'
import { canManageVips } from '../../lib/format'

const TIMEZONES = [
  'Asia/Kolkata',
  'UTC',
  'Asia/Dubai',
  'Asia/Singapore',
  'Asia/Tokyo',
  'Europe/London',
  'Europe/Paris',
  'America/New_York',
  'America/Los_Angeles',
  'Australia/Sydney',
]

const QUIET_HOURS_PATTERN = /^([01]\d|2[0-3]):[0-5]\d$/
const SECONDARY_PATTERN = /^(email|slack):\S+$/i

interface AlertRuleFormProps {
  initialRule?: AlertRule | null
  presetVipId?: string | null
  vips: Vip[]
  users: UserSummary[]
  currentUserId: string
  role: UserRole | null
  onCreate: (input: AlertRuleCreate) => Promise<void>
  onUpdate: (ruleId: string, input: AlertRuleUpdate) => Promise<void>
  onCancel?: () => void
  onSaved?: () => void
}

function sameStringArray(a: string[], b: string[]): boolean {
  return a.length === b.length && [...a].sort().join('\u0000') === [...b].sort().join('\u0000')
}

export function AlertRuleForm({
  initialRule = null,
  presetVipId = null,
  vips,
  users,
  currentUserId,
  role,
  onCreate,
  onUpdate,
  onCancel,
  onSaved,
}: AlertRuleFormProps) {
  const canVip = canManageVips(role)
  const isAdmin = role === 'admin'
  const initialScope: AlertScope = initialRule
    ? initialRule.scope
    : presetVipId && canVip
      ? 'vip'
      : 'user'

  const [name, setName] = useState(initialRule?.name ?? '')
  const [scope, setScope] = useState<AlertScope>(initialScope)
  const [selectedVipId, setSelectedVipId] = useState(
    initialRule?.scope === 'vip' ? (initialRule.scope_id ?? '') : presetVipId && canVip ? presetVipId : '',
  )
  const [selectedUserId, setSelectedUserId] = useState(
    initialRule?.scope === 'user' ? (initialRule.scope_id ?? currentUserId) : currentUserId,
  )
  const [minSeverity, setMinSeverity] = useState<Severity>(initialRule?.min_severity ?? 'medium')
  const [channels, setChannels] = useState<AlertChannel[]>(
    ((initialRule?.channels ?? []) as string[]).filter((channel): channel is AlertChannel =>
      (ALERT_CHANNELS as string[]).includes(channel),
    ),
  )
  const [enabled, setEnabled] = useState(initialRule?.enabled ?? true)
  const [recipients, setRecipients] = useState<AlertRuleRecipient[]>(
    (initialRule?.recipients ?? []).map((recipient) => ({ ...recipient })),
  )
  const [quietEnabled, setQuietEnabled] = useState(Boolean(initialRule?.quiet_hours))
  const [quietStart, setQuietStart] = useState(initialRule?.quiet_hours?.start ?? '')
  const [quietEnd, setQuietEnd] = useState(initialRule?.quiet_hours?.end ?? '')
  const [timezone, setTimezone] = useState(initialRule?.timezone ?? 'Asia/Kolkata')
  const [digestSeverities, setDigestSeverities] = useState<Severity[]>(
    ((initialRule?.digest_severities ?? []) as string[]).filter((severity): severity is Severity =>
      (SEVERITIES as string[]).includes(severity),
    ),
  )
  const [digestInterval, setDigestInterval] = useState<DigestInterval | ''>(initialRule?.digest_interval ?? '')
  const [escalationAfter, setEscalationAfter] = useState(
    initialRule?.escalation_after != null ? String(initialRule.escalation_after) : '',
  )
  const [secondaryRecipient, setSecondaryRecipient] = useState(initialRule?.secondary_recipient ?? '')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const scopeId = scope === 'vip' ? selectedVipId : isAdmin ? selectedUserId : currentUserId

  const toggleChannel = (channel: AlertChannel) => {
    setChannels((current) =>
      current.includes(channel) ? current.filter((value) => value !== channel) : [...current, channel],
    )
  }

  const toggleDigestSeverity = (severity: Severity) => {
    setDigestSeverities((current) =>
      current.includes(severity) ? current.filter((value) => value !== severity) : [...current, severity],
    )
  }

  const buildValues = (): AlertRuleCreate | string => {
    const trimmedTimezone = timezone.trim()
    if (!trimmedTimezone) {
      return 'timezone must not be empty'
    }
    if (scope === 'vip' && !selectedVipId) {
      return 'Select a VIP'
    }
    if (scope === 'user' && isAdmin && !selectedUserId) {
      return 'Select a user'
    }

    let quietHours: AlertRuleCreate['quiet_hours'] = null
    if (quietEnabled) {
      const start = quietStart.trim()
      const end = quietEnd.trim()
      if (!QUIET_HOURS_PATTERN.test(start) || !QUIET_HOURS_PATTERN.test(end)) {
        return 'Quiet hours start and end must be HH:MM times'
      }
      quietHours = { start, end }
    }

    let escalationValue: number | null = null
    const trimmedEscalation = escalationAfter.trim()
    if (trimmedEscalation) {
      if (!/^\d+$/.test(trimmedEscalation)) {
        return 'Escalation after must be a non-negative integer'
      }
      escalationValue = Number(trimmedEscalation)
    }

    let secondaryValue: string | null = null
    if (scope === 'vip') {
      const trimmedSecondary = secondaryRecipient.trim()
      if (trimmedSecondary) {
        if (!SECONDARY_PATTERN.test(trimmedSecondary)) {
          return 'secondary_recipient must be email:<address> or slack:<id>'
        }
        const separator = trimmedSecondary.indexOf(':')
        secondaryValue = `${trimmedSecondary.slice(0, separator).toLowerCase()}:${trimmedSecondary.slice(separator + 1)}`
      }
      for (const recipient of recipients) {
        if (!recipient.address.trim()) {
          return 'Recipient address must not be empty'
        }
      }
    }

    return {
      name: name.trim(),
      scope,
      scope_id: scopeId,
      min_severity: minSeverity,
      channels,
      quiet_hours: quietHours,
      escalation_after: escalationValue,
      secondary_recipient: secondaryValue,
      enabled,
      recipients:
        scope === 'vip'
          ? recipients.map((recipient) => ({ channel: recipient.channel, address: recipient.address.trim() }))
          : [],
      digest_severities: digestSeverities,
      digest_interval: digestInterval || null,
      timezone: trimmedTimezone,
    }
  }

  const buildUpdate = (values: AlertRuleCreate): AlertRuleUpdate => {
    if (!initialRule) {
      return values
    }
    const update: AlertRuleUpdate = {}
    if (values.name !== initialRule.name) {
      update.name = values.name
    }
    if (values.scope !== initialRule.scope) {
      update.scope = values.scope
    }
    if (values.scope_id !== initialRule.scope_id) {
      update.scope_id = values.scope_id
    }
    if (values.min_severity !== initialRule.min_severity) {
      update.min_severity = values.min_severity
    }
    if (!sameStringArray(values.channels, initialRule.channels)) {
      update.channels = values.channels
    }
    const originalQuiet = initialRule.quiet_hours
    const nextQuiet = values.quiet_hours
    const quietChanged =
      (originalQuiet === null && nextQuiet !== null) ||
      (originalQuiet !== null && nextQuiet === null) ||
      (originalQuiet !== null && nextQuiet !== null && (originalQuiet.start !== nextQuiet.start || originalQuiet.end !== nextQuiet.end))
    if (quietChanged) {
      update.quiet_hours = nextQuiet
    }
    if (values.escalation_after !== initialRule.escalation_after) {
      update.escalation_after = values.escalation_after
    }
    if (values.secondary_recipient !== initialRule.secondary_recipient) {
      update.secondary_recipient = values.secondary_recipient
    }
    if (values.enabled !== initialRule.enabled) {
      update.enabled = values.enabled
    }
    if (JSON.stringify(values.recipients) !== JSON.stringify(initialRule.recipients)) {
      update.recipients = values.recipients
    }
    if (!sameStringArray(values.digest_severities, initialRule.digest_severities)) {
      update.digest_severities = values.digest_severities
    }
    if (values.digest_interval !== initialRule.digest_interval) {
      update.digest_interval = values.digest_interval
    }
    if (values.timezone !== initialRule.timezone) {
      update.timezone = values.timezone
    }

    if (values.scope === 'user') {
      if (initialRule.secondary_recipient != null && update.secondary_recipient === undefined) {
        update.secondary_recipient = null
      }
      if (initialRule.recipients.length > 0 && update.recipients === undefined) {
        update.recipients = []
      }
    }
    return update
  }

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    const values = buildValues()
    if (typeof values === 'string') {
      setError(values)
      return
    }
    setBusy(true)
    setError(null)
    try {
      if (initialRule) {
        await onUpdate(initialRule.id, buildUpdate(values))
      } else {
        await onCreate(values)
      }
      onSaved?.()
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.detail : 'Could not save the alert rule')
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={(event) => void submit(event)} className="space-y-4 rounded-lg bg-white p-4 shadow-sm">
      <div className="grid gap-3 md:grid-cols-2">
        <div>
          <label className="block text-sm font-medium" htmlFor="alert-rule-name">
            Name
          </label>
          <input
            id="alert-rule-name"
            value={name}
            onChange={(event) => setName(event.target.value)}
            className="mt-1 w-full rounded border border-slate-300 px-3 py-2"
          />
        </div>
        <div>
          <label className="block text-sm font-medium" htmlFor="alert-rule-scope">
            Scope
          </label>
          <select
            id="alert-rule-scope"
            value={scope}
            onChange={(event) => setScope(event.target.value as AlertScope)}
            className="mt-1 w-full rounded border border-slate-300 bg-white px-3 py-2"
          >
            <option value="user">user</option>
            {canVip ? <option value="vip">vip</option> : null}
          </select>
        </div>

        {scope === 'vip' ? (
          <div>
            <label className="block text-sm font-medium" htmlFor="alert-rule-vip">
              VIP
            </label>
            <select
              id="alert-rule-vip"
              value={selectedVipId}
              onChange={(event) => setSelectedVipId(event.target.value)}
              className="mt-1 w-full rounded border border-slate-300 bg-white px-3 py-2"
            >
              <option value="">Select a VIP</option>
              {vips.map((vip) => (
                <option key={vip.id} value={vip.id}>
                  {vip.name}
                </option>
              ))}
            </select>
          </div>
        ) : null}

        {scope === 'user' && isAdmin ? (
          <div>
            <label className="block text-sm font-medium" htmlFor="alert-rule-user">
              User
            </label>
            <select
              id="alert-rule-user"
              value={selectedUserId}
              onChange={(event) => setSelectedUserId(event.target.value)}
              className="mt-1 w-full rounded border border-slate-300 bg-white px-3 py-2"
            >
              <option value="">Select a user</option>
              {users.map((user) => (
                <option key={user.id} value={user.id}>
                  {user.display_name ?? user.email}
                </option>
              ))}
              {selectedUserId && !users.some((user) => user.id === selectedUserId) ? (
                <option value={selectedUserId}>{selectedUserId}</option>
              ) : null}
            </select>
          </div>
        ) : null}

        <div>
          <label className="block text-sm font-medium" htmlFor="alert-rule-min-severity">
            Minimum severity
          </label>
          <select
            id="alert-rule-min-severity"
            value={minSeverity}
            onChange={(event) => setMinSeverity(event.target.value as Severity)}
            className="mt-1 w-full rounded border border-slate-300 bg-white px-3 py-2"
          >
            {SEVERITIES.map((severity) => (
              <option key={severity} value={severity}>
                {severity}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label className="block text-sm font-medium" htmlFor="alert-rule-timezone">
            Timezone
          </label>
          <input
            id="alert-rule-timezone"
            value={timezone}
            onChange={(event) => setTimezone(event.target.value)}
            list="alert-rule-timezones"
            className="mt-1 w-full rounded border border-slate-300 px-3 py-2"
          />
          <datalist id="alert-rule-timezones">
            {TIMEZONES.map((zone) => (
              <option key={zone} value={zone} />
            ))}
          </datalist>
        </div>
      </div>

      <fieldset>
        <legend className="text-sm font-medium">Channels</legend>
        <div className="mt-2 flex flex-wrap gap-4">
          {ALERT_CHANNELS.map((channel) => (
            <label key={channel} className="flex items-center gap-2 text-sm text-slate-700">
              <input
                type="checkbox"
                checked={channels.includes(channel)}
                onChange={() => toggleChannel(channel)}
                className="h-4 w-4 rounded border-slate-300"
              />
              {channel}
            </label>
          ))}
        </div>
      </fieldset>

      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" checked={enabled} onChange={(event) => setEnabled(event.target.checked)} className="h-4 w-4" />
        Enabled
      </label>

      {scope === 'vip' ? (
        <>
          <fieldset>
            <legend className="text-sm font-medium">Recipients</legend>
            <div className="mt-2 space-y-2">
              {recipients.map((recipient, index) => (
                <div key={index} className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label={`Recipient ${index + 1} channel`}
                    value={recipient.channel}
                    onChange={(event) =>
                      setRecipients((current) =>
                        current.map((row, rowIndex) =>
                          rowIndex === index ? { ...row, channel: event.target.value as AlertChannel } : row,
                        ),
                      )
                    }
                    className="rounded border border-slate-300 bg-white px-2 py-1.5 text-sm"
                  >
                    {ALERT_CHANNELS.map((channel) => (
                      <option key={channel} value={channel}>
                        {channel}
                      </option>
                    ))}
                  </select>
                  <input
                    aria-label={`Recipient ${index + 1} address`}
                    value={recipient.address}
                    onChange={(event) =>
                      setRecipients((current) =>
                        current.map((row, rowIndex) => (rowIndex === index ? { ...row, address: event.target.value } : row)),
                      )
                    }
                    placeholder="Address"
                    className="min-w-48 flex-1 rounded border border-slate-300 px-2 py-1.5 text-sm"
                  />
                  <button
                    type="button"
                    onClick={() => setRecipients((current) => current.filter((_, rowIndex) => rowIndex !== index))}
                    className="rounded border border-red-200 px-2 py-0.5 text-xs text-red-600 hover:bg-red-50"
                  >
                    Remove
                  </button>
                </div>
              ))}
            </div>
            <button
              type="button"
              onClick={() => setRecipients((current) => [...current, { channel: 'email', address: '' }])}
              className="mt-2 rounded border border-slate-300 px-2 py-1 text-xs text-slate-600 hover:bg-slate-100"
            >
              Add recipient
            </button>
          </fieldset>

          <div className="grid gap-3 md:grid-cols-2">
            <div>
              <label className="block text-sm font-medium" htmlFor="alert-rule-secondary">
                Secondary recipient
              </label>
              <input
                id="alert-rule-secondary"
                value={secondaryRecipient}
                onChange={(event) => setSecondaryRecipient(event.target.value)}
                placeholder="email:<address> or slack:<id>"
                className="mt-1 w-full rounded border border-slate-300 px-3 py-2"
              />
            </div>
            <div>
              <label className="block text-sm font-medium" htmlFor="alert-rule-escalation">
                Escalation after (minutes)
              </label>
              <input
                id="alert-rule-escalation"
                type="number"
                min={0}
                step={1}
                value={escalationAfter}
                onChange={(event) => setEscalationAfter(event.target.value)}
                className="mt-1 w-full rounded border border-slate-300 px-3 py-2"
              />
            </div>
          </div>
        </>
      ) : (
        <>
          <p className="text-sm text-slate-500">User-scope rules use the owner&apos;s default recipients</p>
          <p className="text-sm text-slate-500">User-scope rules escalate to the owner&apos;s default recipients</p>
          <div>
            <label className="block text-sm font-medium" htmlFor="alert-rule-escalation">
              Escalation after (minutes)
            </label>
            <input
              id="alert-rule-escalation"
              type="number"
              min={0}
              step={1}
              value={escalationAfter}
              onChange={(event) => setEscalationAfter(event.target.value)}
              className="mt-1 w-full rounded border border-slate-300 px-3 py-2 md:max-w-xs"
            />
          </div>
        </>
      )}

      <fieldset>
        <legend className="text-sm font-medium">Quiet hours</legend>
        <label className="mt-2 flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={quietEnabled}
            onChange={(event) => setQuietEnabled(event.target.checked)}
            className="h-4 w-4 rounded border-slate-300"
          />
          Enable quiet hours
        </label>
        {quietEnabled ? (
          <div className="mt-2 grid gap-3 md:grid-cols-2">
            <div>
              <label className="block text-sm font-medium" htmlFor="alert-rule-quiet-start">
                Quiet hours start
              </label>
              <input
                id="alert-rule-quiet-start"
                value={quietStart}
                onChange={(event) => setQuietStart(event.target.value)}
                placeholder="HH:MM"
                className="mt-1 w-full rounded border border-slate-300 px-3 py-2"
              />
            </div>
            <div>
              <label className="block text-sm font-medium" htmlFor="alert-rule-quiet-end">
                Quiet hours end
              </label>
              <input
                id="alert-rule-quiet-end"
                value={quietEnd}
                onChange={(event) => setQuietEnd(event.target.value)}
                placeholder="HH:MM"
                className="mt-1 w-full rounded border border-slate-300 px-3 py-2"
              />
            </div>
          </div>
        ) : null}
      </fieldset>

      <fieldset>
        <legend className="text-sm font-medium">Digest severities</legend>
        <div className="mt-2 flex flex-wrap gap-4">
          {SEVERITIES.map((severity) => (
            <label key={severity} className="flex items-center gap-2 text-sm text-slate-700">
              <input
                type="checkbox"
                checked={digestSeverities.includes(severity)}
                onChange={() => toggleDigestSeverity(severity)}
                className="h-4 w-4 rounded border-slate-300"
              />
              {severity}
            </label>
          ))}
        </div>
      </fieldset>

      <div className="max-w-xs">
        <label className="block text-sm font-medium" htmlFor="alert-rule-digest-interval">
          Digest interval
        </label>
        <select
          id="alert-rule-digest-interval"
          value={digestInterval}
          onChange={(event) => setDigestInterval(event.target.value as DigestInterval | '')}
          className="mt-1 w-full rounded border border-slate-300 bg-white px-3 py-2"
        >
          <option value="">None</option>
          <option value="hourly">hourly</option>
          <option value="daily">daily</option>
        </select>
      </div>

      {error ? (
        <p role="alert" className="text-sm text-red-600">
          {error}
        </p>
      ) : null}

      <div className="flex gap-2">
        <button
          type="submit"
          disabled={busy}
          className="rounded bg-slate-900 px-3 py-1.5 text-sm font-medium text-white disabled:opacity-50"
        >
          {initialRule ? 'Save rule' : 'Create rule'}
        </button>
        {onCancel ? (
          <button
            type="button"
            onClick={onCancel}
            disabled={busy}
            className="rounded border border-slate-300 px-3 py-1.5 text-sm disabled:opacity-50"
          >
            Cancel
          </button>
        ) : null}
      </div>
    </form>
  )
}
