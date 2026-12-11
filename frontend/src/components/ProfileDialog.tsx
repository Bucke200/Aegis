import { useEffect, useState } from 'react'

import { updateMe } from '../api/auth'
import { ApiError } from '../api/client'
import { useAuth } from '../auth/AuthContext'

const SLACK_USER_ID_PATTERN = /^[UW][A-Z0-9]{8,16}$/

export function ProfileDialog() {
  const { user, refreshMe } = useAuth()
  const [open, setOpen] = useState(false)
  const [slackUserId, setSlackUserId] = useState(user?.slack_user_id ?? '')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (open) {
      setSlackUserId(user?.slack_user_id ?? '')
      setError(null)
    }
  }, [open, user?.id, user?.slack_user_id])

  if (!user) {
    return null
  }

  const save = async () => {
    const trimmed = slackUserId.trim()
    if (trimmed && !SLACK_USER_ID_PATTERN.test(trimmed)) {
      setError('slack_user_id must match ^[UW][A-Z0-9]{8,16}$')
      return
    }
    setBusy(true)
    setError(null)
    try {
      await updateMe({ slack_user_id: trimmed })
      await refreshMe()
      setOpen(false)
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.detail : 'Could not update your profile')
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        className="rounded border border-slate-300 px-2 py-1 text-xs text-slate-600 hover:bg-slate-100"
      >
        Profile
      </button>
      {open ? (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4">
          <div className="w-full max-w-md rounded-lg bg-white p-6 shadow-xl">
            <h2 className="text-lg font-semibold">Profile</h2>
            <p className="mt-2 text-sm text-slate-600">
              Your Slack user ID is used for alert direct messages and acknowledging alerts from Slack. Leave it empty
              to clear the stored ID.
            </p>
            <label className="mt-4 block text-sm font-medium" htmlFor="profile-slack-user-id">
              Slack user ID
            </label>
            <input
              id="profile-slack-user-id"
              value={slackUserId}
              onChange={(event) => setSlackUserId(event.target.value)}
              placeholder="U12345678"
              autoComplete="off"
              className="mt-1 w-full rounded border border-slate-300 px-3 py-2"
            />
            {error ? (
              <p role="alert" className="mt-2 text-sm text-red-600">
                {error}
              </p>
            ) : null}
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                className="rounded border border-slate-300 px-3 py-1.5 text-sm"
                onClick={() => setOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void save()}
                className="rounded bg-blue-700 px-3 py-1.5 text-sm font-medium text-white disabled:opacity-50"
              >
                Save
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </>
  )
}
