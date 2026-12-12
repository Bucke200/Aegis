import { useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'

import { ensureAccessToken, getAccessToken, setAccessToken, websocketUrl } from '../api/client'
import type { SocketEvent } from '../api/types'

export interface AppliedSocketEvent {
  /** True when the event needs no invalidation (ready frames and events for held merged ids). */
  ignore: boolean
  /** True when this event is a merge that was just recorded. */
  merged: boolean
  /** Incident detail ids to invalidate alongside the feed list. */
  invalidateIds: string[]
}

/**
 * Decide what a socket event invalidates, recording merged incident ids in
 * `mergedIds`. Later events for a held merged id are ignored: the merged
 * card is dropped from the feed and only the account incident matters.
 */
export function applySocketEvent(event: SocketEvent, mergedIds: Set<string>): AppliedSocketEvent {
  if (event.type === 'ready') {
    return { ignore: true, merged: false, invalidateIds: [] }
  }
  if (event.type === 'merged') {
    if (event.incident_id && mergedIds.has(event.incident_id)) {
      return { ignore: true, merged: false, invalidateIds: [] }
    }
    if (event.incident_id) {
      mergedIds.add(event.incident_id)
    }
    const invalidateIds = [...new Set([event.incident_id, event.merged_into_id].filter(Boolean))] as string[]
    return { ignore: false, merged: true, invalidateIds }
  }
  if (event.incident_id && mergedIds.has(event.incident_id)) {
    return { ignore: true, merged: false, invalidateIds: [] }
  }
  return {
    ignore: false,
    merged: false,
    invalidateIds: event.incident_id ? [event.incident_id] : [],
  }
}

export function useIncidentSocket(enabled: boolean) {
  const queryClient = useQueryClient()
  const [connected, setConnected] = useState(false)
  const socketRef = useRef<WebSocket | null>(null)
  const timerRef = useRef<number | null>(null)
  const debounceRef = useRef<number | null>(null)
  const attemptsRef = useRef(0)
  const mergedIdsRef = useRef<Set<string>>(new Set())

  useEffect(() => {
    if (!enabled) {
      return
    }
    let cancelled = false

    const invalidate = (event?: SocketEvent) => {
      void queryClient.invalidateQueries({ queryKey: ['incidents'] })
      if (event?.incident_id) {
        void queryClient.invalidateQueries({ queryKey: ['incident', event.incident_id] })
      }
    }

    const invalidateMerged = (action: AppliedSocketEvent) => {
      void queryClient.invalidateQueries({ queryKey: ['incidents'] })
      for (const incidentId of action.invalidateIds) {
        void queryClient.invalidateQueries({ queryKey: ['incident', incidentId] })
      }
    }

    const scheduleInvalidate = (event?: SocketEvent) => {
      if (debounceRef.current !== null) {
        window.clearTimeout(debounceRef.current)
      }
      debounceRef.current = window.setTimeout(() => invalidate(event), 400)
    }

    const connect = async () => {
      if (cancelled) {
        return
      }
      const token = getAccessToken() ?? (await ensureAccessToken())
      if (!token || cancelled) {
        return
      }
      const socket = new WebSocket(`${websocketUrl()}?token=${encodeURIComponent(token)}`)
      socketRef.current = socket

      socket.onopen = () => {
        attemptsRef.current = 0
        setConnected(true)
        scheduleInvalidate()
      }
      socket.onmessage = (message) => {
        try {
          const event = JSON.parse(String(message.data)) as SocketEvent
          const action = applySocketEvent(event, mergedIdsRef.current)
          if (action.ignore) {
            return
          }
          if (action.merged) {
            invalidateMerged(action)
          } else {
            scheduleInvalidate(event)
          }
        } catch {
          // Ignore malformed frames; the gateway only sends JSON.
        }
      }
      socket.onerror = () => {
        socket.close()
      }
      socket.onclose = (event) => {
        setConnected(false)
        socketRef.current = null
        if (cancelled) {
          return
        }
        if (event.code === 1008) {
          setAccessToken(null)
        }
        const delay = Math.min(1000 * 2 ** attemptsRef.current, 30_000)
        attemptsRef.current += 1
        timerRef.current = window.setTimeout(() => {
          void connect()
        }, delay)
      }
    }

    void connect()

    return () => {
      cancelled = true
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current)
      }
      if (debounceRef.current !== null) {
        window.clearTimeout(debounceRef.current)
      }
      socketRef.current?.close()
      socketRef.current = null
    }
  }, [enabled, queryClient])

  return { connected }
}
