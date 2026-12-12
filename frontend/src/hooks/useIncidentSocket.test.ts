import { describe, expect, it } from 'vitest'

import { applySocketEvent } from './useIncidentSocket'

describe('applySocketEvent', () => {
  it('invalidates the feed and the incident detail for created events', () => {
    const mergedIds = new Set<string>()
    const action = applySocketEvent({ type: 'created', incident_id: 'incident-1' }, mergedIds)
    expect(action).toEqual({ ignore: false, merged: false, invalidateIds: ['incident-1'] })
    expect(mergedIds.size).toBe(0)
  })

  it('records a merged incident and invalidates both incidents', () => {
    const mergedIds = new Set<string>()
    const action = applySocketEvent(
      { type: 'merged', incident_id: 'incident-1', merged_into_id: 'account-1' },
      mergedIds,
    )
    expect(action.merged).toBe(true)
    expect(action.ignore).toBe(false)
    expect(action.invalidateIds).toContain('incident-1')
    expect(action.invalidateIds).toContain('account-1')
    expect(mergedIds.has('incident-1')).toBe(true)
  })

  it('ignores later events for a held merged id', () => {
    const mergedIds = new Set<string>(['incident-1'])
    expect(applySocketEvent({ type: 'updated', incident_id: 'incident-1' }, mergedIds)).toEqual({
      ignore: true,
      merged: false,
      invalidateIds: [],
    })
    expect(applySocketEvent({ type: 'created', incident_id: 'incident-1' }, mergedIds).ignore).toBe(true)
    expect(
      applySocketEvent({ type: 'merged', incident_id: 'incident-1', merged_into_id: 'account-1' }, mergedIds).ignore,
    ).toBe(true)
  })

  it('still processes events for other incidents after a merge', () => {
    const mergedIds = new Set<string>(['incident-1'])
    const action = applySocketEvent({ type: 'updated', incident_id: 'incident-2' }, mergedIds)
    expect(action.ignore).toBe(false)
    expect(action.invalidateIds).toEqual(['incident-2'])
  })

  it('ignores ready frames without touching the merged set', () => {
    const mergedIds = new Set<string>()
    expect(applySocketEvent({ type: 'ready' }, mergedIds)).toEqual({
      ignore: true,
      merged: false,
      invalidateIds: [],
    })
    expect(mergedIds.size).toBe(0)
  })
})
