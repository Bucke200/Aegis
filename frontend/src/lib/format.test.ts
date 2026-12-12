import { describe, expect, it } from 'vitest'

import type { AlertRule } from '../api/types'
import { canManageAlertRule, safeExternalUrl } from './format'

const vipRule: AlertRule = {
  id: 'rule-vip-1',
  scope: 'vip',
  scope_id: 'vip-1',
  min_severity: 'high',
  channels: ['email'],
  quiet_hours: null,
  escalation_after: null,
  secondary_recipient: null,
  name: 'VIP critical',
  enabled: true,
  recipients: [],
  digest_severities: [],
  digest_interval: null,
  timezone: 'Asia/Kolkata',
  created_by: 'lead-1',
  created_at: '2026-10-05T12:00:00Z',
}

const userRule: AlertRule = {
  ...vipRule,
  id: 'rule-user-1',
  scope: 'user',
  scope_id: 'user-1',
  name: 'My rule',
}

describe('canManageAlertRule', () => {
  it('allows a scoped lead to manage a VIP rule in their scope but not one outside it', () => {
    expect(canManageAlertRule(vipRule, 'lead', 'lead-1', ['vip-1'])).toBe(true)
    expect(canManageAlertRule(vipRule, 'lead', 'lead-1', ['vip-2'])).toBe(false)
  })

  it('does not allow an unscoped lead to manage VIP rules', () => {
    expect(canManageAlertRule(vipRule, 'lead', 'lead-1', [])).toBe(false)
    expect(canManageAlertRule(vipRule, 'lead', 'lead-1')).toBe(false)
  })

  it('allows an admin to manage every rule', () => {
    expect(canManageAlertRule(vipRule, 'admin', 'admin-1', [])).toBe(true)
    expect(canManageAlertRule(vipRule, 'admin', 'admin-1', ['vip-2'])).toBe(true)
    expect(canManageAlertRule(userRule, 'admin', 'admin-1', [])).toBe(true)
  })

  it('does not allow a viewer to manage a VIP rule but allows their own user rule', () => {
    expect(canManageAlertRule(vipRule, 'viewer', 'user-1', ['vip-1'])).toBe(false)
    expect(canManageAlertRule(userRule, 'viewer', 'user-1', [])).toBe(true)
    expect(canManageAlertRule({ ...userRule, scope_id: 'other-user' }, 'viewer', 'user-1', [])).toBe(false)
  })

  it('does not allow an analyst to manage a VIP rule but allows their own user rule', () => {
    expect(canManageAlertRule(vipRule, 'analyst', 'user-1', ['vip-1'])).toBe(false)
    expect(canManageAlertRule(userRule, 'analyst', 'user-1', [])).toBe(true)
    expect(canManageAlertRule({ ...userRule, scope_id: 'other-user' }, 'analyst', 'user-1', [])).toBe(false)
  })
})

describe('safeExternalUrl', () => {
  it('allows http and https URLs and trims surrounding whitespace', () => {
    expect(safeExternalUrl('https://example.test/post')).toBe('https://example.test/post')
    expect(safeExternalUrl('  http://example.test/post  ')).toBe('http://example.test/post')
  })

  it('rejects non-http schemes and unparseable values', () => {
    expect(safeExternalUrl('javascript:alert(1)')).toBeNull()
    expect(safeExternalUrl('data:text/html;base64,PHNjcmlwdD4=')).toBeNull()
    expect(safeExternalUrl('/relative/path')).toBeNull()
    expect(safeExternalUrl('not a url')).toBeNull()
    expect(safeExternalUrl(null)).toBeNull()
    expect(safeExternalUrl(undefined)).toBeNull()
    expect(safeExternalUrl('')).toBeNull()
  })
})
