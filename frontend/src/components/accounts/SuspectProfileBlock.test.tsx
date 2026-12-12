import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { SuspectProfileBlock } from './SuspectProfileBlock'

describe('SuspectProfileBlock', () => {
  it('renders handle, display name, bio, and account metadata', () => {
    render(
      <SuspectProfileBlock
        profile={{
          source: 'telegram',
          platform_account_id: 'acct-9',
          handle: 'fake_official',
          display_name: 'Fake Official',
          bio: 'suspect bio',
          followers: 42,
          verified: true,
          avatar_object_key: null,
          created_at_platform: '2026-01-05T12:00:00Z',
          self_labels: ['parody'],
        }}
      />,
    )

    expect(screen.getByText(/Fake Official/)).toBeInTheDocument()
    expect(screen.getByText(/@fake_official/)).toBeInTheDocument()
    expect(screen.getByText(/telegram · acct-9/)).toBeInTheDocument()
    expect(screen.getByText('suspect bio')).toBeInTheDocument()
    expect(screen.getByText('verified')).toBeInTheDocument()
    expect(screen.getByText('42 followers')).toBeInTheDocument()
    expect(screen.getByText('parody')).toBeInTheDocument()
    expect(screen.getByTestId('avatar-fallback')).toHaveTextContent('FO')
  })
})
