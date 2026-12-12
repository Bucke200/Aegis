import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it } from 'vitest'

import type { AttachedItem } from '../../api/types'
import { AttachedTimeline } from './AttachedTimeline'

function attachedItem(overrides: Partial<AttachedItem>): AttachedItem {
  return {
    item: {
      id: 'item-1',
      source: 'telegram',
      platform_item_id: 'tg-1',
      url: 'https://example.test/tg-1',
      text: 'attached text',
      language: 'en',
      collected_at: '2026-10-05T11:00:00Z',
    },
    item_risk: 0.42,
    attached_at: '2026-10-05T12:00:00Z',
    merged_into_id: null,
    item_incident_id: null,
    ...overrides,
  }
}

describe('AttachedTimeline', () => {
  it('orders by attached_at and shows risk, source, and merged links', () => {
    render(
      <MemoryRouter>
        <AttachedTimeline
          attached={[
            attachedItem({
              item: {
                id: 'item-2',
                source: 'telegram',
                platform_item_id: 'tg-2',
                url: null,
                text: 'later attached item',
                language: 'en',
                collected_at: '2026-10-06T11:00:00Z',
              },
              attached_at: '2026-10-06T12:00:00Z',
              item_risk: 0.9,
              merged_into_id: 'account-1',
              item_incident_id: 'merged-1',
            }),
            attachedItem({}),
          ]}
        />
      </MemoryRouter>,
    )

    const rows = screen.getAllByTestId('attached-item')
    expect(rows[0]).toHaveTextContent('attached text')
    expect(rows[0]).toHaveTextContent('risk 0.42')
    const sourceLink = screen.getByRole('link', { name: 'Open source' })
    expect(sourceLink).toHaveAttribute('href', 'https://example.test/tg-1')
    expect(sourceLink).toHaveAttribute('target', '_blank')
    expect(sourceLink).toHaveAttribute('rel', 'noreferrer noopener')
    expect(rows[1]).toHaveTextContent('later attached item')
    expect(rows[1]).toHaveTextContent('merged')
    expect(screen.getByRole('link', { name: 'View merged incident' })).toHaveAttribute('href', '/incidents/merged-1')
  })

  it('renders no source anchor for a javascript: item url', () => {
    render(
      <MemoryRouter>
        <AttachedTimeline
          attached={[
            attachedItem({
              item: {
                id: 'item-js',
                source: 'telegram',
                platform_item_id: 'tg-js',
                url: 'javascript:alert(1)',
                text: 'malicious url item',
                language: 'en',
                collected_at: '2026-10-05T11:00:00Z',
              },
            }),
          ]}
        />
      </MemoryRouter>,
    )
    expect(screen.queryByRole('link', { name: 'Open source' })).not.toBeInTheDocument()
  })

  it('shows an empty state with no attached items', () => {
    render(
      <MemoryRouter>
        <AttachedTimeline attached={[]} />
      </MemoryRouter>,
    )
    expect(screen.getByText('No items attached yet.')).toBeInTheDocument()
  })
})
