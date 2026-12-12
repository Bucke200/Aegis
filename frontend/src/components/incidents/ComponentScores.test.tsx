import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import type { Detection } from '../../api/types'
import { ComponentScores } from './ComponentScores'

function impersonationDetection(discount: number): Detection {
  return {
    id: 'detection-1',
    detector: 'impersonation',
    model_version: 'impersonation-v1',
    input_variant: 'text',
    score: 0.82,
    label: 'impersonation',
    spans: [],
    details: {
      components: { handle: 0.95, display_name: 0.9, metadata: 0.6, avatar: 0.0, bio: 0.75 },
      discount,
      threshold: 0.7,
      prescreen_score: 0.65,
      state: 'scored',
    },
    created_at: '2026-10-05T12:00:00Z',
  }
}

describe('ComponentScores', () => {
  it('renders a bar for each component and notes the discount', () => {
    render(<ComponentScores detections={[impersonationDetection(0.5)]} />)

    expect(screen.getAllByTestId('component-score')).toHaveLength(5)
    expect(screen.getByText('handle')).toBeInTheDocument()
    expect(screen.getByText('display name')).toBeInTheDocument()
    expect(screen.getByText('0.95')).toBeInTheDocument()
    expect(screen.getByText(/discount/i)).toBeInTheDocument()
    expect(screen.getByText(/threshold 0.70/)).toBeInTheDocument()
  })

  it('renders the newest impersonation detection when several exist', () => {
    const older: Detection = {
      ...impersonationDetection(1),
      id: 'detection-old',
      created_at: '2026-10-04T12:00:00Z',
      details: {
        components: { handle: 0.1, display_name: 0.1, metadata: 0.1, avatar: 0.1, bio: 0.1 },
        discount: 1,
      },
    }
    const newer: Detection = {
      ...impersonationDetection(1),
      id: 'detection-new',
      created_at: '2026-10-06T12:00:00Z',
    }
    render(<ComponentScores detections={[newer, older]} />)

    expect(screen.getByText('0.95')).toBeInTheDocument()
    expect(screen.queryByText('0.10')).not.toBeInTheDocument()
  })

  it('omits the discount note at full discount', () => {
    render(<ComponentScores detections={[impersonationDetection(1)]} />)
    expect(screen.queryByText(/discount/i)).not.toBeInTheDocument()
  })

  it('shows an empty state without an impersonation detection', () => {
    render(<ComponentScores detections={[]} />)
    expect(screen.getByText('No impersonation component scores recorded.')).toBeInTheDocument()
  })
})
