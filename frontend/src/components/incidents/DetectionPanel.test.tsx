import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'

import type { Detection } from '../../api/types'
import { DetectionPanel, HighlightedText } from './DetectionPanel'

describe('HighlightedText', () => {
  it('marks offset spans and merges overlaps', () => {
    render(
      <HighlightedText
        text="I will shoot him tomorrow"
        spans={[
          { start: 7, end: 12, category: 'threat_verbs' },
          { start: 10, end: 12, category: 'weapons' },
          { start: 17, end: 25, category: 'specificity' },
        ]}
      />,
    )
    const marks = screen.getAllByTestId('span-highlight')
    expect(marks.map((mark) => mark.textContent)).toEqual(['shoot', 'tomorrow'])
  })

  it('ignores out-of-range offsets', () => {
    render(<HighlightedText text="short" spans={[{ start: 100, end: 120 }]} />)
    expect(screen.queryByTestId('span-highlight')).not.toBeInTheDocument()
    expect(screen.getByText('short')).toBeInTheDocument()
  })
})

describe('DetectionPanel', () => {
  const detection: Detection = {
    id: 'd1',
    detector: 'text_intent_llm',
    model_version: 'gpt:1',
    input_variant: 'text',
    score: 0.91,
    label: 'violent_threat',
    spans: [
      { start: 7, end: 12, category: 'threat_verbs' },
      { text: 'anonymous fragment' },
    ],
    details: { rationale: 'Explicit threat.', specificity: { time: 'tomorrow' } },
    created_at: '2026-10-05T12:00:00Z',
  }

  it('renders score, rationale, specificity, fragments, and highlights', () => {
    render(<DetectionPanel detections={[detection]} itemText="I will shoot him tomorrow" />)
    expect(screen.getByText('text_intent_llm')).toBeInTheDocument()
    expect(screen.getByText('91%')).toBeInTheDocument()
    expect(screen.getByText('Explicit threat.')).toBeInTheDocument()
    expect(screen.getByText('anonymous fragment')).toBeInTheDocument()
    expect(screen.getByTestId('span-highlight')).toHaveTextContent('shoot')
  })

  const masked = `+9${'X'.repeat(9)}10`

  function leakDetection(revealable?: boolean[]): Detection {
    return {
      ...detection,
      id: 'd-leak',
      detector: 'leak_pattern',
      label: 'mobile',
      spans: [],
      details: { findings: [{ type: 'mobile', masked, count: 1 }] },
      revealable,
    }
  }

  it('shows no Reveal button unless the server marks the detection revealable', () => {
    const onReveal = vi.fn()
    for (const revealable of [[false], undefined] as const) {
      const { unmount } = render(
        <DetectionPanel detections={[leakDetection(revealable ? [...revealable] : undefined)]} itemText={null} incidentId="inc-1" onReveal={onReveal} />,
      )
      expect(screen.getByText(masked)).toBeInTheDocument()
      expect(screen.queryByRole('button', { name: 'Reveal' })).not.toBeInTheDocument()
      unmount()
    }
    expect(onReveal).not.toHaveBeenCalled()
  })

  it('shows Reveal only for revealable entries', () => {
    const maskedB = `+9${'X'.repeat(9)}11`
    const twoEntry: Detection = {
      ...leakDetection([true, false]),
      details: {
        findings: [
          { type: 'mobile', masked, count: 1 },
          { type: 'mobile', masked: maskedB, count: 1 },
        ],
      },
    }
    render(<DetectionPanel detections={[twoEntry]} itemText={null} incidentId="inc-1" onReveal={vi.fn()} />)
    expect(screen.getByText(masked)).toBeInTheDocument()
    expect(screen.getByText(maskedB)).toBeInTheDocument()
    expect(screen.getAllByRole('button', { name: 'Reveal' })).toHaveLength(1)
  })

  it('reveals in place and hides back to masked', async () => {
    const user = userEvent.setup()
    const onReveal = vi.fn().mockResolvedValue({ value: '+919876543210', masked, category: 'mobile' })
    render(
      <DetectionPanel detections={[leakDetection([true])]} itemText={null} incidentId="inc-1" onReveal={onReveal} />,
    )

    expect(screen.getByText(masked)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Reveal' }))

    expect(onReveal).toHaveBeenCalledWith('inc-1', 'd-leak', 0)
    expect(await screen.findByText('+919876543210')).toBeInTheDocument()
    expect(screen.queryByText(masked)).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Hide' }))

    expect(screen.getByText(masked)).toBeInTheDocument()
    expect(screen.queryByText('+919876543210')).not.toBeInTheDocument()
  })

  it('clears revealed values when the incident or detections change', async () => {
    const user = userEvent.setup()
    const onReveal = vi.fn().mockResolvedValue({ value: '+919876543210', masked, category: 'mobile' })
    const { rerender } = render(
      <DetectionPanel detections={[leakDetection([true])]} itemText={null} incidentId="inc-1" onReveal={onReveal} />,
    )

    await user.click(screen.getByRole('button', { name: 'Reveal' }))
    expect(await screen.findByText('+919876543210')).toBeInTheDocument()

    rerender(
      <DetectionPanel detections={[leakDetection([true])]} itemText={null} incidentId="inc-2" onReveal={onReveal} />,
    )
    expect(screen.queryByText('+919876543210')).not.toBeInTheDocument()
    expect(screen.getByText(masked)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Reveal' })).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Reveal' }))
    expect(await screen.findByText('+919876543210')).toBeInTheDocument()

    const maskedB = `+9${'X'.repeat(9)}11`
    const changed: Detection = {
      ...leakDetection([true]),
      details: {
        findings: [
          { type: 'mobile', masked, count: 1 },
          { type: 'mobile', masked: maskedB, count: 1 },
        ],
      },
      revealable: [true, true],
    }
    rerender(<DetectionPanel detections={[changed]} itemText={null} incidentId="inc-2" onReveal={onReveal} />)
    expect(screen.queryByText('+919876543210')).not.toBeInTheDocument()
    expect(screen.getByText(masked)).toBeInTheDocument()
    expect(screen.getAllByRole('button', { name: 'Reveal' })).toHaveLength(2)
  })
})
