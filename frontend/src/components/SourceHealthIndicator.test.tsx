import { QueryClient, QueryClientProvider, useQuery } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, useNavigate } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { fetchSourceHealth } from '../api/sources'
import type { Source, SourceHealth, SourceHealthStatus } from '../api/types'
import { SourceHealthIndicator } from './SourceHealthIndicator'

vi.mock('../api/sources', () => ({
  fetchSourceHealth: vi.fn(),
}))

vi.mock('@tanstack/react-query', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@tanstack/react-query')>()
  return {
    ...actual,
    useQuery: vi.fn((options: Parameters<typeof actual.useQuery>[0]) => actual.useQuery(options)),
  }
})

function row(source: Source, status: SourceHealthStatus, overrides: Partial<SourceHealth> = {}): SourceHealth {
  return {
    source,
    status,
    last_item_at: '2026-10-05T11:00:00Z',
    last_error: null,
    consecutive_failures: 0,
    checked_at: '2026-10-05T12:00:00Z',
    ...overrides,
  }
}

function NavigateButton() {
  const navigate = useNavigate()
  return (
    <button type="button" onClick={() => navigate('/alerts')}>
      Go to alerts
    </button>
  )
}

function renderIndicator() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={['/incidents']}>
        <SourceHealthIndicator />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

function renderIndicatorWithNav() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={['/incidents']}>
        <SourceHealthIndicator />
        <NavigateButton />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('SourceHealthIndicator', () => {
  beforeEach(() => {
    vi.mocked(useQuery).mockClear()
    vi.mocked(fetchSourceHealth).mockReset()
  })

  it('polls every 60 seconds', async () => {
    vi.mocked(fetchSourceHealth).mockResolvedValue([row('telegram', 'healthy')])
    renderIndicator()

    await waitFor(() => expect(fetchSourceHealth).toHaveBeenCalled())
    expect(vi.mocked(useQuery)).toHaveBeenCalledWith(
      expect.objectContaining({ queryKey: ['source-health'], refetchInterval: 60_000 }),
    )
  })

  it('shows a degraded badge and opens per-source details', async () => {
    const user = userEvent.setup()
    vi.mocked(fetchSourceHealth).mockResolvedValue([
      row('telegram', 'degraded', { last_error: 'rate limited', consecutive_failures: 2 }),
      row('github', 'healthy'),
    ])
    renderIndicator()

    const badge = await screen.findByRole('button', { name: /Source health: Degraded/ })
    await user.click(badge)

    expect(await screen.findByText('telegram')).toBeInTheDocument()
    expect(screen.getByText('rate limited')).toBeInTheDocument()
    expect(screen.getAllByText(/last item/)).toHaveLength(2)
    expect(screen.getAllByText(/checked/)).toHaveLength(2)
  })

  it('closes the popover on an outside mousedown', async () => {
    const user = userEvent.setup()
    vi.mocked(fetchSourceHealth).mockResolvedValue([row('telegram', 'degraded')])
    renderIndicator()

    await user.click(await screen.findByRole('button', { name: /Source health: Degraded/ }))
    expect(await screen.findByText('telegram')).toBeInTheDocument()

    fireEvent.mouseDown(document.body)
    expect(screen.queryByText('telegram')).not.toBeInTheDocument()
  })

  it('closes the popover on Escape', async () => {
    const user = userEvent.setup()
    vi.mocked(fetchSourceHealth).mockResolvedValue([row('telegram', 'degraded')])
    renderIndicator()

    await user.click(await screen.findByRole('button', { name: /Source health: Degraded/ }))
    expect(await screen.findByText('telegram')).toBeInTheDocument()

    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByText('telegram')).not.toBeInTheDocument()
  })

  it('closes the popover on route change', async () => {
    const user = userEvent.setup()
    vi.mocked(fetchSourceHealth).mockResolvedValue([row('telegram', 'degraded')])
    renderIndicatorWithNav()

    await user.click(await screen.findByRole('button', { name: /Source health: Degraded/ }))
    expect(await screen.findByText('telegram')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Go to alerts' }))
    await waitFor(() => expect(screen.queryByText('telegram')).not.toBeInTheDocument())
  })

  it('shows an auth failed badge', async () => {
    vi.mocked(fetchSourceHealth).mockResolvedValue([row('x', 'auth_failed', { last_error: 'token expired' })])
    renderIndicator()

    expect(await screen.findByRole('button', { name: /Auth failed/ })).toBeInTheDocument()
  })

  it('shows a stale badge', async () => {
    vi.mocked(fetchSourceHealth).mockResolvedValue([row('youtube', 'stale')])
    renderIndicator()

    expect(await screen.findByRole('button', { name: /Stale/ })).toBeInTheDocument()
  })

  it('shows the worst bad status when several sources are bad', async () => {
    vi.mocked(fetchSourceHealth).mockResolvedValue([
      row('telegram', 'degraded'),
      row('x', 'auth_failed', { last_error: 'token expired' }),
      row('github', 'stale'),
    ])
    renderIndicator()

    expect(await screen.findByRole('button', { name: /Source health: Auth failed/ })).toBeInTheDocument()
  })

  it('renders nothing when every source is healthy', async () => {
    vi.mocked(fetchSourceHealth).mockResolvedValue([row('telegram', 'healthy'), row('github', 'healthy')])
    const { container } = renderIndicator()

    await waitFor(() => expect(fetchSourceHealth).toHaveBeenCalled())
    expect(container).toBeEmptyDOMElement()
  })

  it('renders nothing when there are no source rows', async () => {
    vi.mocked(fetchSourceHealth).mockResolvedValue([])
    const { container } = renderIndicator()

    await waitFor(() => expect(fetchSourceHealth).toHaveBeenCalled())
    expect(container).toBeEmptyDOMElement()
  })

  it('shows a grey unavailable dot on error instead of an alarming badge', async () => {
    vi.mocked(fetchSourceHealth).mockRejectedValue(new Error('boom'))
    renderIndicator()

    const error = await screen.findByTestId('source-health-error')
    expect(error).toHaveTextContent('source status unavailable')
    expect(error.querySelector('.bg-slate-300')).not.toBeNull()
    expect(screen.queryByRole('button', { name: /Source health:/ })).not.toBeInTheDocument()
  })
})
