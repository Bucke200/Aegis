import { expect, test } from '@playwright/test'

test('shows the seeded alert and acknowledges it', async ({ page }) => {
  await page.goto('/login')
  await page.getByLabel('Email').fill('e2e-admin@example.test')
  await page.getByLabel('Password').fill('e2e-admin-password')
  await page.getByRole('button', { name: 'Sign in' }).click()

  await expect(page).toHaveURL(/\/incidents/)
  await page.getByRole('link', { name: 'Alerts' }).click()
  await expect(page).toHaveURL(/\/alerts$/)

  const card = page.getByTestId('alert-card').filter({ hasText: 'E2E VIP' }).first()
  await expect(card).toBeVisible({ timeout: 15_000 })
  await expect(card).toContainText('high')
  await expect(card).toContainText('Unacknowledged')

  await card.getByRole('button', { name: 'Acknowledge' }).click()

  await expect(card).not.toContainText('Unacknowledged', { timeout: 15_000 })
  await expect(card.getByRole('button', { name: 'Acknowledge' })).toHaveCount(0)
})
