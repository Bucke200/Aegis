import { expect, test } from '@playwright/test'

test('opens the seeded account incident from the feed to the merged item', async ({ page }) => {
  await page.goto('/login')
  await page.getByLabel('Email').fill('e2e-admin@example.test')
  await page.getByLabel('Password').fill('e2e-admin-password')
  await page.getByRole('button', { name: 'Sign in' }).click()

  await expect(page).toHaveURL(/\/incidents/)
  const card = page.getByTestId('incident-card').filter({ hasText: 'e2e_fake_vip' }).first()
  await expect(card).toBeVisible({ timeout: 15_000 })
  await expect(card).toContainText('account incident')

  await card.click()
  await expect(page).toHaveURL(/\/incidents\/[^/]+$/)
  await expect(page.getByText('Suspect profile')).toBeVisible()
  await expect(page.getByText(/@e2e_fake_vip/).first()).toBeVisible()
  await expect(page.getByText('Official profiles')).toBeVisible()
  await expect(page.getByText(/@e2e_vip_official/).first()).toBeVisible({ timeout: 15_000 })

  await expect(page.getByText('Impersonation components')).toBeVisible()
  await expect(page.getByTestId('component-score').first()).toBeVisible()
  await expect(page.getByText('handle')).toBeVisible()

  await expect(page.getByText('Attached items')).toBeVisible()
  await expect(page.getByText('E2E impersonator post asking for payment details')).toBeVisible()
  await expect(page.getByText('risk 0.66')).toBeVisible()

  await page.getByRole('link', { name: 'View merged incident' }).click()
  await expect(page.getByTestId('merged-banner')).toBeVisible()
  await expect(page.getByTestId('merged-banner')).toContainText(/merged into an account incident/i)
  await expect(page.getByRole('link', { name: 'View account incident' }).first()).toBeVisible()
})
