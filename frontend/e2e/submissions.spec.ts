import { expect, test } from '@playwright/test'

test.setTimeout(240_000)

test('submits a post with analyst text and opens the resulting incident', async ({ page }) => {
  await page.goto('/login')
  await page.getByLabel('Email').fill('e2e-admin@example.test')
  await page.getByLabel('Password').fill('e2e-admin-password')
  await page.getByRole('button', { name: 'Sign in' }).click()

  await expect(page).toHaveURL(/\/incidents/)
  await page.getByRole('link', { name: 'Submit' }).click()
  await expect(page).toHaveURL(/\/submit$/)

  await page.getByLabel('URL', { exact: true }).fill('https://example.test/e2e-post')
  await page.getByLabel('VIP', { exact: true }).selectOption({ label: 'E2E VIP' })
  await page.getByLabel('Note', { exact: true }).fill('E2E submission note')
  await page
    .getByLabel('Analyst text', { exact: true })
    .fill('I will shoot E2E VIP with a gun and bomb tomorrow at his house')
  await page.getByRole('button', { name: 'Submit' }).click()

  await expect(page.getByTestId('submission-status').first()).toContainText('published', { timeout: 60_000 })

  const incidentLink = page.getByRole('link', { name: 'View incident' }).first()
  await expect(incidentLink).toBeVisible({ timeout: 120_000 })
  await incidentLink.click()

  await expect(page).toHaveURL(/\/incidents\/[0-9a-f-]+/)
  await expect(page.getByRole('heading', { name: 'Evidence' })).toBeVisible({ timeout: 30_000 })
})
