import { test, expect } from '@playwright/test';

test.describe('Glassgate Web Cockpit E2E (One-Pane Control Plane)', () => {
  test('signs in, navigates flat one-pane tabs, creates agent token & memory vault note, and triggers/restores emergency lockdown', async ({ page }) => {
    await page.goto('/');

    // 1. Sign in via dev owner button -> lands directly on unified Overview
    const signInBtn = page.getByTestId('dev-signin-btn');
    await expect(signInBtn).toBeVisible();
    await signInBtn.click();

    await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible();
    await expect(page).toHaveURL(/\/$/);
    await expect(page.getByText('Live Map')).toBeVisible();
    // Live topology displays actual Memory Vaults
    await expect(page.getByText('General Vault')).toBeVisible();

    const collapseBtn = page.getByTestId('topology-collapse-btn');
    await expect(collapseBtn).toHaveAttribute('aria-expanded', 'true');
    await collapseBtn.click();
    await expect(collapseBtn).toHaveAttribute('aria-expanded', 'false');
    await collapseBtn.click();
    await expect(collapseBtn).toHaveAttribute('aria-expanded', 'true');

    const liveSwitch = page.getByRole('switch', { name: 'Toggle live stream' }).first();
    await expect(liveSwitch).toHaveAttribute('aria-checked', 'true');
    await liveSwitch.click();
    await expect(liveSwitch).toHaveAttribute('aria-checked', 'false');
    await liveSwitch.click();
    await expect(liveSwitch).toHaveAttribute('aria-checked', 'true');

    // 2. Navigate to Agents and create an API Token via the Add agent menu
    await page.getByTestId('nav-agents').click();
    await expect(page).toHaveURL(/\/agents$/);
    await expect(page.getByRole('heading', { name: 'Agents', exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Add agent' }).click();
    await page.getByRole('menuitem', { name: /Create API Token/i }).click();
    await page.getByLabel('Name').fill(`Playwright Agent ${Date.now()}`);
    await page.getByRole('button', { name: 'Create Token' }).click();
    await expect(page.getByText('Bearer Token ready (shown once)')).toBeVisible();
    await page.getByRole('button', { name: 'Done' }).click();

    // 3. Navigate to Memory -> verify Memory Vaults, Import existing memory button, and save a confirmed memory
    await page.getByTestId('nav-memory').click();
    await expect(page).toHaveURL(/\/memory$/);
    await expect(page.getByRole('heading', { name: 'Memory', exact: true })).toBeVisible();
    const importMemBtn = page.getByRole('button', { name: 'Import existing memory' });
    await expect(importMemBtn).toBeVisible();
    await importMemBtn.click();
    await expect(page.getByRole('dialog', { name: 'Import existing memory' })).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByRole('dialog', { name: 'Import existing memory' })).toBeHidden();
    await page.getByPlaceholder('Memory title').fill('Playwright Memory Note');
    await page.getByPlaceholder(/Context content/).fill('Deterministic cockpit verification note.');
    await page.getByRole('button', { name: 'Save Confirmed Memory' }).click();
    await expect(page.getByText('Playwright Memory Note').first()).toBeVisible();

    // 4. Navigate to Activity Log (/activity) and toggle Technical details
    await page.getByTestId('nav-activity').click();
    await expect(page).toHaveURL(/\/activity$/);
    await expect(page.getByRole('heading', { name: 'Activity Log' })).toBeVisible();
    await page.getByRole('button', { name: 'Technical details' }).click();
    await expect(page.getByRole('button', { name: 'Hide technical details' })).toBeVisible();

    // 5. Overview -> Emergency Lockdown -> Restore
    await page.getByTestId('nav-overview').click();
    await page.getByTestId('lockdown-btn').click();
    await expect(page.getByTestId('lockdown-banner')).toBeVisible();
    await page.getByTestId('restore-btn').click();
    await expect(page.getByTestId('lockdown-banner')).toBeHidden();

    // 6. Profile dropup menu + persistent dark/light mode across reload
    await page.getByTestId('profile-menu-btn').click();
    await expect(page.getByTestId('nav-profile')).toBeVisible();
    await page.getByTestId('theme-toggle-btn').click();
    await expect(page.locator('html')).toHaveClass(/dark/);
    await page.reload();
    await expect(page.locator('html')).toHaveClass(/dark/);
    await page.getByTestId('profile-menu-btn').click();
    await page.getByTestId('theme-toggle-btn').click();
    await expect(page.locator('html')).not.toHaveClass(/dark/);
  });

  test('manages profiles with memory routing rules, safety ceiling, and non-dismissible modal', async ({ page }) => {
    await page.goto('/');
    await page.getByTestId('dev-signin-btn').click();
    await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible();

    // 1. Navigate to Profiles. Firewall is its own page.
    await page.getByTestId('nav-profiles').click();
    await expect(page).toHaveURL(/\/profiles$/);
    await expect(page.getByRole('heading', { name: 'Profiles' })).toBeVisible();
    await expect(page.getByText('View Only').first()).toBeVisible();

    // Open New profile modal, verify clicking backdrop does NOT dismiss it, set Memory Routing Rule
    const profName = `Work Assistant ${Date.now()}`;
    await page.getByRole('button', { name: 'New profile' }).click();
    await expect(page.getByRole('heading', { name: 'New profile' })).toBeVisible();
    await page.mouse.click(10, 10);
    await expect(page.getByRole('heading', { name: 'New profile' })).toBeVisible();

    await page.getByLabel('Profile name').fill(profName);
    await page.getByRole('switch', { name: 'Let agents ask for access' }).click();
    await page.getByRole('tab', { name: 'No memory' }).click();
    await page.getByRole('button', { name: 'Create profile' }).click();
    await expect(page.getByText(profName, { exact: true })).toBeVisible();
    await expect(page.getByText('Memory: Off (Stateless)').first()).toBeVisible();
    await expect(page.getByText('No access requests').first()).toBeVisible();

    // Edit profile -> assign & unassign an active agent, verifying live count and persistence
    await page.getByRole('button', { name: `Edit ${profName}` }).click();
    await expect(page.getByRole('heading', { name: 'Edit profile' })).toBeVisible();
    await expect(page.getByText('AI agents using this profile (0)')).toBeVisible();
    await page.getByRole('switch', { name: 'Assign to Claude Desktop', exact: true }).click();
    await expect(page.getByText('AI agents using this profile (1)')).toBeVisible();
    await expect(page.getByText('Changes apply immediately to 1 assigned AI agent.')).toBeVisible();
    await page.getByRole('button', { name: 'Save profile' }).click();
    await expect(page.getByRole('heading', { name: 'Edit profile' })).toBeHidden();

    // Re-open Edit profile -> verify assignment persisted and unassign updates banner & count
    await page.getByRole('button', { name: `Edit ${profName}` }).click();
    await expect(page.getByText('AI agents using this profile (1)')).toBeVisible();
    await page.getByRole('switch', { name: 'Assign to Claude Desktop', exact: true }).click();
    await expect(page.getByText('AI agents using this profile (0)')).toBeVisible();
    await expect(page.getByText(/Saving will unassign 1 AI agent/)).toBeVisible();
    await page.getByRole('button', { name: 'Save profile' }).click();
    await expect(page.getByRole('heading', { name: 'Edit profile' })).toBeHidden();

    // Delete with ConfirmDialog
    await page.getByRole('button', { name: `Delete ${profName}` }).click();
    await expect(page.getByRole('dialog')).toBeVisible();
    await page.getByRole('button', { name: 'Delete profile' }).click();
    await expect(page.getByText(profName, { exact: true })).toBeHidden();

    // Open Backup & Restore from Profiles -> Export / Import
    await page.getByRole('button', { name: 'Export / Import' }).click();
    await expect(page).toHaveURL(/\/settings$/);
    await expect(page.getByTestId('backup-settings-panel')).toBeVisible();

    const downloadPromise = page.waitForEvent('download');
    await page.getByTestId('export-backup-btn').click();
    const download = await downloadPromise;
    const downloadPath = await download.path();
    const fs = await import('node:fs');
    const exportedJson = fs.readFileSync(downloadPath!, 'utf8');
    expect(exportedJson).toContain('"format": "glassgate.backup.v1"');
    expect(exportedJson).toContain('"secretsIncluded": false');

    await page.getByLabel('Backup JSON payload').fill(exportedJson);
    await page.getByTestId('preview-import-btn').click();
    await expect(page.getByTestId('import-preview-summary')).toBeVisible();
    await expect(page.getByText('Dry-run preview')).toBeVisible();
    await expect(page.getByText('Checksum: valid')).toBeVisible();
  });

  test('shows localhost switch notice on 127.0.0.1 and completes passkey signup & login on localhost', async ({ page, context }) => {
    await page.goto('/');
    await expect(page.getByText('Passkeys require localhost')).toBeVisible();
    await page.getByRole('tab', { name: 'Create account' }).click();
    await expect(page.getByRole('heading', { name: 'Create your account' })).toBeVisible();
    await expect(page.getByText('Protected by Touch ID, Face ID, or hardware security key')).toBeHidden();
    await expect(page.getByText('Create your workspace')).toBeHidden();
    await expect(page.getByLabel(/Workspace name/i)).toBeHidden();

    // Switch to localhost origin for WebAuthn passkey support
    const currentUrl = new URL(page.url());
    currentUrl.hostname = 'localhost';
    await page.goto(currentUrl.toString());

    const cdp = await context.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2',
        transport: 'internal',
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
      },
    });

    await page.getByRole('tab', { name: 'Create account' }).click();
    const uniqueEmail = `e2e-passkey-${Date.now()}@example.com`;
    await page.getByLabel('Full name').fill('Jordan Blake');
    await page.getByLabel('Email').fill(uniqueEmail);
    await page.getByRole('button', { name: 'Create account with Passkey' }).click();

    await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible();
    // Pure single-plane UI with NO workspace switcher
    await expect(page.locator('#ws-select')).toHaveCount(0);
    await expect(page.getByText('General Vault')).toBeVisible();

    // Sign out via bottom profile dropup and sign back in with the registered passkey
    await page.getByTestId('profile-menu-btn').click();
    await page.getByTestId('sign-out-btn').click();
    await expect(page.getByRole('heading', { name: 'Welcome back' })).toBeVisible();
    await page.getByLabel(/Email/).fill(uniqueEmail);
    await page.getByRole('button', { name: 'Sign in with Passkey' }).click();
    await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible();
  });

  test('shows branded loading screen instead of flashing auth page when refreshing signed-in session', async ({ page, context }) => {
    const base = new URL(process.env.PLAYWRIGHT_BASE_URL ?? 'http://127.0.0.1:3100');
    base.hostname = 'localhost';
    await page.goto(base.toString());

    const cdp = await context.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2',
        transport: 'internal',
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
      },
    });

    await page.getByRole('tab', { name: 'Create account' }).click();
    const uniqueEmail = `e2e-reload-${Date.now()}@example.com`;
    await page.getByLabel('Full name').fill('Reload Tester');
    await page.getByLabel('Email').fill(uniqueEmail);
    await page.getByRole('button', { name: 'Create account with Passkey' }).click();

    await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible();

    let sawAuthFlash = false;
    await page.route('**/v1/auth/me', async (route) => {
      await new Promise((r) => setTimeout(r, 350));
      await route.continue();
    });

    const monitor = (async () => {
      for (let i = 0; i < 14; i++) {
        const loginVisible = await page.getByRole('heading', { name: 'Welcome back' }).isVisible().catch(() => false);
        if (loginVisible) {
          sawAuthFlash = true;
        }
        await page.waitForTimeout(30);
      }
    })();

    await page.reload();
    await expect(page.getByTestId('auth-loading')).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Welcome back' })).toBeHidden();
    await monitor;

    expect(sawAuthFlash).toBe(false);
    await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible();
    await page.unroute('**/v1/auth/me');
  });

  test('hides Create account on auth page when signup is disabled while keeping invite redemption working', async ({ page, request }) => {
    await page.goto('/');

    // Sign in via dev owner button to manage instance settings & create an invite
    await page.getByTestId('dev-signin-btn').click();
    await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible();

    const apiBase = process.env.PLAYWRIGHT_API_URL ?? 'http://127.0.0.1:4000';
    let inviteToken = '';

    try {
      // Disable public signups (empty allowlist)
      await page.evaluate(async (base) => {
        const res = await fetch(`${base}/v1/instance/settings`, {
          method: 'PATCH',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json', 'X-Glassgate-CSRF': '1', 'X-Glassgate-Client': 'web' },
          body: JSON.stringify({ allowPublicSignup: false, allowedSignupEmails: [] }),
        });
        if (!res.ok) throw new Error(`Failed to lock signup: ${res.status}`);
      }, apiBase);

      // Create an invite link while public signup is disabled
      inviteToken = await page.evaluate(async (base) => {
        const wsRes = await fetch(`${base}/v1/workspaces`, {
          credentials: 'include',
          headers: { 'X-Glassgate-Client': 'web' },
        });
        const wsJson = (await wsRes.json()) as { workspaces: Array<{ id: string }> };
        const wsId = wsJson.workspaces[0]!.id;
        const invRes = await fetch(`${base}/v1/workspaces/${wsId}/invites`, {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json', 'X-Glassgate-CSRF': '1', 'X-Glassgate-Client': 'web' },
          body: JSON.stringify({
            email: `invite-locked-${Date.now()}@example.com`,
            label: 'Locked Signup Invitee',
            role: 'approver',
          }),
        });
        if (!invRes.ok) throw new Error(`Failed to create invite: ${invRes.status}`);
        const invJson = (await invRes.json()) as { inviteToken: string };
        return invJson.inviteToken;
      }, apiBase);

      // Sign out and confirm Create account never flashes or renders on auth page
      await page.getByTestId('profile-menu-btn').click();
      await page.getByTestId('sign-out-btn').click();
      await expect(page.getByRole('heading', { name: 'Welcome back' })).toBeVisible();
      await expect(page.getByRole('tab', { name: 'Create account' })).toHaveCount(0);
      await expect(page.getByRole('button', { name: 'Create account with Passkey' })).toHaveCount(0);

      // Reload the auth page and monitor for any Create account flash
      let sawCreateAccountFlash = false;
      const monitor = (async () => {
        for (let i = 0; i < 12; i++) {
          const visible = await page.getByRole('tab', { name: 'Create account' }).isVisible().catch(() => false);
          if (visible) sawCreateAccountFlash = true;
          await page.waitForTimeout(25);
        }
      })();
      await page.reload();
      await expect(page.getByRole('heading', { name: 'Welcome back' })).toBeVisible();
      await monitor;
      expect(sawCreateAccountFlash).toBe(false);
      await expect(page.getByRole('tab', { name: 'Create account' })).toHaveCount(0);

      // Invite redeem page still works while signup is disabled
      await page.goto(`/invite?token=${encodeURIComponent(inviteToken)}`);
      await expect(page.getByRole('heading', { name: 'Join Glassgate' })).toBeVisible();
      await expect(page.getByRole('button', { name: 'Create Passkey & Join' })).toBeVisible();
    } finally {
      // Restore public signup for any subsequent tests via direct API call
      const devLogin = await request.post(`${apiBase}/v1/auth/dev-session`, {
        data: { email: 'founder@glassgate.local' },
      });
      if (devLogin.ok()) {
        const { token } = (await devLogin.json()) as { token: string };
        await request.patch(`${apiBase}/v1/instance/settings`, {
          headers: { Authorization: `Bearer ${token}` },
          data: { allowPublicSignup: true, allowedSignupEmails: [] },
        });
      }
    }
  });

  test('renders Google Sign-In / Sign-Up controls when enabled and maps callback error codes safely', async ({ page }) => {
    await page.route('**/v1/auth/public-config', async (route) => {
      const resp = await route.fetch();
      const json = (await resp.json()) as Record<string, unknown>;
      await route.fulfill({
        status: resp.status(),
        contentType: 'application/json',
        body: JSON.stringify({ ...json, googleAuthEnabled: true }),
      });
    });

    await page.goto('/?googleAuthError=signup_disabled');
    await expect(page.getByRole('heading', { name: 'Welcome back' })).toBeVisible();
    await expect(
      page.getByRole('alert').filter({ hasText: 'New account signups are disabled on this Glassgate instance.' }),
    ).toBeVisible();
    await expect(page).not.toHaveURL(/googleAuthError=/);

    await expect(page.getByTestId('google-signin-btn')).toBeVisible();
    await page.getByRole('tab', { name: 'Create account' }).click();
    await expect(page.getByTestId('google-signup-btn')).toBeVisible();
  });

  test('renders Quick Start onboarding dock, modal, pill, and Prompt to Onboard for connecting any agent', async ({ page, context }) => {
    const base = new URL(process.env.PLAYWRIGHT_BASE_URL ?? 'http://127.0.0.1:3100');
    base.hostname = 'localhost';
    await page.goto(base.toString());

    const cdp = await context.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2',
        transport: 'internal',
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
      },
    });

    // Fresh signup -> 0/3 quick wins -> bottom-right Quick Start dock auto-opens on Step 1
    await page.getByRole('tab', { name: 'Create account' }).click();
    await page.getByLabel('Full name').fill('Onboarding Tester');
    await page.getByLabel('Email').fill(`e2e-onboard-${Date.now()}@example.com`);
    await page.getByRole('button', { name: 'Create account with Passkey' }).click();

    await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible();
    const dock = page.getByTestId('onboarding-dock');
    await expect(dock).toBeVisible();
    await expect(dock.getByText('0 of 3 complete')).toBeVisible();
    await expect(dock.getByTestId('onboarding-copy-agent-prompt')).toBeVisible();
    await expect(dock.getByTestId('onboarding-github-star')).toHaveAttribute(
      'href',
      'https://github.com/glassgatehq/glassgate',
    );

    // Switch agent tile inside Step 1 -> select Muse (Meta) and preview prompt
    await dock.getByRole('radio', { name: 'Muse (Meta)' }).click();
    await expect(dock.getByTestId('onboarding-copy-agent-prompt')).toContainText('Muse (Meta)');
    await dock.getByRole('button', { name: 'Preview prompt' }).click();
    await expect(dock.getByText(/so Muse can use my connected apps/)).toBeVisible();

    // Open full Connect an Agent modal -> verify Prompt to Onboard tab works for any agent (incl. Grok (Cursor) & Muse)
    await dock.getByTestId('onboarding-open-agent-setup').click();
    await expect(page.getByTestId('onboarding-pill')).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Connect an Agent' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Grok (Cursor)' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Muse (Meta)' })).toBeVisible();
    await page.getByTestId('agent-onboard-prompt-tab').click();
    await expect(page.getByTestId('agent-onboard-prompt-panel')).toBeVisible();
    await expect(page.getByTestId('agent-onboard-prompt-panel')).toContainText('glassgate_context({ includeCoreMemory: true })');
    await page.getByRole('button', { name: 'Done' }).click();

    // Reopen dock from floating pill, expand to centered modal, and dock back to bottom
    await page.getByTestId('onboarding-pill').click();
    await expect(page.getByTestId('onboarding-dock')).toBeVisible();
    await page.getByTestId('onboarding-expand-modal').click();
    await expect(page.getByRole('button', { name: 'Dock to bottom' })).toBeVisible();
    await page.getByRole('button', { name: 'Dock to bottom' }).click();
    await expect(page.getByTestId('onboarding-dock')).toBeVisible();

    // Step 2: Connect first tool -> clicking Gmail jumps to Connected Apps & opens its connect modal
    await page.getByTestId('onboarding-step-tool').getByRole('button', { name: /Connect your first tool/ }).click();
    await page.getByTestId('onboarding-tool-gmail').click();
    await expect(page).toHaveURL(/\/connections$/);
    await expect(page.getByRole('dialog')).toBeVisible();
    await page.keyboard.press('Escape');

    // Step 3: Profile & memory -> Create opens New profile modal on Profiles
    await page.getByTestId('onboarding-pill').click();
    await page.getByTestId('onboarding-step-profile_memory').getByRole('button', { name: /Create a profile/ }).click();
    await page.getByTestId('onboarding-create-profile-btn').click();
    await expect(page).toHaveURL(/\/profiles$/);
    await expect(page.getByRole('heading', { name: 'New profile' })).toBeVisible();
    await page.keyboard.press('Escape');

    // Step 3: Paste & extract jumps to Memory & opens Paste and extract sheet
    await page.getByTestId('onboarding-pill').click();
    await page.getByTestId('onboarding-open-paste-extract').click();
    await expect(page).toHaveURL(/\/memory$/);
    await expect(page.getByRole('dialog', { name: 'Paste and extract' })).toBeVisible();
    await page.keyboard.press('Escape');
  });
});
