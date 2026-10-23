const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const http = require('http');
const { chromium } = require('playwright');

const PORT = 3000;
const BASE_URL = `http://localhost:${PORT}`;
const PHASE7_DIR = path.join(__dirname, '..', 'docs', 'screenshots', 'phase-7');

async function waitForServer(url, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      await new Promise((resolve, reject) => {
        const req = http.get(url, (res) => {
          if (res.statusCode === 200 || res.statusCode === 404 || res.statusCode === 304) resolve();
          else reject(new Error(`Status ${res.statusCode}`));
        });
        req.on('error', reject);
      });
      return true;
    } catch {
      await new Promise((r) => setTimeout(r, 200));
    }
  }
  throw new Error(`Server failed to start on ${url} within ${timeoutMs}ms`);
}

async function getPlaywrightBrowser() {
  const channels = ['chrome', 'msedge', undefined];
  for (const channel of channels) {
    try {
      const launchOptions = {
        headless: true,
        args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-gpu']
      };
      if (channel) launchOptions.channel = channel;
      const browser = await chromium.launch(launchOptions);
      console.log(`[Playwright] Launched browser (channel: ${channel || 'default-chromium'})`);
      return browser;
    } catch (err) {
      console.log(`[Playwright] Channel ${channel} launch failed: ${err.message}`);
    }
  }
  throw new Error('Unable to launch Playwright Chromium browser');
}

const SCREENS = [
  {
    name: '01-signin.png',
    alias: 'signin.png',
    url: `${BASE_URL}/?view=signin`,
    title: 'Sign In Screen'
  },
  {
    name: '02-register.png',
    alias: 'register.png',
    url: `${BASE_URL}/?view=register`,
    title: 'Registration with Password Criteria'
  },
  {
    name: '03-mfa-verify.png',
    alias: 'mfa-verify.png',
    url: `${BASE_URL}/?view=mfa-verify`,
    title: 'Two-Factor Authentication Six-Box Verification'
  },
  {
    name: '04-mfa-setup.png',
    alias: 'mfa-setup.png',
    url: `${BASE_URL}/?view=mfa-setup`,
    title: 'TOTP Setup with QR Code & Emergency Recovery Codes'
  },
  {
    name: '05-dashboard-overview.png',
    alias: 'dashboard-overview.png',
    url: `${BASE_URL}/?view=dashboard`,
    title: 'Security Dashboard Overview & Key Envelope Hierarchy'
  },
  {
    name: '06-vault-secrets.png',
    alias: 'vault-secrets.png',
    url: `${BASE_URL}/?view=vault`,
    title: 'Secrets & Credentials Manager'
  },
  {
    name: '07-vault-reveal.png',
    alias: 'vault-reveal.png',
    url: `${BASE_URL}/?view=vault-reveal`,
    title: 'Secret Plaintext Reveal with Auto-Mask Countdown'
  },
  {
    name: '08-vault-versions.png',
    alias: 'vault-versions.png',
    url: `${BASE_URL}/?view=vault-versions`,
    title: 'Secret Version History & Wrapped DEK Metadata'
  },
  {
    name: '09-vault-sharing.png',
    alias: 'vault-sharing.png',
    url: `${BASE_URL}/?view=vault-share`,
    title: 'Collaborator Sharing & RBAC Permissions'
  },
  {
    name: '10-files-vault.png',
    alias: 'files-vault.png',
    url: `${BASE_URL}/?view=files`,
    title: 'Encrypted Files Manager & MinIO Object Store'
  },
  {
    name: '11-files-encrypting.png',
    alias: 'files-encrypting.png',
    url: `${BASE_URL}/?view=files-encrypting`,
    title: 'Streaming AES-256-GCM Upload in Progress'
  },
  {
    name: '12-files-verified.png',
    alias: 'files-verified.png',
    url: `${BASE_URL}/?view=files-verified`,
    title: 'Authenticated SHA-256 Checksum Verification'
  },
  {
    name: '13-sessions.png',
    alias: 'sessions.png',
    url: `${BASE_URL}/?view=sessions`,
    title: 'Active Sessions & Device Fingerprints'
  },
  {
    name: '14-audit-trail.png',
    alias: 'audit-trail.png',
    url: `${BASE_URL}/?view=audit`,
    title: 'Cryptographic Hash-Chained Audit Ledger'
  },
  {
    name: '15-admin-panel.png',
    alias: 'admin-panel.png',
    url: `${BASE_URL}/?view=admin`,
    title: 'Admin Control Center & Role Assignment'
  }
];

async function captureScreens() {
  if (!fs.existsSync(PHASE7_DIR)) {
    fs.mkdirSync(PHASE7_DIR, { recursive: true });
  }

  console.log(`[Server] Starting SecureVault server on port ${PORT}...`);
  const serverProcess = spawn('node', ['src/index.js'], {
    cwd: path.join(__dirname, '..'),
    env: { ...process.env, PORT: String(PORT), NODE_ENV: 'development' },
    stdio: 'inherit'
  });

  let browser = null;

  try {
    await waitForServer(BASE_URL);
    console.log('[Server] SecureVault is listening. Launching Playwright...');

    browser = await getPlaywrightBrowser();
    const context = await browser.newContext({
      viewport: { width: 1280, height: 1100 },
      deviceScaleFactor: 2
    });

    const page = await context.newPage();

    for (const screen of SCREENS) {
      console.log(`[Capture] Navigating to ${screen.title} -> ${screen.url}`);
      await page.goto(screen.url, { waitUntil: 'networkidle' });

      // Wait for fonts and transitions to settle
      await page.evaluate(async () => {
        if (document.fonts) await document.fonts.ready;
      });
      await page.waitForTimeout(400);

      const outputPath = path.join(PHASE7_DIR, screen.name);
      await page.screenshot({ path: outputPath, fullPage: true });
      console.log(`[Captured] Saved: ${outputPath}`);

      // Also save alias if present (e.g. dashboard.png alongside 05-dashboard-overview.png)
      if (screen.alias && screen.alias !== screen.name) {
        const aliasPath = path.join(PHASE7_DIR, screen.alias);
        fs.copyFileSync(outputPath, aliasPath);
      }
    }

    console.log(`\n✅ All ${SCREENS.length} Playwright screenshots captured successfully in ${PHASE7_DIR}!`);
  } finally {
    if (browser) {
      await browser.close().catch(() => {});
    }
    serverProcess.kill('SIGTERM');
  }
}

captureScreens().catch((err) => {
  console.error('[Error] Screenshot generation failed:', err);
  process.exit(1);
});
