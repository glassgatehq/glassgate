import fs from 'node:fs';
import path from 'node:path';
import { buildApp } from './app.js';

function loadDotEnvIfPresent() {
  if (process.env.NODE_ENV === 'test' || process.env.VITEST) return;
  const candidates = [
    path.resolve(process.cwd(), '.env'),
    path.resolve(process.cwd(), '.env.local'),
    path.resolve(process.cwd(), '../../.env'),
    path.resolve(process.cwd(), '../../.env.local'),
  ];
  for (const file of candidates) {
    if (!fs.existsSync(file)) continue;
    const raw = fs.readFileSync(file, 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eq = trimmed.indexOf('=');
      if (eq <= 0) continue;
      const key = trimmed.slice(0, eq).trim();
      let val = trimmed.slice(eq + 1).trim();
      if (
        (val.startsWith('"') && val.endsWith('"')) ||
        (val.startsWith("'") && val.endsWith("'"))
      ) {
        val = val.slice(1, -1);
      }
      if (key && key.startsWith('GLASSGATE_ROOT_WRAPPING_KEY')) {
        continue;
      }
      if (key && process.env[key] === undefined) {
        process.env[key] = val;
      }
    }
  }
}

loadDotEnvIfPresent();

const { app, pool, config, telemetry } = await buildApp();

const shutdown = async () => {
  await app.close();
  await pool.end();
  process.exit(0);
};

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

await app.listen({ port: config.port, host: config.host });

telemetry.capture('instance_started', {
  sidecar_enabled: Boolean(config.firewallSidecarUrl),
  dev_auth: config.allowDevAuth,
  tls_pinned: config.tlsSpkiPins.length > 0,
});
