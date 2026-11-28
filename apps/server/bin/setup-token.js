#!/usr/bin/env node
// Print the one-time setup token (DEPLOYMENT_TOKEN), wherever it comes from: the environment,
// a .env file, or the generated <DATA_DIR>/secrets.env. Same resolution as the server itself.
//   Docker: docker compose exec vaulturi node apps/server/bin/setup-token.js
//   Local:  npm run setup-token
// It writes to stdout on explicit request only; the server never logs the token.
import { loadConfig } from '../libs/config.js';

try {
  const cfg = loadConfig();
  if (!cfg.secretsFile && !process.env.DEPLOYMENT_TOKEN) {
    console.error('No DEPLOYMENT_TOKEN is configured (development uses a temporary one). Run "npm run gen:secrets -- --write".');
    process.exit(1);
  }
  const source = cfg.secretsFile && !process.env.DEPLOYMENT_TOKEN ? cfg.secretsFile : cfg.envFile ? `environment / ${cfg.envFile}` : 'environment';
  console.error(`DEPLOYMENT_TOKEN (from ${source}):`);
  console.log(cfg.deploymentToken);
} catch (err) {
  console.error(err.message);
  process.exit(1);
}
