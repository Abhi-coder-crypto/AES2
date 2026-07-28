/**
 * PM2 ecosystem file for VPS deployment.
 *
 * Deploy steps on your VPS:
 *   npm install
 *   npm run build
 *   pm2 start ecosystem.config.cjs
 *
 * The Express server (port 3018) handles both the API (/api/*) and
 * serves the React frontend static files from artifacts/aes-vault/dist/public.
 */

module.exports = {
  apps: [
    {
      name: "aes-vault",
      script: "dist/index.mjs",
      cwd: "./artifacts/api-server",
      interpreter: "node",
      interpreter_args: "--enable-source-maps",
      instances: 1,
      autorestart: true,
      watch: false,
      env: {
        NODE_ENV: "production",
        PORT: 3018,
      },
    },
  ],
};
