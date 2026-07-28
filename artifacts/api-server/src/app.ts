import express, { type Express } from "express";
import cors from "cors";
import pinoHttp from "pino-http";
import path from "path";
import { fileURLToPath } from "url";
import router from "./routes";
import { logger } from "./lib/logger";

const app: Express = express();

app.use(
  pinoHttp({
    logger,
    serializers: {
      req(req) {
        return {
          id: req.id,
          method: req.method,
          url: req.url?.split("?")[0],
        };
      },
      res(res) {
        return {
          statusCode: res.statusCode,
        };
      },
    },
  }),
);
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use("/api", router);

// Unknown /api/* routes → structured JSON 404 (must come after the router).
app.use("/api", (_req, res) => {
  res.status(404).json({ error: "API route not found" });
});

// In production, serve the React frontend static files.
// The built frontend lives at artifacts/aes-vault/dist/public, two levels up
// from this bundle's directory (artifacts/api-server/dist/).
if (process.env.NODE_ENV === "production") {
  const __filename = fileURLToPath(import.meta.url);
  const __dirname = path.dirname(__filename);
  const staticDir = path.resolve(__dirname, "../../aes-vault/dist/public");

  app.use(express.static(staticDir));

  // SPA fallback: serve index.html for non-/api routes (client-side routing).
  // Express 5 requires a regex — bare "*" is not valid in path-to-regexp v6.
  // The negative lookahead ensures /api/* never falls through to here.
  app.get(/^(?!\/api\/).*$/, (_req, res) => {
    res.sendFile(path.join(staticDir, "index.html"));
  });
}

export default app;
