import 'dotenv/config';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import {
  createPortalSessionToken,
  requireAuth,
  type AuthRequest,
} from './src/middleware/auth.ts';
import { loadCanteenState, saveCanteenState } from './src/db/canteenRepo.ts';
import type { PersistedCanteenData } from './src/types/canteen.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function startServer() {
  const app = express();
  const PORT = Number(process.env.PORT) || 3000;

  app.use(express.json({ limit: '6mb' }));

  // Portal ID + Password login verified directly against Cloud SQL
  app.post('/api/auth/portal-login', async (req, res) => {
    try {
      const body = req.body as { userId?: string; password?: string };
      const inputId = String(body?.userId || '')
        .trim()
        .toUpperCase();
      const inputPwd = String(body?.password || '').trim();

      if (!inputId || !inputPwd) {
        res
          .status(400)
          .json({ error: 'Please enter both Login ID and Password.' });
        return;
      }

      const loaded = await loadCanteenState();
      if (!loaded.hasRemoteData) {
        await saveCanteenState(loaded.state);
      }

      const matched = loaded.state.users.find(
        (u) =>
          u.id.trim().toUpperCase() === inputId &&
          u.password.trim() === inputPwd
      );

      if (!matched) {
        res.status(401).json({
          error:
            'Invalid Login ID or Password. Please check your credentials and try again.',
        });
        return;
      }

      const token = createPortalSessionToken({
        userId: matched.id,
        role: matched.role,
        name: matched.name,
        email: matched.email || '',
      });

      res.json({
        token,
        user: matched,
        state: loaded.state,
      });
    } catch (error) {
      console.error('POST /api/auth/portal-login error:', error);
      res.status(500).json({
        error: 'Unable to sign in right now. Please try again.',
      });
    }
  });

  // Authenticated session info endpoint
  app.get('/api/auth/me', requireAuth, (req: AuthRequest, res) => {
    res.json({
      uid: req.user?.uid || req.portalUser?.userId || '',
      email: req.user?.email || req.portalUser?.email || '',
      name: req.user?.name || req.portalUser?.name || '',
    });
  });

  // Load full canteen state from Cloud SQL (PostgreSQL)
  app.get('/api/canteen/state', requireAuth, async (_req: AuthRequest, res) => {
    try {
      const result = await loadCanteenState();
      res.json(result);
    } catch (error) {
      console.error('GET /api/canteen/state error:', error);
      res.status(500).json({
        error:
          error instanceof Error
            ? error.message
            : 'Unable to load canteen data.',
      });
    }
  });

  // Persist full canteen state to Cloud SQL (PostgreSQL)
  app.put('/api/canteen/state', requireAuth, async (req: AuthRequest, res) => {
    try {
      const payload = req.body as { state?: PersistedCanteenData };
      if (!payload?.state || typeof payload.state !== 'object') {
        res.status(400).json({ error: 'Invalid canteen state payload.' });
        return;
      }
      await saveCanteenState(payload.state);
      res.json({ ok: true });
    } catch (error) {
      console.error('PUT /api/canteen/state error:', error);
      res.status(500).json({
        error:
          error instanceof Error
            ? error.message
            : 'Unable to save canteen data.',
      });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server listening on http://0.0.0.0:${PORT}`);
  });
}

void startServer();
