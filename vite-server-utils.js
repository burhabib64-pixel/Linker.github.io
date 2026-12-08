import { createServer } from 'vite';

export async function createViteServer() {
  return await createServer({
    server: { middlewareMode: true },
    appType: 'custom',
  });
}
