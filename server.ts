import express from 'express';
import { createServer } from 'http';
import path from 'path';
import { fileURLToPath } from 'url';
import crypto from 'node:crypto';
import fs from 'fs';
import dotenv from 'dotenv';
import { createViteServer } from './vite-server-utils.js';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function startServer() {
  const app = express();
  app.use(express.json());

  const isProd = process.env.NODE_ENV === 'production';
  
  // Terabox API Proxy
  app.post('/api/terabox', async (req, res) => {
    try {
      const { url } = req.body;
      const apiKey = process.env.TERABOX_API_KEY;
      const apiSecret = process.env.TERABOX_API_SECRET;

      if (!apiKey || !apiSecret) {
        return res.status(500).json({ error: 'Terabox API credentials not configured on server.' });
      }

      const body = JSON.stringify({
        url,
        dir_path: "",
        page: 1,
      });

      const timestamp = Math.floor(Date.now() / 1000).toString();
      const message = `POST/v1/api${timestamp}${body}`;
      const signature = crypto
        .createHmac("sha256", apiSecret)
        .update(message)
        .digest("hex");

      const response = await fetch('https://api.teraboxdl.site/v1/api', {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": apiKey,
          "X-Timestamp": timestamp,
          "X-Signature": signature,
        },
        body,
      });

      const data = await response.json();
      res.json(data);
    } catch (error: any) {
      console.error('Terabox Proxy Error:', error);
      res.status(500).json({ error: error.message });
    }
  });

  if (!isProd) {
    const vite = await createViteServer();
    app.use(vite.middlewares);
    app.get('*', async (req, res, next) => {
      const url = req.originalUrl;
      try {
        let template = fs.readFileSync(path.resolve(__dirname, 'index.html'), 'utf-8');
        template = await vite.transformIndexHtml(url, template);
        res.status(200).set({ 'Content-Type': 'text/html' }).end(template);
      } catch (e: any) {
        vite.ssrFixStacktrace(e);
        next(e);
      }
    });
  } else {
    app.use(express.static(path.join(__dirname, 'dist')));
    app.get('*', (req, res) => {
      res.sendFile(path.join(__dirname, 'dist/index.html'));
    });
  }

  const port = process.env.PORT || 3000;
  createServer(app).listen(port, () => {
    console.log(`Server running at http://localhost:${port}`);
  });
}

startServer();
