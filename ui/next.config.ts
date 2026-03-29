import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const nextConfig = {
  typescript: {
    ignoreBuildErrors: true,
  },
  allowedDevOrigins: ['sentinelhive.dev'],
  turbopack: {
    root: __dirname,
  },
};

export default nextConfig;
