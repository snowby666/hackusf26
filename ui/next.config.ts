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
