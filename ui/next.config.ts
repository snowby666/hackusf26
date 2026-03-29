const nextConfig = {
  typescript: {
    ignoreBuildErrors: true,
  },
  allowedDevOrigins: ['sentinelhive.dev'],
  turbopack: {
    root: __dirname,
  },
  devIndicators: false,
};

export default nextConfig;
