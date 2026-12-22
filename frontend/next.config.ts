import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // The Docker image copies only the files the server needs.
  output: "standalone",
  env: {
    // On Vercel the demo API is served by the same deployment. See vercel.json.
    NEXT_PUBLIC_ZERRA_URL: process.env.VERCEL
      ? "/api/agent"
      : (process.env.NEXT_PUBLIC_ZERRA_URL ?? "http://localhost:8000"),
  },
};

export default nextConfig;
