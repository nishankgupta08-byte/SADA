import type { NextConfig } from "next";
const nextConfig: NextConfig = {
  reactStrictMode: true,
  // This frontend is currently a static UI preview. Pages serves the exported
  // site; connect the Rust API separately before enabling live product data.
  output: "export",
  images: { unoptimized: true },
};
export default nextConfig;
