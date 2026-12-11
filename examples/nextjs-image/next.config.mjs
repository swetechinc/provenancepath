/** Next.js Image with remote images from the local ProvenancePath input server. */
export default {
  // This example lives inside the ProvenancePath repo; build it on its own.
  turbopack: { root: import.meta.dirname },
  images: {
    remotePatterns: [{ protocol: "http", hostname: "127.0.0.1", pathname: "/provenancepath/**" }],
    dangerouslyAllowLocalIP: true,
    formats: ["image/avif", "image/webp"],
  },
};
