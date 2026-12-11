/** Next.js Image with remote images from the local ProvenancePath input server. */
export default {
  images: {
    remotePatterns: [{ protocol: "http", hostname: "127.0.0.1", pathname: "/provenancepath/**" }],
    dangerouslyAllowLocalIP: true,
    formats: ["image/avif", "image/webp"],
  },
};
