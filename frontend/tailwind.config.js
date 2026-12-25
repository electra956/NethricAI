// Nethric brand, from https://nethricai.com/ (css/styles.css :root): page #030712 (--bg-0),
// surfaces #0F172A / #1E293B / #334155 (Tailwind's own slate 900/800/700), text #F8FAFC and
// #94A3B8, primary accent cyan #00F2FE (--acc, remapped onto the `cyan` scale so existing
// accents pick it up), green #00E5A0 (--acc-2, `venom`), violet #8B5CF6 (Tailwind's default
// violet-500), critical #F43F5E, warning #EAB308.
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        cyan: {
          50: "#e6feff",
          100: "#c2fcff",
          200: "#8af8ff",
          300: "#4df5ff",
          400: "#00f2fe",
          500: "#00d4de",
          600: "#00a9b3",
          700: "#00828a",
          800: "#005e64",
          900: "#003e42",
          950: "#00262a",
        },
        slate: {
          950: "#030712",
        },
        venom: "#00e5a0",
      },
      fontFamily: {
        // The site uses Plus Jakarta Sans; it is used when installed locally (no web-font download).
        sans: ["Plus Jakarta Sans", "Inter", "system-ui", "-apple-system", "Segoe UI", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"],
      },
    },
  },
  plugins: [],
};
