// Nethric brand: near-black surfaces, venom green #00E5A0 (remapped onto the `cyan`
// scale so every existing accent picks it up) and violet #7D5CFF. Text on the near-black
// background uses the 300/400 shades, which meet WCAG AA contrast (>= 4.5:1).
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        cyan: {
          50: "#e6fff7",
          100: "#b8ffe6",
          200: "#7bf7cf",
          300: "#3defb7",
          400: "#00e5a0",
          500: "#00c98c",
          600: "#00a674",
          700: "#00805a",
          800: "#005c41",
          900: "#003d2b",
          950: "#00241a",
        },
        violet: {
          50: "#f3f0ff",
          100: "#e4dcff",
          200: "#cbbcff",
          300: "#b3a1ff",
          400: "#9a80ff",
          500: "#7d5cff",
          600: "#6a45f5",
          700: "#5733d6",
          800: "#4428a8",
          900: "#2f1d75",
          950: "#1b1045",
        },
        // Phase 10.6 tokens: background #080B11, card #111823, border #243041;
        // text #F1F5F9 (slate-100) and #94A3B8 (slate-400) are Tailwind's defaults.
        slate: {
          800: "#243041",
          900: "#111823",
          950: "#080b11",
        },
        venom: "#00e5a0",
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "-apple-system", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"],
      },
    },
  },
  plugins: [],
};
