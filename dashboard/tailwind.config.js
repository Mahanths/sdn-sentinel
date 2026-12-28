/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        background: "hsl(var(--background))",
        foreground: "hsl(var(--foreground))",
        card: "hsl(var(--card))",
        brand: "hsl(var(--brand))",
        "brand-foreground": "hsl(var(--brand-foreground))",
        trust: {
          high: "hsl(var(--trust-high))",
          med: "hsl(var(--trust-med))",
          low: "hsl(var(--trust-low))",
        },
        attack: "hsl(var(--attack))",
      },
      backdropBlur: {
        xs: '2px',
      }
    },
  },
  plugins: [],
}
