/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        cyber: {
          bg: '#090d16',
          surface: '#111827',
          card: '#161f30',
          border: '#1f2b40',
          accent: '#38bdf8',
        },
      },
    },
  },
  plugins: [],
};
