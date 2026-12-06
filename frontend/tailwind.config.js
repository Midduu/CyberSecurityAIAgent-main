/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        cg: {
          bg: '#F0F2FA',
          card: '#FFFFFF',
          navy: '#222D50',
          muted: '#5D688A',
          lavender: '#E6EBFF',
          blue: '#E5EEFF',
          teal: '#DDF5F0',
          peach: '#FFF0DC',
          pink: '#FCE7ED',
        },
      },
      fontFamily: {
        sans: ['"Plus Jakarta Sans"', 'Inter', 'system-ui', '-apple-system', 'sans-serif'],
      },
      boxShadow: {
        soft: '0 8px 30px rgba(34, 45, 80, 0.05)',
        card: '0 4px 20px rgba(34, 45, 80, 0.04)',
      },
    },
  },
  plugins: [],
}
