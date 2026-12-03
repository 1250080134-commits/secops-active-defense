/** @type {import('tailwindcss').Config} */
// Cấu hình TailwindCSS quét toàn bộ các tệp giao diện trong thư mục src
export default {
  content: [
    './index.html',
    './src/**/*.{js,ts,jsx,tsx}',
  ],
  theme: {
    extend: {},
  },
  plugins: [],
};
