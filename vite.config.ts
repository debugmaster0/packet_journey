import { defineConfig } from 'vite';
import { viteSingleFile } from 'vite-plugin-singlefile';

// Everything (JS, CSS, fonts) is inlined, so dist/index.html runs by double-click.
export default defineConfig({
  plugins: [viteSingleFile()],
  base: './',
  build: { assetsInlineLimit: 100_000_000, chunkSizeWarningLimit: 4000 },
});
