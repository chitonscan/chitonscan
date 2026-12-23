import { writeFileSync } from 'node:fs';
import { svelte } from '@sveltejs/vite-plugin-svelte';
import type { Plugin } from 'vite';
import { defineConfig } from 'vitest/config';

// The Go server embeds dist, and a build of the Go code with no Node has only the placeholder there. A build here
// empties dist, so the placeholder is written back.
const placeholder: Plugin = {
  name: 'placeholder',
  closeBundle() {
    writeFileSync(
      'dist/placeholder.txt',
      'The single-page application is built into this directory by the image build (4.4). Until then a Go build embeds only this\n' +
        'file, so the UI routes answer 503 and /ui/api and /auth are not affected.\n',
    );
  },
};

export default defineConfig({
  plugins: [svelte(), placeholder],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    assetsDir: 'assets',
    sourcemap: false,
    // The page's policy allows no data: URL, so no font or image is inlined into the stylesheet.
    assetsInlineLimit: 0,
  },
  server: {
    // The development server stands in front of a web role that is already running.
    proxy: {
      '/ui/api': { target: 'https://localhost:8080', secure: false },
      '/auth': { target: 'https://localhost:8080', secure: false },
      '/v1': { target: 'https://localhost:8080', secure: false },
    },
  },
  // Svelte's browser build, so that components mount in jsdom.
  resolve: process.env.VITEST ? { conditions: ['browser'] } : undefined,
  test: {
    environment: 'jsdom',
    include: ['tests/**/*.test.ts'],
    setupFiles: ['tests/setup.ts'],
    css: false,
  },
});
