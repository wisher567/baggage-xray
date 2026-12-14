import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';

function strictProductionCspPlugin(): Plugin {
  return {
    name: 'baggage-xray-strict-csp',
    apply: 'build',
    transformIndexHtml(html) {
      const cspMeta =
        '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'; style-src \'self\'; img-src \'self\' blob: data:; font-src \'self\'; connect-src \'none\'; worker-src \'none\'; frame-src \'none\'; object-src \'none\'; base-uri \'self\'; form-action \'none\'" />';
      return html.replace('<head>', `<head>\n    ${cspMeta}`);
    },
  };
}

export default defineConfig({
  base: process.env['VITE_BASE_PATH'] ?? '/',
  plugins: [react(), strictProductionCspPlugin()],
  build: {
    sourcemap: false,
  },
});
