// @ts-check
import { defineConfig } from 'astro/config';
import mdx from '@astrojs/mdx';
import { unified } from '@astrojs/markdown-remark';
import sitemap from '@astrojs/sitemap';
import expressiveCode from 'astro-expressive-code';
import remarkMath from 'remark-math';
import rehypeKatex from 'rehype-katex';
import { remarkReadingTime } from './src/plugins/remark-reading-time.mjs';

export default defineConfig({
  site: 'https://aboudzein.github.io',
  base: '/jisr',
  trailingSlash: 'ignore',
  integrations: [
    // Must come before mdx() so Expressive Code handles fenced blocks in .mdx files.
    expressiveCode({
      themes: ['github-light', 'github-dark'],
      themeCssSelector: (theme) => `[data-theme='${theme.type}']`,
      useDarkModeMediaQuery: false,
      styleOverrides: {
        borderRadius: '6px',
        codeFontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
        codeFontSize: '0.875rem',
        uiFontFamily: 'inherit',
      },
      defaultProps: { wrap: false },
    }),
    mdx(),
    sitemap(),
  ],
  markdown: {
    processor: unified({
      remarkPlugins: [remarkReadingTime, remarkMath],
      rehypePlugins: [[rehypeKatex, { output: 'html', throwOnError: true }]],
    }),
  },
});
