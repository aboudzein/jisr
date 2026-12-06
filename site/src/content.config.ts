import { defineCollection } from 'astro:content';
import { glob } from 'astro/loaders';
import { z } from 'astro/zod';

const modules = defineCollection({
  loader: glob({
    pattern: '**/*.{md,mdx}',
    base: './src/content/modules',
    generateId: ({ entry }) => entry.replace(/\.(md|mdx)$/, ''),
  }),
  schema: z.object({
    title: z.string(),
    crateName: z.string(),
    description: z.string().max(320),
    date: z.coerce.date(),
    updated: z.coerce.date().optional(),
    status: z.enum(['live', 'planned']).default('live'),
    repoPath: z.string(),
    lang: z.enum(['en', 'ar']).default('en'),
  }),
});

const glossaryLocaleSchema = z.object({
  title: z.string(),
  short_intuition: z.string(),
  real_life_example: z.string(),
  full_explanation: z.string(),
});

const glossary = defineCollection({
  loader: glob({
    pattern: '**/*.yaml',
    base: './src/content/glossary',
    generateId: ({ entry }) => entry.replace(/\.yaml$/, ''),
  }),
  schema: z.object({
    en: glossaryLocaleSchema,
    ar: glossaryLocaleSchema,
    related: z.array(z.string()).default([]),
    modules: z.array(z.string()).min(1),
  }),
});

export const collections = { modules, glossary };
