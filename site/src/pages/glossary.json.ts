import type { APIRoute } from 'astro';
import { getSortedGlossary, SITE_ORIGIN, toPublicGlossaryItem } from '../lib/glossary';
import { withBase } from '../consts';

export const prerender = true;

export const GET: APIRoute = async () => {
  const entries = await getSortedGlossary();
  const terms = entries.map(toPublicGlossaryItem);
  const bySlug = Object.fromEntries(terms.map((item) => [item.slug, item]));

  return new Response(
    JSON.stringify(
      {
        version: 1,
        source: `${SITE_ORIGIN}${withBase('/glossary/')}`,
        count: terms.length,
        terms,
        bySlug,
      },
      null,
      2,
    ),
    {
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
      },
    },
  );
};
