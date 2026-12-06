export const SITE = {
  title: 'Jisr — جسر',
  shortTitle: 'Jisr',
  arabicTitle: 'جسر',
  description:
    'Modular Rust connector contracts and hybrid push/pull ingestion — carrying external signals cleanly into Bunyan.',
  arabicDescription:
    'مكتبات Rust معيارية لعقود الموصّلات والسحب الهجين — تنقل الإشارات الخارجية بأمان وموثوقية إلى بُنيان.',
  author: 'aboudzein',
  github: 'https://github.com/aboudzein/jisr',
  bunyan: 'https://aboudzein.github.io/bunyan/',
  bunyanGithub: 'https://github.com/aboudzein/bunyan',
  blog: 'https://aboudzein.github.io',
  basePath: '/jisr',
};

export function withBase(path: string): string {
  const clean = path.startsWith('/') ? path : `/${path}`;
  return `${SITE.basePath}${clean}`;
}
