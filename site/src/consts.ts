export const SITE = {
  title: 'OpenSecond Connectors',
  shortTitle: 'OpenSecond Connectors',
  arabicTitle: 'جسر',
  description:
    'Modular Rust connector contracts and hybrid push/pull ingestion — carrying external signals cleanly into OpenSecond Cognition.',
  arabicDescription:
    'مكتبات Rust معيارية لعقود الموصّلات والسحب الهجين — تنقل الإشارات الخارجية بأمان وموثوقية إلى OpenSecond Cognition.',
  author: 'aboudzein',
  github: 'https://github.com/opensecond/connectors',
  cognition: 'https://bunyan.craftnotes.dev/',
  cognitionGithub: 'https://github.com/opensecond/cognition',
  blog: 'https://aboudzein.github.io',
  basePath: '',
};

export function withBase(path: string): string {
  const clean = path.startsWith('/') ? path : `/${path}`;
  return `${SITE.basePath}${clean}`;
}
