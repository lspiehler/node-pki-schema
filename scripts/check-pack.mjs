// Fails unless `npm pack` would publish what a consumer needs and nothing else: both compiled entry points with their
// types, the name value oracle, LICENSE, README.md and package.json, with no source or test. Run it after `npm run build`.
import { execFileSync } from 'node:child_process';

const REQUIRED = [
  'package.json',
  'LICENSE',
  'README.md',
  'dist/index.js',
  'dist/index.d.ts',
  'dist/internal.js',
  'dist/internal.d.ts',
  'fixtures/name-values.json',
  'fixtures/name-values.d.ts',
];

const windows = process.platform === 'win32';
const [pack] = JSON.parse(
  execFileSync(windows ? 'npm.cmd' : 'npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], {
    encoding: 'utf8',
    shell: windows,
  }),
);
const files = pack.files.map(({ path }) => path);
const missing = REQUIRED.filter((path) => !files.includes(path));
const unexpected = files.filter(
  (path) => !REQUIRED.includes(path) && !/^dist\/(?!test-)[\w-]+\.(js|d\.ts)$/.test(path),
);
if (missing.length > 0) throw new Error(`the package lacks ${missing.join(', ')}`);
if (unexpected.length > 0) throw new Error(`the package would hold ${unexpected.join(', ')}`);

const { checkSubject } = await import('../dist/index.js');
if (typeof checkSubject !== 'function') throw new Error('dist/index.js does not export checkSubject');
const { snapshot } = await import('../dist/internal.js');
if (typeof snapshot !== 'function') throw new Error('dist/internal.js does not export snapshot');
console.log(`the package holds ${files.length} files`);
