// The types of name-values.json, for an import of it with { type: 'json' }: TypeScript then needs no
// resolveJsonModule, and reads this instead of the 3,000 rows
import type { NameValueOracle } from '../dist/internal.js';

declare const oracle: NameValueOracle;
export default oracle;
