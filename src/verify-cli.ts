import { readFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { verifyLog } from './audit.ts';

// Usage: pnpm verify-log <audit.jsonl> [--trust trust.json] [--head <audit.jsonl.head.json>]
const { values, positionals } = parseArgs({ allowPositionals: true, options: { trust: { type: 'string', default: 'out/trust.json' }, head: { type: 'string' } } });
const logPath = positionals[0];
if (!logPath) {
  console.error('usage: verify-log <audit.jsonl> [--trust trust.json] [--head file]');
  process.exit(2);
}
const trust = JSON.parse(await readFile(values.trust, 'utf8'));
const head = await readFile(values.head ?? `${logPath}.head.json`, 'utf8').then(JSON.parse, () => undefined);
const errors = await verifyLog(await readFile(logPath, 'utf8'), head, trust);
for (const e of errors) console.log(`FAIL ${e}`);
console.log(errors.length ? `${errors.length} problem(s) found` : 'OK: chain, message signatures and signed head are valid');
process.exit(errors.length ? 1 : 0);
