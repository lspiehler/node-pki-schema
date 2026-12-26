// A reader's use of the package as packed (CI copies this beside it): both entry points and the name value
// oracle, imported as the README says, typecheck and load
import oracle from 'node-pki-schema/fixtures/name-values.json' with { type: 'json' };
import { Refusal, checkSubject } from 'node-pki-schema';
import { snapshot, type NameValueOutcome } from 'node-pki-schema/internal';

const outcomes: NameValueOutcome[] = oracle.rows.map((row) => row.outcome);
// both entry points refuse with the one Refusal class, so instanceof holds whichever a check came from
for (const refused of [() => checkSubject('sign', 'subject', null), () => snapshot('sign', null as never)]) {
  try {
    refused();
  } catch (error) {
    if (error instanceof Refusal) continue;
    throw error;
  }
  throw new Error('null was taken');
}
if (outcomes.length !== oracle.rows.length || outcomes.length < 3000) throw new Error('the oracle has too few rows');
console.log(`${oracle.openssl}: ${outcomes.length} rows`);
