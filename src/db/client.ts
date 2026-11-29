import postgres from 'postgres';
import { drizzle } from 'drizzle-orm/postgres-js';
import * as schema from './schema.js';

export function createDb(databaseUrl: string) {
  // prepare:false keeps us compatible with Supabase's transaction-mode pooler too.
  const sql = postgres(databaseUrl, { max: 10, prepare: false });
  return { sql, db: drizzle(sql, { schema }) };
}

export type Db = ReturnType<typeof createDb>['db'];
export { schema };
