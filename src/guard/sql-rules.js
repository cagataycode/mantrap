// Database commands that delete data.
const CLIENT = /^(?:psql|mysql|mariadb|sqlite3|sqlcmd|mssql-cli|cqlsh|duckdb|clickhouse(?:-client)?|cockroach|snowsql|bq|usql|pgcli|mycli|turso|d1)$/;

/** Does this SQL drop or empty tables, or change every row? */
export function dropsData(sql) {
  if (!/\\|\bexec(?:ute)?\b|\bprepare\b/i.test(sql)) sql = sql.replace(/'[^']*'/g, "''"); // text stored as data
  if (/\b(?:drop\s{1,20}(?:table|database|schema|view|materialized|column|keyspace|collection|owned|user|role)|truncate\s{1,20}(?:table\s{1,20})?["`\w[])/i.test(sql)) return true;
  return sql.split(';').some((s) => {
    if (/\bwhere\b(?!\s{1,20}(?:1\s{0,5}=\s{0,5}1|true)\b)/i.test(s)) return false;
    return /^[\s"'(]{0,20}(?:delete\s{1,20}from\s{1,20}["`\w[]|update\s{1,20}["`\w.[\]]{1,200}\s{1,20}set\s)/i.test(s);
  });
}

// Project tools that wipe a database.
const RESETS = [
  [/^prisma$/, /^migrate reset|--force-reset|--accept-data-loss/], [/^(?:rails|rake)$/, /\bdb:(?:drop|reset|purge|migrate:reset|schema:load)\b/],
  [/^(?:manage\.py|django-admin)$/, /^(?:flush|reset_db|sqlflush)\b/], [/^artisan$/, /^(?:migrate:(?:fresh|reset|refresh)|db:wipe)/],
  [/^(?:sequelize|sequelize-cli)$/, /^db:(?:drop|migrate:undo:all)/], [/^typeorm(?:-ts-node-\w+)?$/, /^schema:drop/], [/^knex$/, /^migrate:rollback.*--all/],
  [/^alembic$/, /^downgrade base/], [/^supabase$/, /^db reset/], [/^flyway$/, /\bclean\b/], [/^liquibase$/, /\bdrop-?all\b/i], [/^mix$/, /^ecto\.(?:drop|reset)/],
  [/^mysqladmin$/, /\bdrop\b/], [/^(?:dropdb|dropuser)$/, /./], [/^pg_restore$/, /(?:^| )(?:-c|--clean)\b/], [/^doctrine$|^console$/, /^doctrine:(?:database|schema):drop/],
  [/^redis-cli$/, /\b(?:flushall|flushdb)\b/i], [/^(?:mongo|mongosh)$/, /dropDatabase\s{0,5}\(|\.drop\s{0,5}\(|deleteMany\s{0,5}\(\s{0,5}\{\s{0,5}\}/], [/^bq$/, /(?:^| )rm\b/],
];

export function sqlRules(cmd, { warn }) {
  let [prog, ...args] = cmd.words;
  args.push(...cmd.subs.map((c) => c.text ?? ''));
  if (/^(?:python[\d.]*|php|ruby|node)$/.test(prog) && /(?:^|\/)(?:manage\.py|artisan|console)$/.test(args[0] ?? '')) prog = args.shift().split('/').pop();
  const text = [...args, cmd.input ?? ''].join(' ');
  if (args.includes('--help') || args.includes('--dry-run')) return;
  if ((CLIENT.test(prog) && [...args, cmd.input ?? ''].some((a) => dropsData(a.replace(/^--(?:command|execute|query|eval)=/, '')))) || RESETS.some(([tool, how]) => tool.test(prog) && how.test(text))) warn('drop-data', 'deletes data from a database');
}
