// Tools of connected services (MCP). Their names and arguments say what they do.
import { dropsData } from './sql-rules.js';

const DELETES = /^(?:delete|drop|destroy|erase|purge|wipe|truncate|terminate)(?:_|-|$|[A-Z])/;
const READS = /^(?:read|get|view|open|cat)(?:_|-)?\w*(?:file|files)\w*$/i;
const WRITES = /^(?:write|edit|create|update|append|push|patch|replace)(?:_|-)?\w*(?:file|files)\w*$/i;

/** The tool's own name: delete_file for mcp__github__delete_file. */
const action = (tool) => tool.split('__').pop().replace(/^[a-z]+_(?=(?:delete|drop|destroy|erase|purge|wipe|truncate|terminate)_)/, '');

/** Files that a connected tool reads or writes: {kind: 'read' | 'write' | null, paths, text}. */
export function filesUsed(tool, args) {
  const name = action(tool);
  const kind = READS.test(name) ? 'read' : WRITES.test(name) ? 'write' : null;
  const files = [args.path, args.file_path, ...(Array.isArray(args.paths) ? args.paths : []), ...(Array.isArray(args.files) ? args.files.map((f) => f?.path ?? f) : [])];
  return { kind, paths: files.filter((p) => typeof p === 'string') };
}

export function connectedToolRules(tool, args, { warn }) {
  const sql = [args.sql, args.query, args.statement].filter((q) => typeof q === 'string');
  if (sql.some(dropsData)) warn('drop-data', 'deletes data from a database, or changes every row');
  if (DELETES.test(action(tool))) warn('destroy', 'deletes something in a connected service');
}
