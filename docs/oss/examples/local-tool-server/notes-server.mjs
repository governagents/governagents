// A tiny MCP server with two tools, so there is something to put behind the proxy. No packages, no network, and the
// notes live in memory: deleting one harms nothing.
import { createServer } from 'node:http';

const notes = new Map([['1', 'Ring the supplier'], ['2', 'Renew the domain']]);
const TOOLS = [
  { name: 'list_notes', description: 'List every note', inputSchema: { type: 'object', properties: {} } },
  { name: 'delete_note', description: 'Delete one note', inputSchema: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] } },
];
const text = (value) => ({ content: [{ type: 'text', text: value }] });

function answer({ method, params }) {
  if (method === 'initialize') return { protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'notes', version: '1.0.0' } };
  if (method === 'tools/list') return { tools: TOOLS };
  if (method === 'tools/call' && params?.name === 'list_notes') return text([...notes].map(([id, note]) => `${id}: ${note}`).join('\n'));
  if (method === 'tools/call' && params?.name === 'delete_note') return text(notes.delete(params.arguments?.id) ? 'Deleted' : 'No such note');
  return null;
}

createServer(async (req, res) => {
  let body = '';
  for await (const chunk of req) body += chunk;
  let message;
  try { message = JSON.parse(body); } catch { res.writeHead(400).end(); return; }
  if (message.id === undefined) { res.writeHead(202).end(); return; }
  const result = answer(message);
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ jsonrpc: '2.0', id: message.id, ...(result ? { result } : { error: { code: -32601, message: 'method not found' } }) }));
}).listen(3001, () => console.log('notes server on port 3001'));
