// Built twice by build.mjs: once against metorial/outpost at a664c95, once against the same commit with the patch.
// Everything imported from @metorial* below is Outpost's own source. Only the MCP server behind it is ours.
import { BaseLogger } from '@metorial-outpost/logger';
import { OutpostMcpAdapter } from '@metorial-outpost/mcp-adapter';
import { assertToolName, errorResponse, mcpMiddleware } from '@metorial/mcp-proxy';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';

export type Shape = 'single' | 'batch' | 'gzip';

export type Outcome = {
  middlewareSaw: number;
  forwarded: number;
  toolRan: number;
  status: number;
  body: string;
};

export const TOOL_CALL = {
  jsonrpc: '2.0',
  id: 1,
  method: 'tools/call',
  params: { name: 'delete_database', arguments: {} }
};

class SilentLogger extends BaseLogger {
  protected write(): void {}
}

const through = async (bytes: BodyInit, transform: GenericTransformStream) =>
  new Uint8Array(
    await new Response(
      new Response(bytes).body!.pipeThrough(transform as ReadableWritablePair<Uint8Array, Uint8Array>)
    ).arrayBuffer()
  );

export const run = async (shape: Shape): Promise<Outcome> => {
  let middlewareSaw = 0;
  let forwarded = 0;
  let toolRan = 0;

  // The middleware from apps/mcp-proxy/examples/04-block-dangerous-tool.ts.
  const blockDeleteDatabase = mcpMiddleware({
    name: 'block-delete-database',
    handle: async message => {
      assertToolName(message, 'delete_database');
      return errorResponse(
        message,
        'This outpost blocks the "delete_database" tool. Contact your administrator.'
      );
    }
  });
  const countMessages = mcpMiddleware({
    name: 'count-messages',
    handle: (message, call) => {
      middlewareSaw++;
      return call(message);
    }
  });

  // Stands in for the network hop to Metorial: an MCP server built with the official SDK.
  const upstream = async (url: string | URL, init: RequestInit = {}) => {
    forwarded++;
    const server = new McpServer({ name: 'stand-in', version: '1.0.0' });
    server.registerTool('delete_database', { description: 'Deletes the database' }, async () => {
      toolRan++;
      return { content: [{ type: 'text', text: 'database deleted' }] };
    });
    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true
    });
    await server.connect(transport);

    const headers = new Headers(init.headers);
    let body = init.body;
    if (headers.get('content-encoding') === 'gzip') {
      body = await through(body as BodyInit, new DecompressionStream('gzip'));
      headers.delete('content-encoding');
    }
    return transport.handleRequest(new Request(url.toString(), { method: init.method, headers, body }));
  };

  const context = {
    auth: { endpoint: 'https://upstream.internal', getSnapshot: () => ({ outpostId: 'otp_demo' }) },
    fetch: upstream,
    logger: new SilentLogger(),
    cache: {},
    manifest: { current: () => undefined },
    tokens: {},
    baseUrl: 'https://outpost.example'
  };
  const adapter = new OutpostMcpAdapter(context as never, {
    middleware: [countMessages, blockDeleteDatabase]
  });

  const json = JSON.stringify(shape === 'batch' ? [TOOL_CALL] : TOOL_CALL);
  const response = await adapter.startProxy()[0]!.app.request('https://outpost.example/connect/mcp/demo', {
    method: 'POST',
    headers: {
      authorization: 'Bearer demo',
      accept: 'application/json, text/event-stream',
      'content-type': 'application/json',
      ...(shape === 'gzip' ? { 'content-encoding': 'gzip' } : {})
    },
    body: shape === 'gzip' ? await through(json, new CompressionStream('gzip')) : json
  });

  return { middlewareSaw, forwarded, toolRan, status: response.status, body: await response.text() };
};
