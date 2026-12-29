'use strict';
const { app } = require('@azure/functions');
const { handleLookalike, clientIp, JSON_HEADERS } = require('../lib/handler');

// GET /api/lookalike?d=<dominio> => variações do domínio que já estão registradas e se recebem e-mail (só DNS)
app.http('lookalike', {
  methods: ['GET'],
  authLevel: 'anonymous',
  route: 'lookalike', // => /api/lookalike
  handler: async (request, context) => {
    const r = await handleLookalike({ d: request.query.get('d'), ip: clientIp(request.headers.get('x-forwarded-for')), log: (o) => context.log(JSON.stringify(o)) });
    return { status: r.status, headers: JSON_HEADERS, jsonBody: r.body };
  },
});
