'use strict';
const { app } = require('@azure/functions');
const { handleIp, clientIp, JSON_HEADERS } = require('../lib/handler');

// GET /api/ip            => IP que o servidor enxerga (nenhum serviço de terceiros é consultado)
// GET /api/ip?q=<ip|dominio> => provedor (ASN), país de registro e rDNS, só por consultas DNS
app.http('ip', {
  methods: ['GET'],
  authLevel: 'anonymous',
  route: 'ip', // => /api/ip
  handler: async (request, context) => {
    const r = await handleIp({ q: request.query.get('q'), ip: clientIp(request.headers.get('x-forwarded-for')), log: (o) => context.log(JSON.stringify(o)) });
    return { status: r.status, headers: JSON_HEADERS, jsonBody: r.body };
  },
});
