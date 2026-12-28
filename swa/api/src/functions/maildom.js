'use strict';
const { app } = require('@azure/functions');
const { handleMailDom, clientIp, JSON_HEADERS } = require('../lib/handler');

// GET /api/maildom?d=<dominio[,dominio2,dominio3]> => existe? SPF, DMARC e MX (só consultas DNS)
app.http('maildom', {
  methods: ['GET'],
  authLevel: 'anonymous',
  route: 'maildom', // => /api/maildom
  handler: async (request, context) => {
    const r = await handleMailDom({ d: request.query.get('d'), ip: clientIp(request.headers.get('x-forwarded-for')), log: (o) => context.log(JSON.stringify(o)) });
    return { status: r.status, headers: JSON_HEADERS, jsonBody: r.body };
  },
});
