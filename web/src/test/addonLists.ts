import type { AddonDetailResponse, AddonManifest, AddonProperty } from '../types';

// An HAProxy-like manifest that uses every richer manifest feature: pages, object lists two levels deep, references
// with where, visibleWhen (one condition and a list), grouped and long enums, deprecated fields and options,
// advanced fields and text.

const fetchOptions = [
  ...['hdr', 'hdr_beg', 'hdr_end', 'hdr_sub', 'hdr_reg'].map((value) => ({ value, title: `Header (${value})`, group: 'Request headers' })),
  ...['path', 'path_beg', 'path_end', 'url', 'url_param'].map((value) => ({ value, title: `URL (${value})`, group: 'URL', description: `Matches the request's ${value}.` })),
  { value: 'ssl_fc_sni', title: 'TLS server name', group: 'TLS', description: 'Needs TLS terminated here.' },
  { value: 'src', title: 'Source address', group: 'Connection' },
  { value: 'req_ssl_sni', title: 'Old TLS server name', group: 'TLS', deprecated: { replacement: 'TLS server name' } },
];

export const listProperties: AddonProperty[] = [
  {
    name: 'frontends', type: 'object-list', title: 'Frontends', key: 'name', columns: ['name', 'type', 'defaultBackend'],
    items: [
      { name: 'name', type: 'string', required: true, title: 'Name' },
      { name: 'type', type: 'enum', maxItems: 1, required: true, default: ['http'], title: 'Type', options: [
        { value: 'http', title: 'HTTP' }, { value: 'https', title: 'HTTPS' }, { value: 'tcp', title: 'TCP' },
      ] },
      { name: 'shared', type: 'boolean', title: 'Shared' },
      { name: 'hsts', type: 'boolean', title: 'HSTS', visibleWhen: [{ property: 'type', in: ['https'] }, { property: 'shared', in: ['false'] }] },
      { name: 'defaultBackend', type: 'reference', list: '/backends', where: { property: 'mode', in: ['http'] }, title: 'Default backend', visibleWhen: { property: 'shared', in: ['false'] } },
      {
        name: 'binds', type: 'object-list', title: 'Binds', key: 'name', columns: ['name', 'port'],
        items: [
          { name: 'name', type: 'string', required: true, title: 'Name' },
          { name: 'port', type: 'integer', minimum: 1, maximum: 65535, title: 'Port' },
          { name: 'options', type: 'string', title: 'Bind options', advanced: true },
        ],
      },
      { name: 'custom', type: 'text', title: 'Custom lines', advanced: true },
    ],
  },
  {
    name: 'httpRules', type: 'object-list', title: 'HTTP rules', key: 'name', columns: ['name', 'frontend', 'fetch'],
    items: [
      { name: 'name', type: 'string', required: true, title: 'Name' },
      { name: 'frontend', type: 'reference', list: '/frontends', where: { property: 'type', in: ['http', 'https'] }, required: true, title: 'Frontend' },
      { name: 'fetch', type: 'enum', maxItems: 1, title: 'Condition', options: fetchOptions },
    ],
  },
  {
    name: 'backends', type: 'object-list', title: 'Backends', key: 'name', columns: ['name', 'mode', 'balance'],
    items: [
      { name: 'name', type: 'string', required: true, title: 'Name' },
      { name: 'mode', type: 'enum', maxItems: 1, default: ['http'], title: 'Mode', options: [{ value: 'http', title: 'HTTP' }, { value: 'tcp', title: 'TCP' }] },
      { name: 'balance', type: 'enum', maxItems: 1, default: ['roundrobin'], title: 'Balance', options: [
        { value: 'source', title: 'Source address', deprecated: { note: 'Uneven behind NAT.', replacement: 'Fewest connections' } },
        { value: 'roundrobin', title: 'Round robin' },
        { value: 'leastconn', title: 'Fewest connections' },
      ] },
      {
        name: 'servers', type: 'object-list', title: 'Servers', key: 'name', columns: ['name', 'address', 'port'],
        items: [
          { name: 'name', type: 'string', required: true, title: 'Name' },
          { name: 'address', type: 'string', title: 'Address' },
          { name: 'port', type: 'integer', minimum: 1, maximum: 65535, title: 'Port' },
        ],
      },
    ],
  },
  { name: 'timeoutClient', type: 'integer', default: 30, title: 'Client timeout' },
  { name: 'logLevel', type: 'enum', maxItems: 1, title: 'Log level', options: [
    { value: 'debug', title: 'Debug', deprecated: { replacement: 'Info' } },
    { value: 'info', title: 'Info' },
    { value: 'warning', title: 'Warning' },
  ] },
  { name: 'oldTimeout', type: 'integer', title: 'Old timeout', deprecated: { note: 'Ignored since 3.0.', replacement: 'Client timeout' } },
  { name: 'globalCustom', type: 'text', title: 'Global custom lines', advanced: true },
];

export const listManifest: AddonManifest = {
  manifestVersion: 1,
  id: 'org.andaru.haproxy',
  slug: 'haproxy',
  name: 'HAProxy',
  version: '1.0.0',
  application: { name: 'HAProxy', version: '3.2' },
  pages: [
    { name: 'frontends', title: 'Frontends', properties: ['frontends'] },
    { name: 'httpRules', title: 'HTTP rules', properties: ['httpRules'] },
    { name: 'backends', title: 'Backends', description: 'Pools of **servers**.', properties: ['backends'] },
  ],
  properties: listProperties,
};

export const listSettings: Record<string, unknown> = {
  frontends: [
    { name: 'web', type: ['https'], shared: false, hsts: true, defaultBackend: 'app', binds: [{ name: 'all', port: 443, options: 'alpn h2' }], custom: 'http-request set-header X-A 1\nhttp-request set-header X-B 2' },
    { name: 'db', type: ['tcp'], shared: false },
  ],
  httpRules: [
    { name: 'api', frontend: 'web', fetch: ['path_beg'] },
  ],
  backends: [
    { name: 'app', mode: ['http'], balance: ['source'], servers: [{ name: 'a1', address: '10.0.0.1', port: 8080 }, { name: 'a2', address: '10.0.0.2', port: 8080 }] },
    { name: 'pg', mode: ['tcp'], balance: ['roundrobin'] },
  ],
  timeoutClient: 50,
  logLevel: ['debug'],
  globalCustom: 'tune.ssl.default-dh-param 2048',
};

export function listDetail(overrides: Partial<AddonDetailResponse> = {}): AddonDetailResponse {
  return {
    id: listManifest.id,
    manifestDigest: 'a'.repeat(64),
    slug: listManifest.slug,
    name: listManifest.name,
    version: listManifest.version,
    application: listManifest.application,
    catalogImage: 'ghcr.io/example/haproxy@sha256:00',
    catalogImageTag: '3.2',
    installed: true,
    hasWebUI: false,
    hasChangelog: false,
    hasIcon: false,
    unreviewedBusCount: 0,
    staged: { present: true, staging: false, digest: 'sha256:00' },
    runtime: { applied: true, activeState: 'active', health: 'healthy', updateAvailable: false },
    safeMode: { active: false, reasons: [] },
    saved: { id: listManifest.id, enabled: true, settings: listSettings },
    manifest: listManifest,
    deprecations: [
      { path: '/backends/0/balance/0', note: 'Uneven behind NAT.', replacement: 'Fewest connections' },
      { path: '/logLevel/0', replacement: 'Info' },
    ],
    ...overrides,
  };
}
