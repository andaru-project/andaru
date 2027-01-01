import { t } from './i18n';
import type {
  TrafficChain,
  TrafficNote,
  TrafficObjectRef,
  TrafficProtocol,
  TrafficStep,
  TrafficStepStatus,
  TrafficVerdict,
} from './types';

export const trafficProtocols: TrafficProtocol[] = ['tcp', 'udp', 'icmp', 'icmpv6'];

export const isTrafficProtocol = (value?: string | null): value is TrafficProtocol => trafficProtocols.includes(value as TrafficProtocol);

interface DisplayRef {
  label: string;
  to: string;
}

export function statusColor(status: TrafficStepStatus): string {
  switch (status) {
    case 'pass': return 'blue';
    case 'transform': return 'violet';
    case 'accept': return 'green';
    case 'drop':
    case 'blocked':
    case 'error': return 'red';
    case 'reject': return 'orange';
    case 'info':
    case 'skipped': return 'gray';
    case 'warn':
    case 'unknown':
    case 'alert':
    default: return 'yellow';
  }
}

export function verdictColor(verdict: TrafficVerdict): string {
  switch (verdict) {
    case 'accept': return 'green';
    case 'drop':
    case 'no_route': return 'red';
    case 'reject': return 'orange';
    case 'unknown':
    default: return 'yellow';
  }
}

function ruleActionText(action: string): string {
  switch (action) {
    case 'accept': return t('traffic.ruleAction.accept');
    case 'drop': return t('traffic.ruleAction.drop');
    case 'reject': return t('traffic.ruleAction.reject');
    case 'rejectRst': return t('traffic.ruleAction.rejectRst');
    default: return action;
  }
}

export function statusLabel(status: TrafficStepStatus): string {
  switch (status) {
    case 'pass': return t('traffic.outcome.pass');
    case 'transform': return t('traffic.outcome.transform');
    case 'accept': return t('traffic.outcome.accept');
    case 'drop': return t('traffic.outcome.drop');
    case 'reject': return t('traffic.outcome.reject');
    case 'warn': return t('traffic.outcome.warn');
    case 'info': return t('traffic.outcome.info');
    case 'blocked': return t('traffic.outcome.blocked');
    case 'alert': return t('traffic.outcome.alert');
    case 'skipped': return t('traffic.outcome.skipped');
    case 'error': return t('traffic.outcome.error');
    case 'unknown':
    default: return t('traffic.outcome.unknown');
  }
}

export function stepTitle(step: TrafficStep, chain: TrafficChain): string {
  if (step.stage === 'dns') {
    switch (step.id) {
      case 'dns_access': return t('traffic.step.dnsAccess');
      case 'dns_own_answer': return t('traffic.step.dnsOwnAnswer');
      case 'dns_clients': return t('traffic.step.dnsClients');
      case 'dns_layers': return t('traffic.step.dnsLayers');
      case 'dns_resolution': return t('traffic.step.dnsResolution');
      case 'dns_cname': return t('traffic.step.dnsCname');
      case 'dns_answer': return t('traffic.step.dnsAnswer');
      default: return t('traffic.step.dns');
    }
  }
  switch (step.stage) {
    case 'ingress': return t('traffic.step.ingress');
    case 'prerouting': return t('traffic.step.prerouting');
    case 'routing': return t('traffic.step.routing');
    case 'filter': return t('traffic.step.filter', { chain });
    case 'postrouting': return t('traffic.step.postrouting');
    case 'verdict': return t('traffic.step.verdict');
    default: return t('traffic.label.unknown');
  }
}

export function verdictLabel(code: string): string {
  switch (code) {
    case 'label.allowed': return t('traffic.label.allowed');
    case 'label.dropped': return t('traffic.label.dropped');
    case 'label.interfaceDisabled': return t('traffic.label.interfaceDisabled');
    case 'label.noRoute': return t('traffic.label.noRoute');
    case 'label.rejected': return t('traffic.label.rejected');
    case 'label.rejectedRst': return t('traffic.label.rejectedRst');
    case 'label.dnsBlocked': return t('traffic.label.dnsBlocked');
    case 'label.dnsNoAddress': return t('traffic.label.dnsNoAddress');
    case 'label.someBlocked': return t('traffic.label.someBlocked');
    default: return t('traffic.label.unknown');
  }
}

export function refDisplay(ref: TrafficObjectRef, chain: TrafficChain, isFirewall = false): DisplayRef | undefined {
  const name = ref.name ?? ref.id ?? '';
  const number = ref.number ?? 0;
  const fragment = ref.id ? `#${encodeURIComponent(ref.id)}` : '';
  switch (ref.collection) {
    case 'rules':
      return { label: t('traffic.ref.rule', { number, name }), to: `/firewall/rules${fragment}` };
    case 'policy':
      return { label: t('traffic.ref.defaultPolicy', { chain: ref.id ?? chain }), to: '/firewall/rules' };
    case 'fixed':
      return { label: t('traffic.ref.fixedRules'), to: '/firewall/rules#fixed-rules' };
    case 'nat.portForwards':
      return {
        label: ref.kind === 'portForwardAuto'
          ? t('traffic.ref.portForwardAuto', { number, name })
          : t('traffic.ref.portForward', { number, name }),
        to: `/firewall/nat?tab=port-forwards${fragment}`,
      };
    case 'nat.oneToOne':
      return { label: t('traffic.ref.oneToOne', { number, name }), to: `/firewall/nat?tab=one-to-one${fragment}` };
    case 'nat.outbound':
      return { label: t('traffic.ref.outbound'), to: '/firewall/nat?tab=outbound' };
    case 'nat.reflection':
      return { label: t('traffic.ref.reflection'), to: '/firewall/nat' };
    case 'pfblockerng.ipLists': {
      const fam = ref.kind === 'ipv4' || ref.kind === 'ipv6' ? ref.kind : '';
      const query = fam && ref.id && !ref.id.startsWith('combined:')
        ? `?family=${fam}&list=${encodeURIComponent(ref.id)}`
        : (fam ? `?family=${fam}` : '');
      return { label: t('traffic.ref.pfbIpList', { name }), to: `/pfblockerng/ip${query}` };
    }
    case 'pfblockerng.crowdsec':
      return { label: t('traffic.ref.crowdsec'), to: '/pfblockerng/ip?tab=crowdsec' };
    case 'routes':
      return { label: t('traffic.ref.route', { name }), to: '/network/routes' };
    case 'routing':
      return { label: t('traffic.ref.routingTable'), to: '/network/interfaces' };
    case 'virtualAddresses':
      return { label: t('traffic.ref.virtualIp', { name }), to: '/network/virtual-ips' };
    case 'management':
      return {
        label: ref.kind === 'noManagement'
          ? t('traffic.ref.noManagement')
          : t('traffic.ref.management', { segment: name }),
        to: '/network/interfaces',
      };
    case 'dhcp':
      return { label: t('traffic.ref.dhcp4', { segment: name }), to: '/network/dhcp' };
    case 'dhcp6':
      if (ref.kind === 'dhcp6Pool') return { label: t('traffic.ref.dhcp6Pool', { name }), to: '/network/dhcp' };
      if (ref.kind === 'pdLease') return { label: t('traffic.ref.pdLease', { segment: name }), to: '/network/dhcp' };
      return { label: t('traffic.ref.dhcp6', { segment: name }), to: '/network/dhcp' };
    case 'dns':
      return { label: t('traffic.ref.dns'), to: '/network/dns' };
    case 'segments':
      if (ref.kind === 'delegatedPrefix') return { label: t('traffic.ref.delegatedPrefix', { segment: name }), to: '/network/interfaces' };
      if (ref.kind === 'interfaceLive') return { label: t('traffic.ref.interfaceLive', { name }), to: '/network/interfaces' };
      if (isFirewall) return { label: t('traffic.ref.thisFirewall', { segment: name }), to: '/network/interfaces' };
      return { label: t('traffic.ref.interface', { name }), to: '/network/interfaces' };
    default:
      return undefined;
  }
}

export function trafficCodeText(rawCode: string, params?: Record<string, string | number>): string {
  const p = (key: string) => (params && params[key] !== undefined ? String(params[key]) : '');
  const code = rawCode.startsWith('verdict.unknown.') ? rawCode.slice('verdict.'.length) : rawCode;
  switch (code) {
    // Ingress
    case 'ingress.enters':
      return t('traffic.ingress.enters', { segment: p('segment'), zone: p('zone') });
    case 'ingress.entersVia':
      return t('traffic.ingress.entersVia', { segment: p('segment'), link: p('link'), zone: p('zone') });

    // Pre-routing NAT
    case 'prerouting.none': return t('traffic.prerouting.none');
    case 'prerouting.skipped': return t('traffic.prerouting.skipped');
    case 'prerouting.noRedirect': return t('traffic.prerouting.noRedirect', { name: p('name') });
    case 'prerouting.oneToOne': return t('traffic.prerouting.oneToOne', { address: p('address') });
    case 'prerouting.oneToOneReflect': return t('traffic.prerouting.oneToOneReflect', { address: p('address') });
    case 'prerouting.redirect': return t('traffic.prerouting.redirect', { address: p('address') });
    case 'prerouting.redirectPort': return t('traffic.prerouting.redirectPort', { address: p('address'), port: p('port') });
    case 'prerouting.redirectDropped': return t('traffic.prerouting.redirectDropped', { name: p('name'), segment: p('segment'), family: p('family') });
    case 'prerouting.reflectRedirect': return t('traffic.prerouting.reflectRedirect', { address: p('address') });
    case 'prerouting.reflectRedirectPort': return t('traffic.prerouting.reflectRedirectPort', { address: p('address'), port: p('port') });
    case 'prerouting.reflectTranslated': return t('traffic.prerouting.reflectTranslated', { endpoint: p('endpoint') });
    case 'prerouting.translated': return t('traffic.prerouting.translated', { endpoint: p('endpoint') });

    // Routing
    case 'routing.broadcast': return t('traffic.routing.broadcast', { segment: p('segment') });
    case 'routing.chain': return t('traffic.routing.chain', { chain: p('chain') });
    case 'routing.connected': return t('traffic.routing.connected', { prefix: p('prefix'), segment: p('segment'), zone: p('zone') });
    case 'routing.default': return t('traffic.routing.default', { segment: p('segment'), zone: p('zone') });
    case 'routing.defaultGateway': return t('traffic.routing.defaultGateway', { segment: p('segment'), gateway: p('gateway'), zone: p('zone') });
    case 'routing.delegated': return t('traffic.routing.delegated', { prefix: p('prefix'), segment: p('segment'), zone: p('zone') });
    case 'routing.delegatedHost': return t('traffic.routing.delegatedHost', { prefix: p('prefix'), hostname: p('hostname'), segment: p('segment'), zone: p('zone') });
    case 'routing.linkLocal': return t('traffic.routing.linkLocal', { from: p('from'), to: p('to') });
    case 'routing.linkLocalDefault': return t('traffic.routing.linkLocalDefault');
    case 'routing.local': return t('traffic.routing.local', { owner: p('owner') });
    case 'routing.multicast': return t('traffic.routing.multicast', { segment: p('segment') });
    case 'routing.noRoute': return t('traffic.routing.noRoute', { family: p('family'), address: p('address') });
    case 'routing.proxyArp': return t('traffic.routing.proxyArp', { address: p('address'), name: p('name'), entry: p('entry') });
    case 'routing.proxyArpTranslated': return t('traffic.routing.proxyArpTranslated', { address: p('address'), name: p('name'), entry: p('entry') });
    case 'routing.proxyNdp': return t('traffic.routing.proxyNdp', { address: p('address'), segment: p('segment'), zone: p('zone') });
    case 'routing.static': return t('traffic.routing.static', { prefix: p('prefix'), segment: p('segment'), zone: p('zone') });
    case 'routing.staticGateway': return t('traffic.routing.staticGateway', { prefix: p('prefix'), segment: p('segment'), gateway: p('gateway'), zone: p('zone') });
    case 'routing.unreachable': return t('traffic.routing.unreachable', { prefix: p('prefix'), label: p('label'), segment: p('segment') });

    // Filter
    case 'filter.crowdsecInbound': return t('traffic.filter.crowdsecInbound');
    case 'filter.crowdsecOutbound': return t('traffic.filter.crowdsecOutbound');
    case 'filter.crowdsecOutboundRst': return t('traffic.filter.crowdsecOutboundRst');
    case 'filter.defaultPolicy': return t('traffic.filter.defaultPolicy', { chain: p('chain') });
    case 'filter.dhcp4': return t('traffic.filter.dhcp4', { segment: p('segment') });
    case 'filter.dhcp6': return t('traffic.filter.dhcp6', { segment: p('segment') });
    case 'filter.dhcp6Client': return t('traffic.filter.dhcp6Client');
    case 'filter.management': return t('traffic.filter.management', { segment: p('segment'), port: p('port') });
    case 'filter.managementRefused': return t('traffic.filter.managementRefused', { segment: p('segment'), port: p('port') });
    case 'filter.mld': return t('traffic.filter.mld', { type: p('type') });
    case 'filter.ndp': return t('traffic.filter.ndp', { type: p('type') });
    case 'filter.noManagementForward': return t('traffic.filter.noManagementForward');
    case 'filter.noManagementInput': return t('traffic.filter.noManagementInput');
    case 'filter.pfbDenyInbound': return t('traffic.filter.pfbDenyInbound', { name: p('name') });
    case 'filter.pfbDenyOutbound': return t('traffic.filter.pfbDenyOutbound', { name: p('name') });
    case 'filter.pfbDenyOutboundRst': return t('traffic.filter.pfbDenyOutboundRst', { name: p('name') });
    case 'filter.pfbPermit': return t('traffic.filter.pfbPermit', { name: p('name') });
    case 'filter.portForwardAuto': return t('traffic.filter.portForwardAuto', { name: p('name') });
    case 'filter.rule': return t('traffic.filter.rule', { number: p('number'), name: p('name'), action: ruleActionText(p('action')) });
    case 'filter.ruleLogged': return t('traffic.filter.ruleLogged', { number: p('number'), name: p('name'), action: ruleActionText(p('action')) });

    // Post-routing NAT
    case 'postrouting.hairpin': return t('traffic.postrouting.hairpin', { address: p('address'), segment: p('segment') });
    case 'postrouting.none': return t('traffic.postrouting.none');
    case 'postrouting.note': return t('traffic.postrouting.note', { segment: p('segment') });
    case 'postrouting.oneToOne': return t('traffic.postrouting.oneToOne', { address: p('address') });
    case 'postrouting.outbound': return t('traffic.postrouting.outbound', { address: p('address'), segment: p('segment') });
    case 'postrouting.outboundDynamic': return t('traffic.postrouting.outboundDynamic', { segment: p('segment') });
    case 'postrouting.outboundDynamicDetail': return t('traffic.postrouting.outboundDynamicDetail', { src: p('src'), segment: p('segment') });

    // Verdicts
    case 'verdict.coreUnavailable': return t('traffic.verdict.coreUnavailable');
    case 'verdict.delivered': return t('traffic.verdict.delivered');
    case 'verdict.deliveredLogged': return t('traffic.verdict.deliveredLogged');
    case 'verdict.dnsBlocked': return t('traffic.verdict.dnsBlocked', { target: p('target') });
    case 'verdict.dnsNoAddress': return t('traffic.verdict.dnsNoAddress', { qtype: p('qtype'), target: p('target') });
    case 'verdict.dnsNotResolved': return t('traffic.verdict.dnsNotResolved', { target: p('target') });
    case 'verdict.dnsUnknown': return t('traffic.verdict.dnsUnknown', { target: p('target') });
    case 'verdict.dropped': return t('traffic.verdict.dropped');
    case 'verdict.droppedLogged': return t('traffic.verdict.droppedLogged');
    case 'verdict.forwarded': return t('traffic.verdict.forwarded', { segment: p('segment') });
    case 'verdict.forwardedLogged': return t('traffic.verdict.forwardedLogged', { segment: p('segment') });
    case 'verdict.ingressDisabled': return t('traffic.verdict.ingressDisabled', { name: p('name') });
    case 'verdict.linkLocal': return t('traffic.verdict.linkLocal');
    case 'verdict.noRoute': return t('traffic.verdict.noRoute');
    case 'verdict.proxyArp': return t('traffic.verdict.proxyArp');
    case 'verdict.proxyArpTranslated': return t('traffic.verdict.proxyArpTranslated');
    case 'verdict.redirectDropped': return t('traffic.verdict.redirectDropped', { segment: p('segment'), family: p('family') });
    case 'verdict.rejected': return t('traffic.verdict.rejected');
    case 'verdict.rejectedLogged': return t('traffic.verdict.rejectedLogged');
    case 'verdict.rejectedRst': return t('traffic.verdict.rejectedRst');
    case 'verdict.rejectedRstLogged': return t('traffic.verdict.rejectedRstLogged');
    case 'verdict.targetsTruncated': return t('traffic.verdict.targetsTruncated', { limit: p('limit') });
    case 'verdict.unreachable': return t('traffic.verdict.unreachable', { prefix: p('prefix') });

    // Unknown reasons (also used for verdict.unknown.*)
    case 'unknown.address': return t('traffic.unknown.address');
    case 'unknown.coreUnavailable': return t('traffic.unknown.coreUnavailable');
    case 'unknown.dynamicAlias': return t('traffic.unknown.dynamicAlias');
    case 'unknown.generic': return t('traffic.unknown.generic');
    case 'unknown.notApplied': return t('traffic.unknown.notApplied');
    case 'unknown.port': return t('traffic.unknown.port');
    case 'unknown.redirectDynamic': return t('traffic.unknown.redirectDynamic', { segment: p('segment'), family: p('family') });
    case 'unknown.savedDiffers': return t('traffic.unknown.savedDiffers');
    case 'unknown.setsUnknown': return t('traffic.unknown.setsUnknown');
    case 'unknown.sourcePort': return t('traffic.unknown.sourcePort');
    case 'unknown.unreadable': return t('traffic.unknown.unreadable');
    case 'unknown.updatePending': return t('traffic.unknown.updatePending');
    case 'unknown.vpn': return t('traffic.unknown.vpn');

    // Warnings
    case 'warning.delegatedInferred': return t('traffic.warning.delegatedInferred', { prefix: p('prefix') });
    case 'warning.dynamicUplink': return t('traffic.warning.dynamicUplink', { segment: p('segment'), family: p('family') });
    case 'warning.ingressDisabled': return t('traffic.warning.ingressDisabled', { name: p('name') });
    case 'warning.leasesUnavailable': return t('traffic.warning.leasesUnavailable', { address: p('address'), prefix: p('prefix') });
    case 'warning.liveDns': return t('traffic.warning.liveDns');
    case 'warning.liveDynamic': return t('traffic.warning.liveDynamic');
    case 'warning.multipleUplinks': return t('traffic.warning.multipleUplinks', { family: p('family'), uplinks: p('uplinks'), segment: p('segment') });
    case 'warning.noManagement': return t('traffic.warning.noManagement');
    case 'warning.poolsUnavailable': return t('traffic.warning.poolsUnavailable');
    case 'warning.scheduleActive': return t('traffic.warning.scheduleActive', { number: p('number'), name: p('name'), schedule: p('schedule') });
    case 'warning.scheduleOver': return t('traffic.warning.scheduleOver', { number: p('number'), name: p('name'), schedule: p('schedule') });
    case 'warning.scheduleUnknown': return t('traffic.warning.scheduleUnknown', { number: p('number'), name: p('name'), schedule: p('schedule'), zone: p('zone') });
    case 'warning.sourceIsFirewall': return t('traffic.warning.sourceIsFirewall', { address: p('address') });
    case 'warning.targetsTruncated': return t('traffic.warning.targetsTruncated', { limit: p('limit') });

    // DNS (pfB-DNS)
    case 'dns.coreUnavailable': return t('traffic.dns.coreUnavailable', { target: p('target') });
    case 'dns.unknown': return t('traffic.dns.unknown');
    case 'dns.access.allowed': return t('traffic.dns.access.allowed');
    case 'dns.access.denied': return t('traffic.dns.access.denied');
    case 'dns.access.listenerNeeded': return t('traffic.dns.access.listenerNeeded');
    case 'dns.access.noClient': return t('traffic.dns.access.noClient');
    case 'dns.access.notServing': return t('traffic.dns.access.notServing');
    case 'dns.access.refused': return t('traffic.dns.access.refused');
    case 'dns.ownAnswer.answered': return t('traffic.dns.ownAnswer.answered');
    case 'dns.ownAnswer.listenerNeeded': return t('traffic.dns.ownAnswer.listenerNeeded');
    case 'dns.ownAnswer.none': return t('traffic.dns.ownAnswer.none');
    case 'dns.clients.blockingOff': return t('traffic.dns.clients.blockingOff');
    case 'dns.clients.bypassed': return t('traffic.dns.clients.bypassed');
    case 'dns.clients.dnsblOff': return t('traffic.dns.clients.dnsblOff');
    case 'dns.clients.macUnknown': return t('traffic.dns.clients.macUnknown');
    case 'dns.clients.noClient': return t('traffic.dns.clients.noClient');
    case 'dns.clients.noSnapshot': return t('traffic.dns.clients.noSnapshot');
    case 'dns.clients.policies': return t('traffic.dns.clients.policies');
    case 'dns.layers.block': return t('traffic.dns.layers.block');
    case 'dns.layers.blockingOff': return t('traffic.dns.layers.blockingOff');
    case 'dns.layers.bypass': return t('traffic.dns.layers.bypass');
    case 'dns.layers.bypassed': return t('traffic.dns.layers.bypassed');
    case 'dns.layers.controlCommand': return t('traffic.dns.layers.controlCommand');
    case 'dns.layers.dnsblOff': return t('traffic.dns.layers.dnsblOff');
    case 'dns.layers.idnAlert': return t('traffic.dns.layers.idnAlert');
    case 'dns.layers.listed': return t('traffic.dns.layers.listed');
    case 'dns.layers.noMatch': return t('traffic.dns.layers.noMatch');
    case 'dns.layers.noSnapshot': return t('traffic.dns.layers.noSnapshot');
    case 'dns.layers.noaaaa': return t('traffic.dns.layers.noaaaa');
    case 'dns.layers.permit': return t('traffic.dns.layers.permit');
    case 'dns.layers.safesearch': return t('traffic.dns.layers.safesearch');
    case 'dns.resolution.answered': return t('traffic.dns.resolution.answered');
    case 'dns.resolution.local': return t('traffic.dns.resolution.local');
    case 'dns.resolution.noAnswer': return t('traffic.dns.resolution.noAnswer');
    case 'dns.resolution.notNeeded': return t('traffic.dns.resolution.notNeeded');
    case 'dns.resolution.rcode': return t('traffic.dns.resolution.rcode');
    case 'dns.resolution.resolveOff': return t('traffic.dns.resolution.resolveOff');
    case 'dns.resolution.timeout': return t('traffic.dns.resolution.timeout');
    case 'dns.cname.block': return t('traffic.dns.cname.block');
    case 'dns.cname.decidedBefore': return t('traffic.dns.cname.decidedBefore');
    case 'dns.cname.dnsblOff': return t('traffic.dns.cname.dnsblOff');
    case 'dns.cname.idnAlert': return t('traffic.dns.cname.idnAlert');
    case 'dns.cname.listed': return t('traffic.dns.cname.listed');
    case 'dns.cname.loop': return t('traffic.dns.cname.loop');
    case 'dns.cname.noCname': return t('traffic.dns.cname.noCname');
    case 'dns.cname.noMatch': return t('traffic.dns.cname.noMatch');
    case 'dns.cname.noSnapshot': return t('traffic.dns.cname.noSnapshot');
    case 'dns.cname.noaaaa': return t('traffic.dns.cname.noaaaa');
    case 'dns.cname.notJudged': return t('traffic.dns.cname.notJudged');
    case 'dns.cname.notResolved': return t('traffic.dns.cname.notResolved');
    case 'dns.cname.permit': return t('traffic.dns.cname.permit');
    case 'dns.cname.safesearch': return t('traffic.dns.cname.safesearch');
    case 'dns.cname.tooLong': return t('traffic.dns.cname.tooLong');
    case 'dns.cname.validationOff': return t('traffic.dns.cname.validationOff');
    case 'dns.answer.answered': return t('traffic.dns.answer.answered');
    case 'dns.answer.blocked': return t('traffic.dns.answer.blocked');
    case 'dns.answer.noReply': return t('traffic.dns.answer.noReply');
    case 'dns.answer.nodata': return t('traffic.dns.answer.nodata');
    case 'dns.answer.nxdomain': return t('traffic.dns.answer.nxdomain');
    case 'dns.answer.rcode': return t('traffic.dns.answer.rcode');
    case 'dns.answer.redirected': return t('traffic.dns.answer.redirected');
    case 'dns.answer.refused': return t('traffic.dns.answer.refused');
    case 'dns.answer.unknown': return t('traffic.dns.answer.unknown');

    default:
      return t('traffic.unknown.generic');
  }
}

export function noteText(note: TrafficNote): string {
  return trafficCodeText(note.code, note.params);
}

export function stepDetail(step: TrafficStep): string | undefined {
  const parts: string[] = [];
  if (step.tuple) parts.push(step.tuple);
  if (step.noteCode) parts.push(trafficCodeText(step.noteCode, step.noteParams));
  const p = step.params;
  if (p) {
    const keys: string[] = [];
    if (step.stage === 'filter') keys.push('entry', 'feeds', 'country');
    if (step.status === 'unknown') keys.push('list', 'alias');
    if (step.stage === 'dns') keys.push('rcode', 'addresses', 'chain', 'rule', 'feed', 'match');
    for (const key of keys) {
      const value = p[key];
      if (typeof value === 'string' && value) parts.push(value);
    }
  }
  return parts.length > 0 ? parts.join(' · ') : undefined;
}
