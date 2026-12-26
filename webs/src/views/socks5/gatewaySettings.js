const defaultConfig = {
  enabled: false,
  listenAddress: '127.0.0.1',
  port: 1080,
  username: '',
  hasPassword: false,
  maskedPassword: '',
  nodeId: 0,
  selection: 'best',
  requireAuth: true,
  maxAttempts: 1,
  dialTimeoutSeconds: 30,
  failureCooldownSeconds: 0,
  specificFallback: false,
  maxConnections: 256,
  maxConnectionsPerClient: 32,
  idleTimeoutSeconds: 600,
  maxConnectionDurationSeconds: 0,
  stickySessionEnabled: false,
  stickySessionMode: 'client_ip',
  stickySessionTtlSeconds: 1800,
  publicHost: '',
  respectNodeDialer: false,
  healthCheckEnabled: false,
  healthCheckIntervalSeconds: 60,
  healthCheckTimeoutSeconds: 5,
  candidateGroups: [],
  candidateSources: [],
  candidateProtocols: [],
  candidateCountries: [],
  candidateTags: []
};

export function settingsDraft(settings) {
  const config = Object.fromEntries(Object.keys(defaultConfig).map((key) => [key, settings[key] ?? defaultConfig[key]]));
  return { ...config, password: '', clearPassword: false };
}

export function settingsPayload(form) {
  return {
    enabled: Boolean(form.enabled),
    listenAddress: form.listenAddress.trim(),
    port: Number(form.port) || 1080,
    username: form.username.trim(),
    password: form.password,
    clearPassword: Boolean(form.clearPassword),
    nodeId: Number(form.nodeId) || 0,
    selection: form.selection,
    requireAuth: Boolean(form.requireAuth),
    maxAttempts: Number(form.maxAttempts) || 1,
    dialTimeoutSeconds: Number(form.dialTimeoutSeconds) || 30,
    failureCooldownSeconds: Number(form.failureCooldownSeconds) || 0,
    specificFallback: Boolean(form.specificFallback),
    maxConnections: Number(form.maxConnections) || 256,
    maxConnectionsPerClient: Number(form.maxConnectionsPerClient) || 32,
    idleTimeoutSeconds: Number(form.idleTimeoutSeconds) || 0,
    maxConnectionDurationSeconds: Number(form.maxConnectionDurationSeconds) || 0,
    stickySessionEnabled: Boolean(form.stickySessionEnabled),
    stickySessionMode: form.stickySessionMode,
    stickySessionTtlSeconds: Number(form.stickySessionTtlSeconds) || 1800,
    publicHost: (form.publicHost || '').trim(),
    respectNodeDialer: Boolean(form.respectNodeDialer),
    healthCheckEnabled: Boolean(form.healthCheckEnabled),
    healthCheckIntervalSeconds: Number(form.healthCheckIntervalSeconds) || 60,
    healthCheckTimeoutSeconds: Number(form.healthCheckTimeoutSeconds) || 5,
    candidateGroups: Array.isArray(form.candidateGroups) ? form.candidateGroups : [],
    candidateSources: Array.isArray(form.candidateSources) ? form.candidateSources : [],
    candidateProtocols: Array.isArray(form.candidateProtocols) ? form.candidateProtocols : [],
    candidateCountries: Array.isArray(form.candidateCountries) ? form.candidateCountries : [],
    candidateTags: Array.isArray(form.candidateTags) ? form.candidateTags : []
  };
}

export const numericFields = {
  maxConnections: { tab: 'listeners', section: 'limits', min: 1, max: 10000 },
  maxConnectionsPerClient: { tab: 'listeners', section: 'limits', min: 1, max: 10000 },
  idleTimeoutSeconds: { tab: 'listeners', section: 'limits', min: 0, max: 86400 },
  maxConnectionDurationSeconds: { tab: 'listeners', section: 'limits', min: 0, max: 604800 },
  maxAttempts: { tab: 'routing', section: 'advancedRouting', min: 1, max: 5 },
  dialTimeoutSeconds: { tab: 'routing', section: 'advancedRouting', min: 1, max: 120 },
  failureCooldownSeconds: { tab: 'routing', section: 'advancedRouting', min: 0, max: 3600 },
  stickySessionTtlSeconds: { tab: 'routing', section: 'advancedRouting', min: 60, max: 604800 },
  healthCheckIntervalSeconds: { tab: 'monitor', section: 'probeSettings', min: 10, max: 3600 },
  healthCheckTimeoutSeconds: { tab: 'monitor', section: 'probeSettings', min: 1, max: 30 }
};

export const ENCRYPTED_PROTOCOL_LIST = ['vless', 'vless_ws', 'shadowsocks', 'hysteria2', 'trojan', 'vmess', 'tuic', 'anytls'];
export const LOCAL_PROTOCOL_LIST = ['mixed', 'socks5', 'http'];
export const ALL_GATEWAY_PROTOCOLS = [...ENCRYPTED_PROTOCOL_LIST, ...LOCAL_PROTOCOL_LIST];

export const ENCRYPTED_PROTOCOLS = new Set(ENCRYPTED_PROTOCOL_LIST);

export const GATEWAY_PROTOCOL_META = {
  vless: {
    transports: ['tcp'],
    defaultPort: 1443,
    quickRelayPort: 1443,
    udpMode: 'tunnel',
    badge: 'certFree'
  },
  vless_ws: {
    transports: ['tcp'],
    defaultPort: 2053,
    quickRelayPort: 12053,
    udpMode: 'tunnel',
    defaultWsPath: '/ws',
    badge: 'cdnReady'
  },
  shadowsocks: {
    transports: ['tcp', 'udp'],
    defaultPort: 8388,
    quickRelayPort: 18388,
    udpMode: 'native',
    badge: 'ss2022'
  },
  hysteria2: {
    transports: ['udp'],
    defaultPort: 8443,
    quickRelayPort: 18443,
    udpMode: 'native',
    badge: 'udpFast'
  },
  trojan: {
    transports: ['tcp'],
    defaultPort: 2443,
    quickRelayPort: 12443,
    udpMode: 'tunnel',
    defaultWsPath: '/trojan',
    badge: 'tlsCompat'
  },
  vmess: {
    transports: ['tcp'],
    defaultPort: 3443,
    quickRelayPort: 13443,
    udpMode: 'tunnel',
    defaultWsPath: '/vmess',
    badge: 'wsCompat'
  },
  tuic: {
    transports: ['udp'],
    defaultPort: 9443,
    quickRelayPort: 19443,
    udpMode: 'native',
    badge: 'quicUdp'
  },
  anytls: {
    transports: ['tcp'],
    defaultPort: 7443,
    quickRelayPort: 17443,
    udpMode: 'tunnel',
    badge: 'antiDetect'
  },
  mixed: {
    transports: ['tcp'],
    defaultPort: 7890,
    udpMode: 'none'
  },
  socks5: {
    transports: ['tcp'],
    defaultPort: 1080,
    udpMode: 'none'
  },
  http: {
    transports: ['tcp'],
    defaultPort: 8080,
    udpMode: 'none'
  }
};

const UDP_CHIP_COLOR_BY_MODE = {
  native: 'success',
  tunnel: 'info'
};

export function getUdpChipColor(udpMode) {
  return UDP_CHIP_COLOR_BY_MODE[udpMode] ?? 'default';
}

export function getDefaultWsPath(protocol) {
  return GATEWAY_PROTOCOL_META[String(protocol || '').toLowerCase()]?.defaultWsPath || '/ws';
}

export function isEncryptedProtocol(protocol) {
  return ENCRYPTED_PROTOCOLS.has(String(protocol || '').toLowerCase());
}

export function getListenerTransports(protocol, protocolOptions) {
  const key = String(protocol || 'socks5').toLowerCase();
  if (key === 'shadowsocks') {
    return protocolOptions?.udpEnabled === false ? ['tcp'] : ['tcp', 'udp'];
  }
  return GATEWAY_PROTOCOL_META[key]?.transports || ['tcp'];
}

export function getListenerUdpCapability(listenerOrProtocol, protocolOptions) {
  if (listenerOrProtocol && typeof listenerOrProtocol === 'object') {
    if (listenerOrProtocol.udpMode) {
      return {
        supportsUdp: listenerOrProtocol.udpMode !== 'none',
        udpMode: listenerOrProtocol.udpMode
      };
    }
    return getListenerUdpCapability(listenerOrProtocol.protocol, listenerOrProtocol.protocolOptions);
  }
  const key = String(listenerOrProtocol || 'socks5').toLowerCase();
  if (key === 'shadowsocks') {
    const enabled = protocolOptions?.udpEnabled !== false;
    return { supportsUdp: enabled, udpMode: enabled ? 'native' : 'none' };
  }
  const mode = GATEWAY_PROTOCOL_META[key]?.udpMode || 'none';
  return { supportsUdp: mode !== 'none', udpMode: mode };
}

export function requiresSharedCredentials(settings, listeners = []) {
  const enabledListeners = Array.isArray(listeners) ? listeners.filter((item) => item.enabled) : [];
  if (enabledListeners.length > 0 && enabledListeners.every((item) => isEncryptedProtocol(item.protocol))) {
    return false;
  }
  const hasLegacyRequiringAuth = enabledListeners.some(
    (listener) => !isEncryptedProtocol(listener.protocol) && Boolean(listener.requireAuth ?? settings.requireAuth)
  );
  if (enabledListeners.length > 0) return hasLegacyRequiringAuth;
  return Boolean(settings.requireAuth);
}

export function validateSettings(form, listeners) {
  const specific = form.selection === 'specific';
  if (specific && Number(form.nodeId) <= 0) {
    return { tab: 'routing', field: 'nodeId', message: 'form.nodeRequired' };
  }
  if (form.enabled && requiresSharedCredentials(form, listeners)) {
    if (!form.username.trim()) return { tab: 'auth', field: 'username', message: 'page.validation.username' };
    if (form.clearPassword || (!form.password && !form.hasPassword)) {
      return { tab: 'auth', field: form.clearPassword ? 'clearPassword' : 'password', message: 'page.validation.password' };
    }
  }
  for (const field of ['username', 'password']) {
    if (new TextEncoder().encode(form[field]).length > 255) {
      return { tab: 'auth', field, message: 'page.validation.credentialLength' };
    }
  }
  if (form.stickySessionEnabled && form.stickySessionMode === 'username' && !form.requireAuth) {
    return { tab: 'auth', field: 'requireAuth', message: 'form.stickySessionUsernameAuthRequired' };
  }
  for (const [field, { tab, section, min, max }] of Object.entries(numericFields)) {
    const value = Number(form[field]);
    if (form[field] === '' || !Number.isInteger(value) || value < min || value > max) {
      return { tab, section, field, message: 'page.validation.range', params: { min, max } };
    }
  }
  if (Number(form.maxConnectionsPerClient) > Number(form.maxConnections)) {
    return { tab: 'listeners', section: 'limits', field: 'maxConnectionsPerClient', message: 'page.validation.clientLimit' };
  }
  if (specific && form.specificFallback && Number(form.maxAttempts) < 2) {
    return { tab: 'routing', section: 'advancedRouting', field: 'maxAttempts', message: 'page.validation.fallbackAttempts' };
  }
  return null;
}

export function gatewayInputId(field) {
  return `proxy-gateway-${field}`;
}
