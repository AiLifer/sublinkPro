import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { QRCodeSVG } from 'qrcode.react';

import Alert from '@mui/material/Alert';
import Box from '@mui/material/Box';
import Button from '@mui/material/Button';
import ButtonBase from '@mui/material/ButtonBase';
import Card from '@mui/material/Card';
import CardContent from '@mui/material/CardContent';
import CardHeader from '@mui/material/CardHeader';
import Chip from '@mui/material/Chip';
import Dialog from '@mui/material/Dialog';
import DialogActions from '@mui/material/DialogActions';
import DialogContent from '@mui/material/DialogContent';
import DialogTitle from '@mui/material/DialogTitle';
import Divider from '@mui/material/Divider';
import FormControl from '@mui/material/FormControl';
import FormControlLabel from '@mui/material/FormControlLabel';
import FormHelperText from '@mui/material/FormHelperText';
import InputAdornment from '@mui/material/InputAdornment';
import InputLabel from '@mui/material/InputLabel';
import MenuItem from '@mui/material/MenuItem';
import Select from '@mui/material/Select';
import Stack from '@mui/material/Stack';
import Switch from '@mui/material/Switch';
import TextField from '@mui/material/TextField';
import Tooltip from '@mui/material/Tooltip';
import Typography from '@mui/material/Typography';
import AutoFixHighOutlined from '@mui/icons-material/AutoFixHighOutlined';
import ContentCopy from '@mui/icons-material/ContentCopy';
import QrCode2Outlined from '@mui/icons-material/QrCode2Outlined';

import {
  createSocks5Listener,
  deleteSocks5Listener,
  generateGatewayKey,
  getGatewayListenerLinks,
  getSocks5Accounts,
  getSocks5Listeners,
  getSocks5RoutingProfiles,
  updateSocks5Listener
} from 'api/proxyGateway';
import { copyText } from 'utils/clipboard';
import {
  ALL_GATEWAY_PROTOCOLS,
  ENCRYPTED_PROTOCOL_LIST,
  GATEWAY_PROTOCOL_META,
  LOCAL_PROTOCOL_LIST,
  getDefaultWsPath,
  getListenerTransports,
  getListenerUdpCapability,
  getUdpChipColor,
  isEncryptedProtocol
} from '../gatewaySettings';

const SS_CIPHERS = ['2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm', 'aes-256-gcm', 'aes-128-gcm', 'chacha20-ietf-poly1305'];
const REALITY_DEST_PRESETS = ['www.microsoft.com:443', 'www.apple.com:443', 'aws.amazon.com:443', 'www.cloudflare.com:443'];
const TLS_BACKED_PROTOCOLS = new Set(['hysteria2', 'vless_ws', 'trojan', 'vmess', 'tuic', 'anytls']);
const CF_HTTPS_PORTS = new Set([443, 2053, 2083, 2087, 2096, 8443]);
const CF_HTTP_PORTS = new Set([80, 8080, 8880, 2052, 2082, 2086, 2095]);
const DEFAULT_WS_EARLY_DATA_HEADER = 'Sec-WebSocket-Protocol';

const emptyProtocolOptions = {
  realityDest: 'www.microsoft.com:443',
  realityServerNamesText: 'www.microsoft.com',
  realityPrivateKey: '',
  realityPublicKey: '',
  realityShortIdsText: '',
  realityFingerprint: 'chrome',
  vlessFlow: 'xtls-rprx-vision',
  hasRealityKey: false,
  cipher: '2022-blake3-aes-128-gcm',
  serverPassword: '',
  hasServerPassword: false,
  udpEnabled: true,
  tlsMode: 'self_signed',
  tlsCertificate: '',
  tlsPrivateKey: '',
  tlsSni: 'bing.com',
  certFingerprint: '',
  disableCertPin: false,
  allowInsecure: true,
  obfs: '',
  obfsPassword: '',
  hasObfsPassword: false,
  clearObfsPassword: false,
  upMbps: 0,
  downMbps: 0,
  masquerade: '',
  transport: 'tcp',
  wsPath: '/ws',
  wsHost: '',
  wsMaxEarlyData: 2048,
  wsEarlyDataHeader: DEFAULT_WS_EARLY_DATA_HEADER,
  congestionControl: 'bbr',
  udpRelayMode: 'native',
  alpnText: 'h3',
  paddingScheme: '',
  hasTlsKey: false
};

const emptyListener = {
  id: '',
  protocol: 'vless',
  enabled: true,
  listenAddress: '0.0.0.0',
  port: 1443,
  publicHost: '',
  publicPort: '',
  nodeNamePrefix: '',
  defaultProfileId: 'default',
  requireAuthMode: 'inherit',
  allowedAccountIds: [],
  protocolOptions: emptyProtocolOptions
};

function resolveRequireAuthPayload(encrypted, requireAuthMode) {
  if (encrypted) return true;
  if (requireAuthMode === 'inherit') return null;
  return requireAuthMode === 'required';
}

function isValidSS2022KeyForCipher(cipher, rawKey) {
  const trimmed = String(rawKey || '').trim();
  if (!trimmed || !String(cipher || '').startsWith('2022-')) return true;
  const expectedBytes = String(cipher).includes('256') ? 32 : 16;
  try {
    const decoded = window.atob(trimmed);
    return decoded.length === expectedBytes;
  } catch {
    return false;
  }
}

function defaultProtocolOptionsFor(protocol) {
  switch (protocol) {
    case 'vmess':
      return {
        tlsMode: 'none',
        tlsSni: '',
        allowInsecure: false,
        transport: 'ws',
        wsPath: getDefaultWsPath('vmess'),
        wsHost: '',
        wsMaxEarlyData: 2048,
        wsEarlyDataHeader: DEFAULT_WS_EARLY_DATA_HEADER
      };
    case 'trojan':
      return {
        tlsMode: 'self_signed',
        tlsSni: 'bing.com',
        allowInsecure: true,
        transport: 'tcp',
        wsPath: getDefaultWsPath('trojan'),
        wsHost: '',
        wsMaxEarlyData: 2048,
        wsEarlyDataHeader: DEFAULT_WS_EARLY_DATA_HEADER
      };
    case 'vless_ws':
      return {
        tlsMode: 'self_signed',
        tlsSni: 'bing.com',
        allowInsecure: true,
        transport: 'ws',
        wsPath: getDefaultWsPath('vless_ws'),
        wsHost: '',
        wsMaxEarlyData: 2048,
        wsEarlyDataHeader: DEFAULT_WS_EARLY_DATA_HEADER,
        vlessFlow: 'xtls-rprx-vision',
        realityFingerprint: 'chrome'
      };
    case 'tuic':
      return {
        tlsMode: 'self_signed',
        tlsSni: 'bing.com',
        allowInsecure: true,
        congestionControl: 'bbr',
        udpRelayMode: 'native',
        alpnText: 'h3'
      };
    case 'anytls':
      return { tlsMode: 'self_signed', tlsSni: 'bing.com', allowInsecure: true, paddingScheme: '' };
    case 'hysteria2':
      return { tlsMode: 'self_signed', tlsSni: 'bing.com', allowInsecure: true };
    default:
      return {};
  }
}

function listenerForm(listener) {
  if (!listener) {
    return { ...emptyListener, initialProtocol: '', protocolOptions: { ...emptyProtocolOptions, initialTlsMode: '' } };
  }
  const opts = listener.protocolOptions || {};
  const proto = listener.protocol || 'socks5';
  const protoDefaults = defaultProtocolOptionsFor(proto);
  const rawTlsMode = opts.tlsMode || protoDefaults.tlsMode || 'self_signed';
  const resolvedTlsMode = proto === 'vmess' && rawTlsMode === 'self_signed' ? 'none' : rawTlsMode;
  let resolvedTlsSni = '';
  if (resolvedTlsMode !== 'none') {
    resolvedTlsSni = opts.tlsSni ?? (resolvedTlsMode === 'self_signed' ? 'bing.com' : '');
  }
  const resolvedAllowInsecure =
    proto === 'tuic' && resolvedTlsMode === 'self_signed' ? true : (opts.allowInsecure ?? resolvedTlsMode === 'self_signed');
  return {
    ...emptyListener,
    ...listener,
    initialProtocol: proto,
    protocol: proto,
    publicHost: listener.publicHost || '',
    publicPort: listener.publicPort ? String(listener.publicPort) : '',
    nodeNamePrefix: listener.nodeNamePrefix || '',
    allowedAccountIds: Array.isArray(listener.allowedAccountIds) ? listener.allowedAccountIds : [],
    requireAuthMode: listener.requireAuth === true ? 'required' : listener.requireAuth === false ? 'disabled' : 'inherit',
    protocolOptions: {
      ...emptyProtocolOptions,
      ...protoDefaults,
      ...opts,
      tlsMode: resolvedTlsMode,
      initialTlsMode: resolvedTlsMode,
      tlsSni: resolvedTlsSni,
      realityServerNamesText: Array.isArray(opts.realityServerNames) ? opts.realityServerNames.join(', ') : '',
      realityShortIdsText: Array.isArray(opts.realityShortIds) ? opts.realityShortIds.join(', ') : '',
      alpnText: Array.isArray(opts.alpn) && opts.alpn.length > 0 ? opts.alpn.join(', ') : protoDefaults.alpnText || 'h3',
      realityPrivateKey: '',
      serverPassword: '',
      tlsCertificate: '',
      tlsPrivateKey: '',
      obfsPassword: '',
      clearObfsPassword: false,
      udpEnabled: opts.udpEnabled !== false,
      disableCertPin: Boolean(opts.disableCertPin),
      allowInsecure: resolvedAllowInsecure,
      wsMaxEarlyData: opts.wsMaxEarlyData ?? 0,
      wsEarlyDataHeader: opts.wsEarlyDataHeader || DEFAULT_WS_EARLY_DATA_HEADER,
      upMbps: opts.upMbps || 0,
      downMbps: opts.downMbps || 0
    }
  };
}

function splitCsv(text) {
  return String(text || '')
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function errorMessage(t, error) {
  const response = error.response?.data;
  if (response?.i18nKey) return t(response.i18nKey, response.i18nParams || {});
  return response?.msg || error.message;
}

export default function Socks5Listeners({ showMessage, onChanged, statusListeners, globalPublicHost }) {
  const { t } = useTranslation();
  const [listeners, setListeners] = useState([]);
  const [profiles, setProfiles] = useState([]);
  const [accounts, setAccounts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [deleting, setDeleting] = useState('');
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editingID, setEditingID] = useState('');
  const [form, setForm] = useState(listenerForm());
  const [saving, setSaving] = useState(false);
  const [generating, setGenerating] = useState('');
  const dialogSessionRef = useRef(0);
  const linksRequestRef = useRef(0);

  // Links & QR export modal
  const [linksDialog, setLinksDialog] = useState({ open: false, listener: null, loading: false, nodes: [], error: '', selectedNode: null });

  const load = useCallback(async () => {
    setLoading(true);
    setLoadError('');
    try {
      const [listenersResponse, profilesResponse, accountsResponse] = await Promise.all([
        getSocks5Listeners(),
        getSocks5RoutingProfiles(),
        getSocks5Accounts()
      ]);
      setListeners(Array.isArray(listenersResponse.data) ? listenersResponse.data : []);
      setProfiles(Array.isArray(profilesResponse.data) ? profilesResponse.data : []);
      setAccounts(Array.isArray(accountsResponse.data) ? accountsResponse.data : []);
    } catch (error) {
      setLoadError(errorMessage(t, error));
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => {
    load();
  }, [load]);

  const enabledAccounts = useMemo(() => accounts.filter((item) => item.enabled), [accounts]);
  const allowedAccountOptions = useMemo(() => {
    const map = new Map(enabledAccounts.map((item) => [item.id, { id: item.id, account: item, unavailable: false }]));
    for (const id of form.allowedAccountIds) {
      if (!map.has(id)) {
        const existing = accounts.find((item) => item.id === id) || null;
        map.set(id, { id, account: existing, unavailable: true });
      }
    }
    return Array.from(map.values());
  }, [enabledAccounts, form.allowedAccountIds, accounts]);

  const openCreate = () => {
    dialogSessionRef.current += 1;
    setGenerating('');
    setEditingID('');
    setForm(listenerForm());
    setDialogOpen(true);
  };

  const openEdit = (listener) => {
    dialogSessionRef.current += 1;
    setGenerating('');
    setEditingID(listener.id);
    setForm(listenerForm(listener));
    setDialogOpen(true);
  };

  const closeEditorDialog = () => {
    if (saving) return;
    dialogSessionRef.current += 1;
    setGenerating('');
    setDialogOpen(false);
  };

  const closeLinksDialog = () => {
    linksRequestRef.current += 1;
    setLinksDialog((prev) => ({ ...prev, open: false, loading: false }));
  };

  const updateOpts = (patch) => {
    setForm((previous) => ({
      ...previous,
      protocolOptions: { ...previous.protocolOptions, ...patch }
    }));
  };

  const handleProtocolChange = (nextProtocol) => {
    setForm((previous) => {
      if (nextProtocol === previous.protocol) return previous;
      const encrypted = isEncryptedProtocol(nextProtocol);
      const nextListen = !editingID ? (encrypted ? '0.0.0.0' : '127.0.0.1') : previous.listenAddress;
      const nextPort = !editingID ? GATEWAY_PROTOCOL_META[nextProtocol]?.defaultPort || previous.port : previous.port;
      return {
        ...previous,
        protocol: nextProtocol,
        listenAddress: nextListen,
        port: nextPort,
        protocolOptions: {
          ...previous.protocolOptions,
          ...defaultProtocolOptionsFor(nextProtocol),
          tlsCertificate: '',
          tlsPrivateKey: '',
          certFingerprint: ''
        }
      };
    });
  };

  const handleKeygen = async (type) => {
    const session = dialogSessionRef.current;
    const requestedProtocol = form.protocol;
    const requestedCipher = form.protocolOptions.cipher;
    const requestedTlsMode = form.protocolOptions.tlsMode || 'self_signed';
    const requestedSni = (form.protocolOptions.tlsSni || '').trim() || 'bing.com';
    setGenerating(type);
    try {
      const payload = type === 'self_signed_cert' ? { type, sni: requestedSni } : { type };
      const response = await generateGatewayKey(payload);
      if (dialogSessionRef.current !== session) return;
      const data = response.data || {};
      if (type === 'reality') {
        setForm((previous) => ({
          ...previous,
          protocolOptions: {
            ...previous.protocolOptions,
            realityPrivateKey: data.privateKey || '',
            realityPublicKey: data.publicKey || '',
            realityShortIdsText: data.shortId || previous.protocolOptions.realityShortIdsText,
            hasRealityKey: true
          }
        }));
      } else if (type === 'short_id') {
        updateOpts({ realityShortIdsText: data.shortId || '' });
      } else if (type === 'ss2022_128' || type === 'ss2022_256') {
        setForm((previous) => {
          if (previous.protocol !== 'shadowsocks' || previous.protocolOptions.cipher !== requestedCipher) {
            return previous;
          }
          return {
            ...previous,
            protocolOptions: {
              ...previous.protocolOptions,
              serverPassword: data.key || '',
              hasServerPassword: true
            }
          };
        });
      } else if (type === 'password') {
        updateOpts({ obfsPassword: data.password || '', hasObfsPassword: true, clearObfsPassword: false });
      } else if (type === 'self_signed_cert') {
        setForm((previous) => {
          const currentTlsMode = previous.protocolOptions.tlsMode || 'self_signed';
          const currentSni = (previous.protocolOptions.tlsSni || '').trim() || 'bing.com';
          if (previous.protocol !== requestedProtocol || currentTlsMode !== requestedTlsMode || currentSni !== requestedSni) {
            return previous;
          }
          return {
            ...previous,
            protocolOptions: {
              ...previous.protocolOptions,
              tlsCertificate: data.certificate || '',
              tlsPrivateKey: data.privateKey || '',
              certFingerprint: data.certFingerprint || '',
              hasTlsKey: true
            }
          };
        });
      }
    } catch (error) {
      if (dialogSessionRef.current === session) {
        showMessage(errorMessage(t, error), 'error');
      }
    } finally {
      if (dialogSessionRef.current === session) {
        setGenerating('');
      }
    }
  };

  const buildProtocolOptionsPayload = () => {
    const opts = form.protocolOptions;
    const baseTls = (defaultMode = 'self_signed') => {
      const mode = opts.tlsMode || defaultMode;
      let allowInsecure = Boolean(opts.allowInsecure);
      if (mode === 'none') {
        allowInsecure = false;
      } else if (form.protocol === 'tuic' && mode === 'self_signed') {
        allowInsecure = true;
      }
      return {
        tlsMode: mode,
        tlsCertificate: mode === 'none' ? '' : opts.tlsCertificate.trim(),
        tlsPrivateKey: mode === 'none' ? '' : opts.tlsPrivateKey.trim(),
        tlsSni: mode === 'none' ? '' : opts.tlsSni.trim(),
        disableCertPin: mode === 'self_signed' ? Boolean(opts.disableCertPin) : false,
        allowInsecure
      };
    };
    const buildWsPayload = (protocol, active) => {
      if (!active) {
        return { wsPath: '', wsHost: '', wsMaxEarlyData: 0, wsEarlyDataHeader: '' };
      }
      const maxED = Number(opts.wsMaxEarlyData) || 0;
      return {
        wsPath: opts.wsPath.trim() || getDefaultWsPath(protocol),
        wsHost: opts.wsHost.trim(),
        wsMaxEarlyData: maxED,
        wsEarlyDataHeader: maxED > 0 ? opts.wsEarlyDataHeader.trim() || DEFAULT_WS_EARLY_DATA_HEADER : ''
      };
    };
    if (form.protocol === 'vless') {
      return {
        realityDest: opts.realityDest.trim(),
        realityServerNames: splitCsv(opts.realityServerNamesText),
        realityPrivateKey: opts.realityPrivateKey.trim(),
        realityShortIds: splitCsv(opts.realityShortIdsText),
        realityFingerprint: opts.realityFingerprint || 'chrome',
        vlessFlow: opts.vlessFlow || 'xtls-rprx-vision'
      };
    }
    if (form.protocol === 'vless_ws') {
      const transport = opts.transport || 'ws';
      return {
        ...baseTls('self_signed'),
        transport,
        ...buildWsPayload('vless_ws', transport === 'ws'),
        vlessFlow: transport === 'tcp' ? opts.vlessFlow || 'xtls-rprx-vision' : '',
        realityFingerprint: opts.realityFingerprint || 'chrome'
      };
    }
    if (form.protocol === 'shadowsocks') {
      return {
        cipher: opts.cipher,
        serverPassword: opts.serverPassword.trim(),
        udpEnabled: Boolean(opts.udpEnabled)
      };
    }
    if (form.protocol === 'hysteria2') {
      return {
        ...baseTls('self_signed'),
        obfs: opts.obfs || '',
        obfsPassword: opts.obfsPassword.trim(),
        clearObfsPassword: Boolean(opts.clearObfsPassword),
        upMbps: Number(opts.upMbps) || 0,
        downMbps: Number(opts.downMbps) || 0,
        masquerade: opts.masquerade.trim()
      };
    }
    if (form.protocol === 'trojan') {
      const transport = opts.transport || 'tcp';
      return {
        ...baseTls('self_signed'),
        transport,
        ...buildWsPayload('trojan', transport === 'ws')
      };
    }
    if (form.protocol === 'vmess') {
      const transport = opts.transport || 'ws';
      return {
        ...baseTls('none'),
        transport,
        ...buildWsPayload('vmess', transport === 'ws')
      };
    }
    if (form.protocol === 'tuic') {
      return {
        ...baseTls('self_signed'),
        congestionControl: opts.congestionControl || 'bbr',
        udpRelayMode: opts.udpRelayMode || 'native',
        alpn: splitCsv(opts.alpnText)
      };
    }
    if (form.protocol === 'anytls') {
      return {
        ...baseTls('self_signed'),
        paddingScheme: opts.paddingScheme.trim()
      };
    }
    return {};
  };

  const save = async () => {
    setSaving(true);
    const encrypted = isEncryptedProtocol(form.protocol);
    const payload = {
      id: form.id.trim().toLowerCase(),
      enabled: Boolean(form.enabled),
      protocol: form.protocol,
      listenAddress: form.listenAddress.trim(),
      port: Number(form.port),
      publicHost: form.publicHost.trim(),
      publicPort: form.publicPort ? Number(form.publicPort) : 0,
      nodeNamePrefix: form.nodeNamePrefix.trim(),
      defaultProfileId: form.defaultProfileId,
      requireAuth: resolveRequireAuthPayload(encrypted, form.requireAuthMode),
      allowedAccountIds: encrypted ? form.allowedAccountIds : [],
      protocolOptions: buildProtocolOptionsPayload()
    };
    try {
      if (editingID) await updateSocks5Listener(editingID, payload);
      else await createSocks5Listener(payload);
      dialogSessionRef.current += 1;
      setDialogOpen(false);
      showMessage(t(editingID ? 'settings.socks5.listeners.messages.updated' : 'settings.socks5.listeners.messages.created'));
      await load();
      onChanged?.();
    } catch (error) {
      showMessage(errorMessage(t, error), 'error');
    } finally {
      setSaving(false);
    }
  };

  const remove = async (listener) => {
    if (!window.confirm(t('settings.socks5.listeners.deleteConfirm', { id: listener.id }))) return;
    setDeleting(listener.id);
    try {
      await deleteSocks5Listener(listener.id);
      showMessage(t('settings.socks5.listeners.messages.deleted'));
      await load();
      onChanged?.();
    } catch (error) {
      showMessage(errorMessage(t, error), 'error');
    } finally {
      setDeleting('');
    }
  };

  const openLinksDialog = async (listener) => {
    const requestId = linksRequestRef.current + 1;
    linksRequestRef.current = requestId;
    setLinksDialog({ open: true, listener, loading: true, nodes: [], error: '', selectedNode: null });
    try {
      const response = await getGatewayListenerLinks(listener.id);
      if (linksRequestRef.current !== requestId) return;
      const nodes = Array.isArray(response.data) ? response.data : [];
      setLinksDialog({ open: true, listener, loading: false, nodes, error: '', selectedNode: nodes[0] || null });
    } catch (error) {
      if (linksRequestRef.current !== requestId) return;
      setLinksDialog({ open: true, listener, loading: false, nodes: [], error: errorMessage(t, error), selectedNode: null });
    }
  };

  const handleCopy = async (text) => {
    const ok = await copyText(text);
    showMessage(t(ok ? 'settings.socks5.page.copiedSnippet' : 'settings.socks5.page.copyFailed'), ok ? 'success' : 'error');
  };

  const encrypted = isEncryptedProtocol(form.protocol);
  const normalizedId = form.id.trim().toLowerCase();
  const idValid = /^[a-z0-9][a-z0-9_-]{0,31}$/.test(normalizedId);
  const idDuplicate = Boolean(normalizedId) && listeners.some((item) => item.id === normalizedId && item.id !== editingID);
  const idRenamed = Boolean(editingID) && Boolean(normalizedId) && normalizedId !== editingID;
  const portNum = Number(form.port);
  const publicPortNum = form.publicPort ? Number(form.publicPort) : 0;
  const ss2022KeyInvalid =
    form.protocol === 'shadowsocks' && !isValidSS2022KeyForCipher(form.protocolOptions.cipher, form.protocolOptions.serverPassword);
  const customPemMissing =
    TLS_BACKED_PROTOCOLS.has(form.protocol) &&
    form.protocolOptions.tlsMode === 'custom_pem' &&
    (!editingID || form.initialProtocol !== form.protocol || form.protocolOptions.initialTlsMode !== 'custom_pem') &&
    (!form.protocolOptions.tlsCertificate.trim() || !form.protocolOptions.tlsPrivateKey.trim());
  const wsActive =
    (form.protocol === 'vless_ws' && (form.protocolOptions.transport || 'ws') === 'ws') ||
    (form.protocol === 'trojan' && form.protocolOptions.transport === 'ws') ||
    (form.protocol === 'vmess' && (form.protocolOptions.transport || 'ws') === 'ws');
  const wsEarlyDataNum = form.protocolOptions.wsMaxEarlyData === '' ? 0 : Number(form.protocolOptions.wsMaxEarlyData);
  const wsEarlyDataInvalid = wsActive && (!Number.isInteger(wsEarlyDataNum) || wsEarlyDataNum < 0 || wsEarlyDataNum > 65535);
  const invalid =
    !idValid ||
    idDuplicate ||
    !form.listenAddress.trim() ||
    !Number.isInteger(portNum) ||
    portNum < 1 ||
    portNum > 65535 ||
    (form.publicPort !== '' && (!Number.isInteger(publicPortNum) || publicPortNum < 1 || publicPortNum > 65535)) ||
    !form.defaultProfileId ||
    !ALL_GATEWAY_PROTOCOLS.includes(form.protocol) ||
    ss2022KeyInvalid ||
    customPemMissing ||
    wsEarlyDataInvalid;

  const previewTransports = getListenerTransports(form.protocol, form.protocolOptions);
  const previewUdp = getListenerUdpCapability(form.protocol, form.protocolOptions);
  const previewHostPort = publicPortNum > 0 ? publicPortNum : portNum || 1443;
  const previewDockerEntries = previewTransports.map((tr) => `${previewHostPort}:${portNum || 1443}/${tr}`);
  const previewAccountCount =
    form.allowedAccountIds.length > 0
      ? enabledAccounts.filter((item) => form.allowedAccountIds.includes(item.id)).length
      : enabledAccounts.length;

  const renderWebSocketFields = (protocol) => {
    const defaultPath = getDefaultWsPath(protocol);
    const maxEarlyData = form.protocolOptions.wsMaxEarlyData ?? 0;
    const earlyDataActive = Number(maxEarlyData) > 0;
    const tlsEnabled = protocol !== 'vmess' || (form.protocolOptions.tlsMode || 'none') !== 'none';
    const cfPorts = tlsEnabled ? CF_HTTPS_PORTS : CF_HTTP_PORTS;
    const cfPortSupported = cfPorts.has(previewHostPort);
    const cfPortListText = tlsEnabled ? '443, 2053, 2083, 2087, 2096, 8443' : '80, 8080, 8880, 2052, 2082, 2086, 2095';
    return (
      <Stack spacing={1.75}>
        <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)' } }}>
          <TextField
            label={t('settings.socks5.listeners.ws.path')}
            value={form.protocolOptions.wsPath}
            onChange={(e) => updateOpts({ wsPath: e.target.value })}
            placeholder={defaultPath}
            helperText={t('settings.socks5.listeners.ws.pathHelper')}
            slotProps={{ input: { sx: { fontFamily: 'monospace' } } }}
          />
          <TextField
            label={t('settings.socks5.listeners.ws.host')}
            value={form.protocolOptions.wsHost}
            onChange={(e) => updateOpts({ wsHost: e.target.value })}
            placeholder={form.protocolOptions.tlsSni || globalPublicHost || 'cdn.example.com'}
            helperText={t('settings.socks5.listeners.ws.hostHelper')}
          />
        </Box>

        <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)' }, alignItems: 'start' }}>
          <Stack spacing={0.75}>
            <TextField
              type="number"
              label={t('settings.socks5.listeners.ws.maxEarlyData')}
              value={maxEarlyData}
              error={wsEarlyDataInvalid}
              onChange={(e) => {
                const raw = e.target.value;
                updateOpts({
                  wsMaxEarlyData: raw === '' ? '' : Number(raw),
                  wsEarlyDataHeader: form.protocolOptions.wsEarlyDataHeader || DEFAULT_WS_EARLY_DATA_HEADER
                });
              }}
              helperText={t('settings.socks5.listeners.ws.maxEarlyDataHelper')}
              slotProps={{ htmlInput: { min: 0, max: 65535 } }}
            />
            <Stack direction="row" spacing={0.75} alignItems="center" useFlexGap flexWrap="wrap">
              <Chip
                size="small"
                clickable
                variant={Number(maxEarlyData) === 2048 ? 'filled' : 'outlined'}
                color={Number(maxEarlyData) === 2048 ? 'primary' : 'default'}
                label={t('settings.socks5.listeners.ws.earlyDataPresetCf')}
                onClick={() => updateOpts({ wsMaxEarlyData: 2048, wsEarlyDataHeader: DEFAULT_WS_EARLY_DATA_HEADER })}
              />
              <Chip
                size="small"
                clickable
                variant={Number(maxEarlyData) === 0 ? 'filled' : 'outlined'}
                color={Number(maxEarlyData) === 0 ? 'primary' : 'default'}
                label={t('settings.socks5.listeners.ws.earlyDataPresetOff')}
                onClick={() => updateOpts({ wsMaxEarlyData: 0 })}
              />
            </Stack>
          </Stack>
          {earlyDataActive && protocol !== 'vmess' && (
            <TextField
              label={t('settings.socks5.listeners.ws.earlyDataHeader')}
              value={form.protocolOptions.wsEarlyDataHeader || DEFAULT_WS_EARLY_DATA_HEADER}
              onChange={(e) => updateOpts({ wsEarlyDataHeader: e.target.value })}
              placeholder={DEFAULT_WS_EARLY_DATA_HEADER}
              helperText={t('settings.socks5.listeners.ws.earlyDataHeaderHelper')}
              slotProps={{ input: { sx: { fontFamily: 'monospace' } } }}
            />
          )}
        </Box>

        <Alert severity="info">
          <Stack spacing={0.5}>
            <Typography variant="caption">
              {cfPortSupported
                ? t('settings.socks5.listeners.ws.cfPortReady', { port: previewHostPort })
                : t('settings.socks5.listeners.ws.cfPortHint', { port: previewHostPort, ports: cfPortListText })}
            </Typography>
            <Typography variant="caption">{t('settings.socks5.listeners.ws.clientCompatHint')}</Typography>
          </Stack>
        </Alert>
      </Stack>
    );
  };

  const renderTlsFields = ({ allowNone = false, allowSelfSigned = true } = {}) => {
    const defaultMode = allowNone ? 'none' : 'self_signed';
    const rawTlsMode = form.protocolOptions.tlsMode || defaultMode;
    const tlsMode = !allowSelfSigned && rawTlsMode === 'self_signed' ? defaultMode : rawTlsMode;
    const lockAllowInsecure = form.protocol === 'tuic' && tlsMode === 'self_signed';
    const handleTlsModeChange = (nextMode) => {
      let nextSni = form.protocolOptions.tlsSni;
      if (nextMode === 'none') {
        nextSni = '';
      } else if (nextMode === 'self_signed') {
        nextSni = nextSni || 'bing.com';
      } else if (nextSni === 'bing.com') {
        nextSni = '';
      }
      updateOpts({
        tlsMode: nextMode,
        tlsCertificate: '',
        tlsPrivateKey: '',
        certFingerprint: '',
        tlsSni: nextSni,
        disableCertPin: nextMode === 'self_signed' ? Boolean(form.protocolOptions.disableCertPin) : false,
        allowInsecure: nextMode === 'self_signed'
      });
    };
    const handleTlsSniChange = (nextSni) => {
      const patch = { tlsSni: nextSni };
      if (tlsMode === 'self_signed') {
        patch.tlsCertificate = '';
        patch.tlsPrivateKey = '';
        patch.certFingerprint = '';
      }
      updateOpts(patch);
    };
    return (
      <>
        <Stack direction="row" spacing={1} alignItems="center" justifyContent="space-between" useFlexGap flexWrap="wrap">
          <Typography variant="caption" color="text.secondary" sx={{ fontWeight: 600 }}>
            {t('settings.socks5.listeners.tlsSectionTitle')}
          </Typography>
          {tlsMode === 'self_signed' && (
            <Button
              size="small"
              variant="outlined"
              disabled={Boolean(generating)}
              startIcon={<AutoFixHighOutlined fontSize="small" />}
              onClick={() => handleKeygen('self_signed_cert')}
            >
              {t('settings.socks5.listeners.hy2.generateCert')}
            </Button>
          )}
        </Stack>
        <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)' } }}>
          <TextField
            select
            label={t('settings.socks5.listeners.hy2.tlsMode')}
            value={tlsMode}
            onChange={(e) => handleTlsModeChange(e.target.value)}
          >
            {allowNone && <MenuItem value="none">{t('settings.socks5.listeners.tlsModeNone')}</MenuItem>}
            {allowSelfSigned && <MenuItem value="self_signed">{t('settings.socks5.listeners.hy2.tlsSelfSigned')}</MenuItem>}
            <MenuItem value="custom_pem">{t('settings.socks5.listeners.hy2.tlsCustomPem')}</MenuItem>
          </TextField>
          {tlsMode !== 'none' && (
            <TextField
              label={t('settings.socks5.listeners.hy2.sni')}
              value={form.protocolOptions.tlsSni}
              onChange={(e) => handleTlsSniChange(e.target.value)}
              helperText={t('settings.socks5.listeners.hy2.sniHelper')}
            />
          )}
        </Box>
        {tlsMode === 'self_signed' && form.protocolOptions.certFingerprint && (
          <Typography
            variant="caption"
            color="text.secondary"
            sx={{
              fontFamily: 'monospace',
              overflowWrap: 'anywhere',
              textDecoration: form.protocolOptions.disableCertPin ? 'line-through' : 'none',
              opacity: form.protocolOptions.disableCertPin ? 0.65 : 1
            }}
          >
            pinSHA256: {form.protocolOptions.certFingerprint}
            {form.protocolOptions.disableCertPin ? ` (${t('settings.socks5.listeners.certPinOmittedTag')})` : ''}
          </Typography>
        )}
        {tlsMode === 'self_signed' && form.protocol !== 'tuic' && form.protocol !== 'vmess' && (
          <Stack spacing={0.25}>
            <FormControlLabel
              control={
                <Switch
                  checked={Boolean(form.protocolOptions.disableCertPin)}
                  onChange={(e) => updateOpts({ disableCertPin: e.target.checked })}
                />
              }
              label={t('settings.socks5.listeners.disableCertPin')}
            />
            <Typography variant="caption" color="text.secondary">
              {t('settings.socks5.listeners.disableCertPinHelper')}
            </Typography>
          </Stack>
        )}
        {tlsMode === 'custom_pem' && (
          <Stack spacing={1.5}>
            <Typography variant="caption" color="text.secondary">
              {t('settings.socks5.listeners.customPemNoPinHelper')}
            </Typography>
            <TextField
              multiline
              minRows={3}
              label={t('settings.socks5.listeners.hy2.certificatePem')}
              placeholder="-----BEGIN CERTIFICATE-----"
              value={form.protocolOptions.tlsCertificate}
              onChange={(e) => updateOpts({ tlsCertificate: e.target.value })}
              slotProps={{ input: { sx: { fontFamily: 'monospace', fontSize: '0.8rem' } } }}
            />
            <TextField
              multiline
              minRows={3}
              label={t('settings.socks5.listeners.hy2.privateKeyPem')}
              placeholder={
                form.protocolOptions.hasTlsKey ? t('settings.socks5.listeners.secretSavedPlaceholder') : '-----BEGIN PRIVATE KEY-----'
              }
              value={form.protocolOptions.tlsPrivateKey}
              onChange={(e) => updateOpts({ tlsPrivateKey: e.target.value })}
              slotProps={{ input: { sx: { fontFamily: 'monospace', fontSize: '0.8rem' } } }}
            />
          </Stack>
        )}
        {tlsMode !== 'none' && form.protocol !== 'vmess' && (
          <Stack spacing={0.25}>
            <FormControlLabel
              control={
                <Switch
                  checked={lockAllowInsecure ? true : Boolean(form.protocolOptions.allowInsecure)}
                  disabled={lockAllowInsecure}
                  onChange={(e) => updateOpts({ allowInsecure: e.target.checked })}
                />
              }
              label={t('settings.socks5.listeners.hy2.allowInsecure')}
            />
            {lockAllowInsecure && (
              <Typography variant="caption" color="text.secondary">
                {t('settings.socks5.listeners.tuic.selfSignedAllowInsecureLocked')}
              </Typography>
            )}
          </Stack>
        )}
      </>
    );
  };

  return (
    <>
      <Card variant="outlined">
        <CardHeader
          sx={{
            flexWrap: 'wrap',
            gap: 1,
            '& .MuiCardHeader-content': { minWidth: 0, flexBasis: { xs: '100%', sm: 'auto' } },
            '& .MuiCardHeader-action': { m: 0, alignSelf: 'center' }
          }}
          title={t('settings.socks5.listeners.title')}
          subheader={t('settings.socks5.listeners.subheader')}
          action={
            <Button variant="contained" onClick={openCreate} disabled={loading || Boolean(loadError) || Boolean(deleting)}>
              {t('settings.socks5.listeners.create')}
            </Button>
          }
        />
        <CardContent sx={{ pt: 0 }}>
          {loadError && (
            <Alert
              severity="error"
              sx={{ mb: 1.5 }}
              action={
                <Button color="inherit" size="small" onClick={load}>
                  {t('settings.socks5.page.retry')}
                </Button>
              }
            >
              {loadError}
            </Alert>
          )}
          {loading && (
            <Typography role="status" color="text.secondary">
              {t('settings.socks5.page.loading')}
            </Typography>
          )}
          <Stack spacing={1.25}>
            {!loading && !loadError && listeners.length === 0 && (
              <Typography color="text.secondary">{t('settings.socks5.listeners.empty')}</Typography>
            )}
            {listeners.map((listener) => {
              const runtime = statusListeners?.find((item) => item.id === listener.id) || listener;
              const profile = profiles.find((item) => item.id === listener.defaultProfileId);
              const isEnc = isEncryptedProtocol(listener.protocol);
              const transports =
                Array.isArray(runtime.transports) && runtime.transports.length > 0
                  ? runtime.transports
                  : getListenerTransports(listener.protocol, listener.protocolOptions);
              const { udpMode } = getListenerUdpCapability(runtime);
              const udpChipColor = getUdpChipColor(udpMode);
              const pubHost = runtime.effectivePublicHost || listener.publicHost || globalPublicHost || '';
              const pubPort = runtime.effectivePublicPort || listener.publicPort || listener.port;
              return (
                <Box key={listener.id} sx={{ p: 1.75, border: 1, borderColor: 'divider', borderRadius: 1.5 }}>
                  <Stack direction={{ xs: 'column', lg: 'row' }} spacing={1.5} alignItems={{ lg: 'center' }}>
                    <Box sx={{ flex: 1.4, minWidth: 0 }}>
                      <Stack direction="row" spacing={0.75} alignItems="center" useFlexGap flexWrap="wrap">
                        <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
                          {listener.id}
                        </Typography>
                        <Chip
                          size="small"
                          color={runtime.running ? 'success' : 'default'}
                          label={t(runtime.running ? 'settings.socks5.listeners.running' : 'settings.socks5.listeners.stopped')}
                        />
                        <Chip
                          size="small"
                          color={isEnc ? 'primary' : 'default'}
                          variant={isEnc ? 'light' : 'outlined'}
                          label={t(`settings.socks5.listeners.protocols.${listener.protocol || 'socks5'}`)}
                        />
                        {transports.map((tr) => (
                          <Chip key={tr} size="small" variant="outlined" label={String(tr).toUpperCase()} />
                        ))}
                        <Tooltip title={t(`settings.socks5.listeners.udpCapability.tooltip.${udpMode}`)}>
                          <Chip
                            size="small"
                            variant="outlined"
                            color={udpChipColor}
                            label={t(`settings.socks5.listeners.udpCapability.short.${udpMode}`)}
                          />
                        </Tooltip>
                        {!listener.enabled && <Chip size="small" label={t('common.disabled')} />}
                      </Stack>
                      <Typography
                        variant="body2"
                        color="text.secondary"
                        sx={{ mt: 0.5, fontFamily: 'monospace', fontVariantNumeric: 'tabular-nums' }}
                      >
                        {t('settings.socks5.listeners.bindLabel')}: {runtime.boundAddress || `${listener.listenAddress}:${listener.port}`}
                        {isEnc && (
                          <>
                            {' · '}
                            {t('settings.socks5.listeners.publicEndpointLabel')}:{' '}
                            {pubHost ? `${pubHost}:${pubPort}` : t('settings.socks5.listeners.publicHostUnset')}
                          </>
                        )}
                      </Typography>
                    </Box>

                    <Box sx={{ flex: 1, minWidth: 0 }}>
                      {isEnc ? (
                        <Stack spacing={0.25}>
                          <Typography variant="body2">
                            {t('settings.socks5.listeners.expandedNodesBadge', {
                              count: runtime.expandedNodeCount ?? enabledAccounts.length
                            })}
                          </Typography>
                          <Typography variant="caption" color="text.secondary">
                            {listener.allowedAccountIds?.length > 0
                              ? t('settings.socks5.listeners.scopedAccounts', { count: listener.allowedAccountIds.length })
                              : t('settings.socks5.listeners.allEnabledAccounts')}
                          </Typography>
                        </Stack>
                      ) : (
                        <Stack direction="row" spacing={1} alignItems="center" useFlexGap flexWrap="wrap">
                          <Chip
                            size="small"
                            color="primary"
                            variant="outlined"
                            label={
                              listener.defaultProfileId === 'default'
                                ? t('settings.socks5.profiles.default')
                                : profile?.name || listener.defaultProfileId
                            }
                          />
                          <Typography variant="caption" color="text.secondary">
                            {t(
                              `settings.socks5.listeners.auth.${listener.requireAuth === true ? 'required' : listener.requireAuth === false ? 'disabled' : 'inherit'}`
                            )}
                          </Typography>
                        </Stack>
                      )}
                    </Box>

                    <Stack direction="row" spacing={1} useFlexGap flexWrap="wrap">
                      {isEnc && (
                        <Button
                          size="small"
                          variant="outlined"
                          startIcon={<QrCode2Outlined fontSize="small" />}
                          disabled={loading || Boolean(deleting)}
                          onClick={() => openLinksDialog(listener)}
                        >
                          {t('settings.socks5.listeners.exportLinks')}
                        </Button>
                      )}
                      <Button size="small" disabled={loading || Boolean(deleting)} onClick={() => openEdit(listener)}>
                        {t('common.edit')}
                      </Button>
                      <Button size="small" color="error" disabled={Boolean(deleting)} onClick={() => remove(listener)}>
                        {t('common.delete')}
                      </Button>
                    </Stack>
                  </Stack>
                </Box>
              );
            })}
          </Stack>
        </CardContent>
      </Card>

      {/* Create / Edit Listener Dialog */}
      <Dialog open={dialogOpen} onClose={closeEditorDialog} fullWidth maxWidth="md">
        <DialogTitle>{t(editingID ? 'settings.socks5.listeners.editTitle' : 'settings.socks5.listeners.createTitle')}</DialogTitle>
        <DialogContent dividers>
          <Stack spacing={2.25} sx={{ mt: 0.5 }}>
            <Typography variant="body2" color="text.secondary">
              {t('settings.socks5.page.applyImmediately')}
            </Typography>

            {/* Grouped Protocol Selector */}
            <Box>
              <Typography variant="subtitle2" sx={{ mb: 1 }}>
                {t('settings.socks5.listeners.protocolGroupEncrypted')}
              </Typography>
              <Box sx={{ display: 'grid', gap: 1, gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)', md: 'repeat(4, 1fr)' } }}>
                {ENCRYPTED_PROTOCOL_LIST.map((protoId) => {
                  const meta = GATEWAY_PROTOCOL_META[protoId];
                  const selected = form.protocol === protoId;
                  const transportLabel = meta.transports.map((tr) => tr.toUpperCase()).join('+');
                  const udpColor = getUdpChipColor(meta.udpMode);
                  return (
                    <ButtonBase
                      key={protoId}
                      aria-pressed={selected}
                      onClick={() => handleProtocolChange(protoId)}
                      sx={{
                        display: 'flex',
                        flexDirection: 'column',
                        alignItems: 'stretch',
                        textAlign: 'left',
                        p: 1.25,
                        border: 1.5,
                        borderColor: selected ? 'primary.main' : 'divider',
                        borderRadius: 1.5,
                        bgcolor: selected ? 'action.selected' : 'background.default',
                        transition: 'border-color 140ms ease, background-color 140ms ease',
                        '&:hover': { borderColor: selected ? 'primary.main' : 'text.secondary' },
                        '&.Mui-focusVisible': { outline: '2px solid', outlineColor: 'primary.main', outlineOffset: 2 }
                      }}
                    >
                      <Stack direction="row" spacing={0.5} alignItems="center" justifyContent="space-between" sx={{ width: '100%' }}>
                        <Typography variant="subtitle2" noWrap>
                          {t(`settings.socks5.listeners.protocols.${protoId}`)}
                        </Typography>
                        <Chip size="small" variant="outlined" label={transportLabel} sx={{ height: 20, fontSize: '0.68rem' }} />
                      </Stack>
                      <Stack
                        direction="row"
                        spacing={0.5}
                        alignItems="center"
                        justifyContent="space-between"
                        sx={{ mt: 0.75, width: '100%' }}
                      >
                        <Typography variant="caption" color="text.secondary" noWrap>
                          {t(`settings.socks5.listeners.badges.${meta.badge}`)}
                        </Typography>
                        <Chip
                          size="small"
                          variant="outlined"
                          color={udpColor}
                          label={t(`settings.socks5.listeners.udpCapability.short.${meta.udpMode}`)}
                          sx={{ height: 19, fontSize: '0.66rem' }}
                        />
                      </Stack>
                    </ButtonBase>
                  );
                })}
              </Box>

              <Stack direction="row" spacing={1} alignItems="center" useFlexGap flexWrap="wrap" sx={{ mt: 1.5, mb: 0.75 }}>
                <Typography variant="subtitle2">{t('settings.socks5.listeners.protocolGroupLocal')}</Typography>
                <Typography variant="caption" color="text.secondary">
                  {t('settings.socks5.listeners.localProtocolUdpHint')}
                </Typography>
              </Stack>
              <Stack direction="row" spacing={1} useFlexGap flexWrap="wrap">
                {LOCAL_PROTOCOL_LIST.map((item) => (
                  <Chip
                    key={item}
                    clickable
                    color={form.protocol === item ? 'primary' : 'default'}
                    variant={form.protocol === item ? 'filled' : 'outlined'}
                    label={t(`settings.socks5.listeners.protocols.${item}`)}
                    onClick={() => handleProtocolChange(item)}
                  />
                ))}
              </Stack>
            </Box>

            <Divider />

            {/* Core Network Fields */}
            <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)' } }}>
              <TextField
                label={t('settings.socks5.listeners.id')}
                value={form.id}
                onChange={(event) => setForm((previous) => ({ ...previous, id: event.target.value.toLowerCase() }))}
                helperText={
                  idDuplicate
                    ? t('settings.socks5.listeners.idDuplicate')
                    : idRenamed
                      ? t('settings.socks5.listeners.idRenameHelper')
                      : t('settings.socks5.listeners.idHelper')
                }
                error={(form.id !== '' && !idValid) || idDuplicate}
              />
              <TextField
                label={t('settings.socks5.listeners.address')}
                value={form.listenAddress}
                onChange={(event) => setForm((previous) => ({ ...previous, listenAddress: event.target.value }))}
                helperText={t(
                  encrypted ? 'settings.socks5.listeners.listenAddressEncryptedHelper' : 'settings.socks5.form.listenAddressHelper'
                )}
              />
              <TextField
                type="number"
                label={t('settings.socks5.listeners.port')}
                value={form.port}
                onChange={(event) => setForm((previous) => ({ ...previous, port: event.target.value }))}
                slotProps={{ htmlInput: { min: 1, max: 65535 } }}
              />
              {encrypted ? (
                <TextField
                  type="number"
                  label={t('settings.socks5.listeners.publicPort')}
                  placeholder={String(form.port || 1443)}
                  value={form.publicPort}
                  onChange={(event) => setForm((previous) => ({ ...previous, publicPort: event.target.value }))}
                  helperText={t('settings.socks5.listeners.publicPortHelper')}
                  slotProps={{ htmlInput: { min: 1, max: 65535 } }}
                />
              ) : (
                <FormControl fullWidth>
                  <InputLabel id="gateway-listener-profile-label">{t('settings.socks5.listeners.profile')}</InputLabel>
                  <Select
                    labelId="gateway-listener-profile-label"
                    value={form.defaultProfileId}
                    label={t('settings.socks5.listeners.profile')}
                    onChange={(event) => setForm((previous) => ({ ...previous, defaultProfileId: event.target.value }))}
                  >
                    {profiles
                      .filter((profile) => profile.enabled)
                      .map((profile) => (
                        <MenuItem key={profile.id} value={profile.id}>
                          {profile.id === 'default' ? t('settings.socks5.profiles.default') : `${profile.name} (${profile.id})`}
                        </MenuItem>
                      ))}
                  </Select>
                </FormControl>
              )}
            </Box>

            {encrypted && (
              <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)' } }}>
                <TextField
                  label={t('settings.socks5.listeners.publicHost')}
                  placeholder={globalPublicHost || 'relay.example.com'}
                  value={form.publicHost}
                  onChange={(event) => setForm((previous) => ({ ...previous, publicHost: event.target.value }))}
                  helperText={t('settings.socks5.listeners.publicHostHelper')}
                />
                <TextField
                  label={t('settings.socks5.listeners.nodeNamePrefix')}
                  placeholder={t(`settings.socks5.listeners.protocols.${form.protocol}`)}
                  value={form.nodeNamePrefix}
                  onChange={(event) => setForm((previous) => ({ ...previous, nodeNamePrefix: event.target.value }))}
                  helperText={t('settings.socks5.listeners.nodeNamePrefixHelper')}
                />
              </Box>
            )}

            {/* Protocol-specific fields */}
            {form.protocol === 'vless' && (
              <Stack spacing={2} sx={{ p: 2, border: 1, borderColor: 'divider', borderRadius: 1.5, bgcolor: 'background.default' }}>
                <Typography variant="subtitle2">VLESS Reality</Typography>
                <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)' } }}>
                  <TextField
                    label={t('settings.socks5.listeners.vless.dest')}
                    value={form.protocolOptions.realityDest}
                    onChange={(e) => {
                      const val = e.target.value;
                      const host = val.split(':')[0];
                      updateOpts({ realityDest: val, ...(host && !editingID ? { realityServerNamesText: host } : {}) });
                    }}
                    helperText={t('settings.socks5.listeners.vless.destHelper')}
                  />
                  <TextField
                    label={t('settings.socks5.listeners.vless.serverNames')}
                    value={form.protocolOptions.realityServerNamesText}
                    onChange={(e) => updateOpts({ realityServerNamesText: e.target.value })}
                    helperText={t('settings.socks5.listeners.vless.serverNamesHelper')}
                  />
                </Box>
                <Stack direction="row" spacing={0.75} useFlexGap flexWrap="wrap" alignItems="center">
                  <Typography variant="caption" color="text.secondary">
                    {t('settings.socks5.listeners.vless.presets')}:
                  </Typography>
                  {REALITY_DEST_PRESETS.map((preset) => (
                    <Chip
                      key={preset}
                      size="small"
                      variant="outlined"
                      clickable
                      label={preset}
                      onClick={() => updateOpts({ realityDest: preset, realityServerNamesText: preset.split(':')[0] })}
                    />
                  ))}
                </Stack>
                <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)' } }}>
                  <TextField
                    label={t('settings.socks5.listeners.vless.publicKey')}
                    value={form.protocolOptions.realityPublicKey}
                    placeholder={t('settings.socks5.accounts.autoGeneratedPlaceholder')}
                    slotProps={{
                      input: {
                        readOnly: true,
                        sx: { fontFamily: 'monospace' },
                        endAdornment: (
                          <InputAdornment position="end">
                            <Button
                              size="small"
                              disabled={Boolean(generating)}
                              startIcon={<AutoFixHighOutlined fontSize="small" />}
                              onClick={() => handleKeygen('reality')}
                            >
                              {t('settings.socks5.listeners.generate')}
                            </Button>
                          </InputAdornment>
                        )
                      }
                    }}
                    helperText={t('settings.socks5.listeners.vless.keyPairHelper')}
                  />
                  <TextField
                    label={t('settings.socks5.listeners.vless.shortIds')}
                    value={form.protocolOptions.realityShortIdsText}
                    placeholder={t('settings.socks5.accounts.autoGeneratedPlaceholder')}
                    onChange={(e) => updateOpts({ realityShortIdsText: e.target.value })}
                    slotProps={{
                      input: {
                        sx: { fontFamily: 'monospace' },
                        endAdornment: (
                          <InputAdornment position="end">
                            <Button
                              size="small"
                              disabled={Boolean(generating)}
                              startIcon={<AutoFixHighOutlined fontSize="small" />}
                              onClick={() => handleKeygen('short_id')}
                            >
                              {t('settings.socks5.listeners.generate')}
                            </Button>
                          </InputAdornment>
                        )
                      }
                    }}
                    helperText={t('settings.socks5.listeners.vless.shortIdsHelper')}
                  />
                  <TextField
                    select
                    label={t('settings.socks5.listeners.vless.flow')}
                    value={form.protocolOptions.vlessFlow}
                    onChange={(e) => updateOpts({ vlessFlow: e.target.value })}
                  >
                    <MenuItem value="xtls-rprx-vision">xtls-rprx-vision</MenuItem>
                    <MenuItem value="none">none</MenuItem>
                  </TextField>
                  <TextField
                    select
                    label={t('settings.socks5.listeners.vless.fingerprint')}
                    value={form.protocolOptions.realityFingerprint}
                    onChange={(e) => updateOpts({ realityFingerprint: e.target.value })}
                  >
                    {['chrome', 'firefox', 'safari', 'ios', 'edge', 'random'].map((fp) => (
                      <MenuItem key={fp} value={fp}>
                        {fp}
                      </MenuItem>
                    ))}
                  </TextField>
                </Box>
              </Stack>
            )}

            {form.protocol === 'shadowsocks' && (
              <Stack spacing={2} sx={{ p: 2, border: 1, borderColor: 'divider', borderRadius: 1.5, bgcolor: 'background.default' }}>
                <Typography variant="subtitle2">Shadowsocks</Typography>
                <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)' } }}>
                  <TextField
                    select
                    label={t('settings.socks5.listeners.ss.cipher')}
                    value={form.protocolOptions.cipher}
                    onChange={(e) => updateOpts({ cipher: e.target.value, serverPassword: '' })}
                    helperText={t('settings.socks5.listeners.ss.cipherHelper')}
                  >
                    {SS_CIPHERS.map((cipher) => (
                      <MenuItem key={cipher} value={cipher}>
                        {cipher}
                      </MenuItem>
                    ))}
                  </TextField>
                  {form.protocolOptions.cipher.startsWith('2022-') && (
                    <TextField
                      type="password"
                      label={t('settings.socks5.listeners.ss.serverPsk')}
                      placeholder={
                        form.protocolOptions.hasServerPassword
                          ? t('settings.socks5.listeners.secretSavedPlaceholder')
                          : t('settings.socks5.accounts.autoGeneratedPlaceholder')
                      }
                      value={form.protocolOptions.serverPassword}
                      onChange={(e) => updateOpts({ serverPassword: e.target.value })}
                      helperText={t('settings.socks5.listeners.ss.serverPskHelper')}
                      slotProps={{
                        input: {
                          endAdornment: (
                            <InputAdornment position="end">
                              <Button
                                size="small"
                                disabled={Boolean(generating)}
                                startIcon={<AutoFixHighOutlined fontSize="small" />}
                                onClick={() => handleKeygen(form.protocolOptions.cipher.includes('256') ? 'ss2022_256' : 'ss2022_128')}
                              >
                                {t('settings.socks5.listeners.generate')}
                              </Button>
                            </InputAdornment>
                          )
                        }
                      }}
                    />
                  )}
                </Box>
                <FormControlLabel
                  control={
                    <Switch
                      checked={Boolean(form.protocolOptions.udpEnabled)}
                      onChange={(e) => updateOpts({ udpEnabled: e.target.checked })}
                    />
                  }
                  label={t('settings.socks5.listeners.ss.udpEnabled')}
                />
              </Stack>
            )}

            {form.protocol === 'hysteria2' && (
              <Stack spacing={2} sx={{ p: 2, border: 1, borderColor: 'divider', borderRadius: 1.5, bgcolor: 'background.default' }}>
                <Typography variant="subtitle2">Hysteria2 (QUIC / UDP)</Typography>
                {renderTlsFields({ allowNone: false })}
                <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)' } }}>
                  <TextField
                    select
                    label={t('settings.socks5.listeners.hy2.obfs')}
                    value={form.protocolOptions.obfs}
                    onChange={(e) => updateOpts({ obfs: e.target.value, clearObfsPassword: e.target.value === '' })}
                  >
                    <MenuItem value="">{t('settings.socks5.listeners.hy2.obfsNone')}</MenuItem>
                    <MenuItem value="salamander">salamander</MenuItem>
                  </TextField>
                  {form.protocolOptions.obfs === 'salamander' && (
                    <TextField
                      type="password"
                      label={t('settings.socks5.listeners.hy2.obfsPassword')}
                      placeholder={
                        form.protocolOptions.hasObfsPassword
                          ? t('settings.socks5.listeners.secretSavedPlaceholder')
                          : t('settings.socks5.accounts.autoGeneratedPlaceholder')
                      }
                      value={form.protocolOptions.obfsPassword}
                      onChange={(e) => updateOpts({ obfsPassword: e.target.value, clearObfsPassword: false })}
                      slotProps={{
                        input: {
                          endAdornment: (
                            <InputAdornment position="end">
                              <Button
                                size="small"
                                disabled={Boolean(generating)}
                                startIcon={<AutoFixHighOutlined fontSize="small" />}
                                onClick={() => handleKeygen('password')}
                              >
                                {t('settings.socks5.listeners.generate')}
                              </Button>
                            </InputAdornment>
                          )
                        }
                      }}
                    />
                  )}
                  <TextField
                    type="number"
                    label={t('settings.socks5.listeners.hy2.upMbps')}
                    value={form.protocolOptions.upMbps}
                    onChange={(e) => updateOpts({ upMbps: e.target.value })}
                    slotProps={{ htmlInput: { min: 0, max: 100000 } }}
                  />
                  <TextField
                    type="number"
                    label={t('settings.socks5.listeners.hy2.downMbps')}
                    value={form.protocolOptions.downMbps}
                    onChange={(e) => updateOpts({ downMbps: e.target.value })}
                    slotProps={{ htmlInput: { min: 0, max: 100000 } }}
                  />
                </Box>
              </Stack>
            )}

            {form.protocol === 'vless_ws' && (
              <Stack spacing={2} sx={{ p: 2, border: 1, borderColor: 'divider', borderRadius: 1.5, bgcolor: 'background.default' }}>
                <Typography variant="subtitle2">VLESS TLS (WS / TCP)</Typography>
                {renderTlsFields({ allowNone: false })}
                <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)' } }}>
                  <TextField
                    select
                    label={t('settings.socks5.listeners.transportMode')}
                    value={form.protocolOptions.transport || 'ws'}
                    onChange={(e) =>
                      updateOpts({
                        transport: e.target.value,
                        wsPath: form.protocolOptions.wsPath || getDefaultWsPath('vless_ws'),
                        vlessFlow: form.protocolOptions.vlessFlow || 'xtls-rprx-vision'
                      })
                    }
                  >
                    <MenuItem value="ws">WebSocket (WS)</MenuItem>
                    <MenuItem value="tcp">TCP (Vision / Direct)</MenuItem>
                  </TextField>
                  <TextField
                    select
                    label={t('settings.socks5.listeners.vless.fingerprint')}
                    value={form.protocolOptions.realityFingerprint}
                    onChange={(e) => updateOpts({ realityFingerprint: e.target.value })}
                  >
                    {['chrome', 'firefox', 'safari', 'ios', 'edge', 'random'].map((fp) => (
                      <MenuItem key={fp} value={fp}>
                        {fp}
                      </MenuItem>
                    ))}
                  </TextField>
                  {(form.protocolOptions.transport || 'ws') === 'tcp' && (
                    <TextField
                      select
                      label={t('settings.socks5.listeners.vless.flow')}
                      value={form.protocolOptions.vlessFlow || 'xtls-rprx-vision'}
                      onChange={(e) => updateOpts({ vlessFlow: e.target.value })}
                    >
                      <MenuItem value="xtls-rprx-vision">xtls-rprx-vision</MenuItem>
                      <MenuItem value="none">none</MenuItem>
                    </TextField>
                  )}
                </Box>
                {(form.protocolOptions.transport || 'ws') === 'ws' && renderWebSocketFields('vless_ws')}
              </Stack>
            )}

            {form.protocol === 'trojan' && (
              <Stack spacing={2} sx={{ p: 2, border: 1, borderColor: 'divider', borderRadius: 1.5, bgcolor: 'background.default' }}>
                <Typography variant="subtitle2">Trojan (TLS)</Typography>
                {renderTlsFields({ allowNone: false })}
                <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)' } }}>
                  <TextField
                    select
                    label={t('settings.socks5.listeners.transportMode')}
                    value={form.protocolOptions.transport || 'tcp'}
                    onChange={(e) =>
                      updateOpts({ transport: e.target.value, wsPath: form.protocolOptions.wsPath || getDefaultWsPath('trojan') })
                    }
                  >
                    <MenuItem value="tcp">TCP</MenuItem>
                    <MenuItem value="ws">WebSocket (WS)</MenuItem>
                  </TextField>
                </Box>
                {form.protocolOptions.transport === 'ws' && renderWebSocketFields('trojan')}
              </Stack>
            )}

            {form.protocol === 'vmess' && (
              <Stack spacing={2} sx={{ p: 2, border: 1, borderColor: 'divider', borderRadius: 1.5, bgcolor: 'background.default' }}>
                <Typography variant="subtitle2">VMess (AEAD)</Typography>
                <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)' } }}>
                  <TextField
                    select
                    label={t('settings.socks5.listeners.transportMode')}
                    value={form.protocolOptions.transport || 'ws'}
                    onChange={(e) =>
                      updateOpts({ transport: e.target.value, wsPath: form.protocolOptions.wsPath || getDefaultWsPath('vmess') })
                    }
                  >
                    <MenuItem value="ws">WebSocket (WS)</MenuItem>
                    <MenuItem value="tcp">TCP</MenuItem>
                  </TextField>
                </Box>
                {(form.protocolOptions.transport || 'ws') === 'ws' && renderWebSocketFields('vmess')}
                {renderTlsFields({ allowNone: true, allowSelfSigned: false })}
              </Stack>
            )}

            {form.protocol === 'tuic' && (
              <Stack spacing={2} sx={{ p: 2, border: 1, borderColor: 'divider', borderRadius: 1.5, bgcolor: 'background.default' }}>
                <Typography variant="subtitle2">TUIC v5 (QUIC / UDP)</Typography>
                {renderTlsFields({ allowNone: false })}
                <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', sm: 'repeat(3, 1fr)' } }}>
                  <TextField
                    select
                    label={t('settings.socks5.listeners.tuic.congestionControl')}
                    value={form.protocolOptions.congestionControl || 'bbr'}
                    onChange={(e) => updateOpts({ congestionControl: e.target.value })}
                  >
                    <MenuItem value="bbr">BBR</MenuItem>
                    <MenuItem value="cubic">CUBIC</MenuItem>
                    <MenuItem value="new_reno">New Reno</MenuItem>
                  </TextField>
                  <TextField
                    select
                    label={t('settings.socks5.listeners.tuic.udpRelayMode')}
                    value={form.protocolOptions.udpRelayMode || 'native'}
                    onChange={(e) => updateOpts({ udpRelayMode: e.target.value })}
                  >
                    <MenuItem value="native">native</MenuItem>
                    <MenuItem value="quic">quic</MenuItem>
                  </TextField>
                  <TextField
                    label="ALPN"
                    value={form.protocolOptions.alpnText}
                    onChange={(e) => updateOpts({ alpnText: e.target.value })}
                    placeholder="h3"
                  />
                </Box>
              </Stack>
            )}

            {form.protocol === 'anytls' && (
              <Stack spacing={2} sx={{ p: 2, border: 1, borderColor: 'divider', borderRadius: 1.5, bgcolor: 'background.default' }}>
                <Typography variant="subtitle2">AnyTLS</Typography>
                {renderTlsFields({ allowNone: false })}
                <TextField
                  multiline
                  minRows={2}
                  label={t('settings.socks5.listeners.anytls.paddingScheme')}
                  value={form.protocolOptions.paddingScheme}
                  onChange={(e) => updateOpts({ paddingScheme: e.target.value })}
                  placeholder={t('settings.socks5.listeners.anytls.paddingPlaceholder')}
                  helperText={t('settings.socks5.listeners.anytls.paddingHelper')}
                  slotProps={{ input: { sx: { fontFamily: 'monospace', fontSize: '0.8rem' } } }}
                />
              </Stack>
            )}

            {/* Account Scope for Encrypted Protocols OR Auth Policy for Local Protocols */}
            {encrypted ? (
              <FormControl fullWidth>
                <InputLabel id="gateway-listener-accounts-label">{t('settings.socks5.listeners.allowedAccounts')}</InputLabel>
                <Select
                  multiple
                  labelId="gateway-listener-accounts-label"
                  value={form.allowedAccountIds}
                  label={t('settings.socks5.listeners.allowedAccounts')}
                  onChange={(e) => setForm((previous) => ({ ...previous, allowedAccountIds: e.target.value }))}
                  renderValue={(selected) =>
                    selected.length === 0
                      ? t('settings.socks5.listeners.allEnabledAccounts')
                      : selected
                          .map((id) => accounts.find((a) => a.id === id)?.displayName || accounts.find((a) => a.id === id)?.username || id)
                          .join(', ')
                  }
                >
                  {allowedAccountOptions.map(({ id, account, unavailable }) => (
                    <MenuItem key={id} value={id}>
                      {account ? (account.displayName ? `${account.displayName} (${account.username})` : account.username) : id}
                      {unavailable ? ` · ${t('settings.socks5.subscriptions.unavailableOption')}` : ''}
                    </MenuItem>
                  ))}
                </Select>
                <Stack direction="row" alignItems="center" justifyContent="space-between" spacing={1}>
                  <FormHelperText sx={{ mx: 0 }}>
                    {enabledAccounts.length === 0
                      ? t('settings.socks5.listeners.noAccountsWarning')
                      : t('settings.socks5.listeners.allowedAccountsHelper')}
                  </FormHelperText>
                  {form.allowedAccountIds.length > 0 && (
                    <Button
                      size="small"
                      sx={{ minWidth: 'auto', px: 0.75, flexShrink: 0 }}
                      onClick={() => setForm((previous) => ({ ...previous, allowedAccountIds: [] }))}
                    >
                      {t('settings.socks5.subscriptions.clearScope')}
                    </Button>
                  )}
                </Stack>
              </FormControl>
            ) : (
              <FormControl fullWidth>
                <InputLabel id="gateway-listener-auth-label">{t('settings.socks5.listeners.authPolicy')}</InputLabel>
                <Select
                  labelId="gateway-listener-auth-label"
                  value={form.requireAuthMode}
                  label={t('settings.socks5.listeners.authPolicy')}
                  onChange={(event) => setForm((previous) => ({ ...previous, requireAuthMode: event.target.value }))}
                >
                  <MenuItem value="inherit">{t('settings.socks5.listeners.auth.inherit')}</MenuItem>
                  <MenuItem value="required">{t('settings.socks5.listeners.auth.required')}</MenuItem>
                  <MenuItem value="disabled">{t('settings.socks5.listeners.auth.disabled')}</MenuItem>
                </Select>
                <FormHelperText>{t('settings.socks5.page.listenerAuthHelp')}</FormHelperText>
              </FormControl>
            )}

            {/* Live Deployment Preview Strip */}
            <Alert severity={encrypted && previewAccountCount === 0 ? 'warning' : 'info'}>
              <Stack spacing={0.5}>
                <Typography variant="body2" sx={{ fontFamily: 'monospace' }}>
                  Docker: {previewDockerEntries.map((entry) => `-p ${entry}`).join(' ')}
                </Typography>
                <Typography variant="caption">{t(`settings.socks5.listeners.udpCapability.preview.${previewUdp.udpMode}`)}</Typography>
                {encrypted && (
                  <Typography variant="caption">
                    {previewAccountCount === 0
                      ? t('settings.socks5.listeners.noAccountsWarning')
                      : t('settings.socks5.listeners.previewExpandCount', { count: previewAccountCount })}
                  </Typography>
                )}
              </Stack>
            </Alert>

            <FormControlLabel
              control={
                <Switch
                  checked={Boolean(form.enabled)}
                  onChange={(event) => setForm((previous) => ({ ...previous, enabled: event.target.checked }))}
                />
              }
              label={t('settings.socks5.listeners.enabled')}
            />
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={closeEditorDialog} disabled={saving}>
            {t('common.cancel')}
          </Button>
          <Button variant="contained" onClick={save} disabled={saving || Boolean(generating) || invalid}>
            {saving ? t('common.saving') : t('common.save')}
          </Button>
        </DialogActions>
      </Dialog>

      {/* Export Single-Listener Nodes & QR Dialog */}
      <Dialog open={linksDialog.open} onClose={closeLinksDialog} fullWidth maxWidth="md">
        <DialogTitle>{t('settings.socks5.listeners.exportLinksTitle', { id: linksDialog.listener?.id || '' })}</DialogTitle>
        <DialogContent dividers>
          {linksDialog.loading && <Typography color="text.secondary">{t('settings.socks5.page.loading')}</Typography>}
          {linksDialog.error && <Alert severity="error">{linksDialog.error}</Alert>}
          {!linksDialog.loading && !linksDialog.error && linksDialog.nodes.length === 0 && (
            <Typography color="text.secondary">{t('settings.socks5.listeners.noExportedNodes')}</Typography>
          )}
          {!linksDialog.loading && linksDialog.nodes.length > 0 && (
            <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', md: '1.3fr 1fr' } }}>
              <Stack spacing={1}>
                {linksDialog.nodes.map((node) => {
                  const selected = linksDialog.selectedNode?.link === node.link;
                  return (
                    <Box
                      key={`${node.listenerId}-${node.accountId}`}
                      sx={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 1,
                        p: 1,
                        border: 1.5,
                        borderColor: selected ? 'primary.main' : 'divider',
                        borderRadius: 1.5,
                        bgcolor: selected ? 'action.selected' : 'background.default'
                      }}
                    >
                      <ButtonBase
                        aria-pressed={selected}
                        onClick={() => setLinksDialog((prev) => ({ ...prev, selectedNode: node }))}
                        sx={{
                          flex: 1,
                          minWidth: 0,
                          textAlign: 'left',
                          justifyContent: 'flex-start',
                          borderRadius: 1,
                          px: 0.5,
                          py: 0.25
                        }}
                      >
                        <Box sx={{ minWidth: 0, width: '100%' }}>
                          <Typography variant="subtitle2" noWrap>
                            {node.name}
                          </Typography>
                          <Typography variant="caption" color="text.secondary" noWrap sx={{ display: 'block' }}>
                            {node.profileName || node.profileId} · {node.publicHost}:{node.publicPort}
                          </Typography>
                        </Box>
                      </ButtonBase>
                      <Button
                        size="small"
                        variant="outlined"
                        startIcon={<ContentCopy fontSize="small" />}
                        onClick={() => void handleCopy(node.link)}
                      >
                        {t('settings.socks5.page.copyShort')}
                      </Button>
                    </Box>
                  );
                })}
              </Stack>
              {linksDialog.selectedNode && (
                <Stack
                  spacing={1.5}
                  alignItems="center"
                  justifyContent="center"
                  sx={{ p: 2, border: 1, borderColor: 'divider', borderRadius: 1.5, bgcolor: 'background.default' }}
                >
                  <Typography variant="subtitle2" textAlign="center">
                    {linksDialog.selectedNode.name}
                  </Typography>
                  <Box sx={{ p: 1.5, bgcolor: '#ffffff', borderRadius: 1.5 }}>
                    <QRCodeSVG value={linksDialog.selectedNode.link} size={184} includeMargin={false} />
                  </Box>
                  <TextField
                    fullWidth
                    size="small"
                    value={linksDialog.selectedNode.link}
                    slotProps={{ input: { readOnly: true, sx: { fontFamily: 'monospace', fontSize: '0.78rem' } } }}
                  />
                </Stack>
              )}
            </Box>
          )}
        </DialogContent>
        <DialogActions>
          {linksDialog.nodes.length > 0 && (
            <Button
              startIcon={<ContentCopy fontSize="small" />}
              onClick={() => void handleCopy(linksDialog.nodes.map((n) => n.link).join('\n'))}
            >
              {t('settings.socks5.listeners.copyAllLinks')}
            </Button>
          )}
          <Button onClick={closeLinksDialog}>{t('common.close')}</Button>
        </DialogActions>
      </Dialog>
    </>
  );
}
