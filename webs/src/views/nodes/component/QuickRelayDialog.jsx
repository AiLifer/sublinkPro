import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import PropTypes from 'prop-types';
import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { QRCodeSVG } from 'qrcode.react';

import { useTheme } from '@mui/material/styles';
import useMediaQuery from '@mui/material/useMediaQuery';
import Alert from '@mui/material/Alert';
import Box from '@mui/material/Box';
import Button from '@mui/material/Button';
import Checkbox from '@mui/material/Checkbox';
import Chip from '@mui/material/Chip';
import CircularProgress from '@mui/material/CircularProgress';
import Collapse from '@mui/material/Collapse';
import Dialog from '@mui/material/Dialog';
import DialogActions from '@mui/material/DialogActions';
import DialogContent from '@mui/material/DialogContent';
import DialogTitle from '@mui/material/DialogTitle';
import FormControlLabel from '@mui/material/FormControlLabel';
import IconButton from '@mui/material/IconButton';
import List from '@mui/material/List';
import ListItemButton from '@mui/material/ListItemButton';
import MenuItem from '@mui/material/MenuItem';
import Skeleton from '@mui/material/Skeleton';
import Stack from '@mui/material/Stack';
import Switch from '@mui/material/Switch';
import TextField from '@mui/material/TextField';
import ToggleButton from '@mui/material/ToggleButton';
import ToggleButtonGroup from '@mui/material/ToggleButtonGroup';
import Tooltip from '@mui/material/Tooltip';
import Typography from '@mui/material/Typography';
import ArrowForwardIcon from '@mui/icons-material/ArrowForward';
import CheckIcon from '@mui/icons-material/Check';
import CloseIcon from '@mui/icons-material/Close';
import ContentCopyIcon from '@mui/icons-material/ContentCopy';
import ExpandLessIcon from '@mui/icons-material/ExpandLess';
import ExpandMoreIcon from '@mui/icons-material/ExpandMore';
import OpenInNewIcon from '@mui/icons-material/OpenInNew';
import QrCode2OutlinedIcon from '@mui/icons-material/QrCode2Outlined';

import useResolvedColorScheme from 'hooks/useResolvedColorScheme';
import { getSocks5Listeners, getSocks5Settings, quickCreateGatewayRelay } from 'api/proxyGateway';
import { copyText } from 'utils/clipboard';
import {
  ENCRYPTED_PROTOCOL_LIST,
  GATEWAY_PROTOCOL_META,
  getListenerTransports,
  getListenerUdpCapability,
  getUdpChipColor,
  isEncryptedProtocol
} from '../../socks5/gatewaySettings';
import { getNodeDialogPaperSx, getNodeFieldControlSx, getNodeThemeTokens } from '../nodeTheme';

const MAX_QUICK_RELAY_NODES = 32;
const MAX_DISPLAY_NAME_BYTES = 64;

function utf8ByteLength(str) {
  if (!str) return 0;
  if (typeof TextEncoder !== 'undefined') {
    return new TextEncoder().encode(str).length;
  }
  return str.length;
}

function resolveNodeName(node) {
  return String(node?.EffectiveName || node?.Name || node?.LinkName || '').trim();
}

function isLocalOrPrivateHost(host) {
  const value = String(host || '')
    .trim()
    .replace(/^\[|\]$/g, '')
    .toLowerCase();
  if (!value) return false;
  if (value === 'localhost' || value === '::1' || value === '0.0.0.0' || value.endsWith('.local')) {
    return true;
  }
  if (/^127\./.test(value) || /^10\./.test(value) || /^192\.168\./.test(value) || /^169\.254\./.test(value)) {
    return true;
  }
  const m = /^172\.(\d{1,3})\./.exec(value);
  if (m) {
    const second = Number(m[1]);
    if (second >= 16 && second <= 31) return true;
  }
  return false;
}

function sanitizeHostInput(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return '';
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      return parsed.hostname || trimmed;
    } catch {
      return trimmed;
    }
  }
  const withoutPath = trimmed.split('/')[0].trim();
  // Strip bare host:port (excluding IPv6 literals which have >=2 colons)
  const colonCount = (withoutPath.match(/:/g) || []).length;
  if (colonCount === 1 && /:\d+$/.test(withoutPath)) {
    return withoutPath.slice(0, withoutPath.lastIndexOf(':')).trim();
  }
  return withoutPath;
}

function hasInvalidHostSyntax(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return false;
  if (/\s/.test(trimmed) || trimmed.includes('://') || trimmed.includes('/')) return true;
  const colonCount = (trimmed.match(/:/g) || []).length;
  if (colonCount === 1) return true; // bare host:port
  return false;
}

function findNextAvailablePort(protocol, existingListeners) {
  const basePort = GATEWAY_PROTOCOL_META[protocol]?.quickRelayPort || 18388;
  const wanted = getListenerTransports(protocol);
  const conflicts = (port) =>
    existingListeners.some((item) => {
      if (!item.enabled || item.port !== port) return false;
      const existing = getListenerTransports(item.protocol, item.protocolOptions);
      return wanted.some((tr) => existing.includes(tr));
    });
  for (let offset = 0; offset < 200; offset++) {
    const candidate = basePort + offset;
    if (candidate <= 65535 && !conflicts(candidate)) return candidate;
  }
  return basePort;
}

function errorMessage(t, error) {
  const response = error?.response?.data;
  if (response?.i18nKey) return t(response.i18nKey, response.i18nParams || {});
  return response?.msg || error?.message || t('nodes.quickRelay.messages.failed');
}

export default function QuickRelayDialog({ open, nodes, onClose, showMessage }) {
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down('sm'));
  const navigate = useNavigate();
  const { t, i18n } = useTranslation();
  const { isDark } = useResolvedColorScheme();
  const tokens = getNodeThemeTokens(theme, isDark);
  const fieldControlSx = getNodeFieldControlSx(tokens);
  const panelSurface = isDark ? tokens.nestedPanelSurface : tokens.mutedPanelSurface;

  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState('');
  const [attemptedSubmit, setAttemptedSubmit] = useState(false);
  const [touchedFields, setTouchedFields] = useState({});

  const [workingNodes, setWorkingNodes] = useState([]);
  const [nodesExpanded, setNodesExpanded] = useState(false);

  const [gatewayEnabled, setGatewayEnabled] = useState(false);
  const [existingPublicHost, setExistingPublicHost] = useState('');
  const [editingPublicHost, setEditingPublicHost] = useState(false);
  const [publicHostInput, setPublicHostInput] = useState('');
  const [listeners, setListeners] = useState([]);
  const [selectedListenerIds, setSelectedListenerIds] = useState([]);

  const [mode, setMode] = useState('pool');
  const [customName, setCustomName] = useState('');
  const [respectNodeDialer, setRespectNodeDialer] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);

  const [createNewListener, setCreateNewListener] = useState(false);
  const [newProtocol, setNewProtocol] = useState('shadowsocks');
  const [newPort, setNewPort] = useState(String(GATEWAY_PROTOCOL_META.shadowsocks.quickRelayPort));
  const [portManuallyEdited, setPortManuallyEdited] = useState(false);
  const [newPublicPort, setNewPublicPort] = useState('');

  const [result, setResult] = useState(null);
  const [openQrIndex, setOpenQrIndex] = useState(-1);
  const [dockerSnippetTab, setDockerSnippetTab] = useState('compose');
  const [copiedKey, setCopiedKey] = useState('');

  const copyTimerRef = useRef(null);
  const loadSeqRef = useRef(0);
  const primaryCopyBtnRef = useRef(null);
  const errorBannerRef = useRef(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  // Auto-focus primary copy action when transitioning to result state (F7, F13)
  useEffect(() => {
    if (result && primaryCopyBtnRef.current) {
      primaryCopyBtnRef.current.focus();
    }
  }, [result]);

  // Scroll error banner into view when submitError occurs (F12)
  useEffect(() => {
    if (submitError && errorBannerRef.current) {
      errorBannerRef.current.scrollIntoView?.({ behavior: 'smooth', block: 'nearest' });
    }
  }, [submitError]);

  const encryptedListeners = useMemo(() => listeners.filter((item) => item.enabled && isEncryptedProtocol(item.protocol)), [listeners]);

  const disabledEncryptedCount = useMemo(
    () => listeners.filter((item) => !item.enabled && isEncryptedProtocol(item.protocol)).length,
    [listeners]
  );

  const isMulti = workingNodes.length > 1;
  const exceedsLimit = workingNodes.length > MAX_QUICK_RELAY_NODES;
  const unnamedNodesCount = useMemo(() => workingNodes.filter((n) => resolveNodeName(n) === '').length, [workingNodes]);

  const defaultNameHint = useMemo(() => {
    if (workingNodes.length === 0) return '';
    const first = resolveNodeName(workingNodes[0]) || t('nodes.quickRelay.nodePlaceholder');
    if (workingNodes.length === 1 || mode === 'per_node') {
      return t('nodes.quickRelay.defaultSingleNameTemplate', { node: first });
    }
    return t('nodes.quickRelay.defaultPoolNameTemplate', { node: first, count: workingNodes.length });
  }, [workingNodes, mode, t]);

  const loadGatewayState = useCallback(async () => {
    const seq = ++loadSeqRef.current;
    setLoading(true);
    setLoadError('');
    try {
      const [settingsRes, listenersRes] = await Promise.all([getSocks5Settings(), getSocks5Listeners()]);
      if (loadSeqRef.current !== seq) return;
      const cfg = settingsRes?.data || {};
      const list = Array.isArray(listenersRes?.data) ? listenersRes.data : [];
      const activeEncrypted = list.filter((item) => item.enabled && isEncryptedProtocol(item.protocol));

      const host = String(cfg.publicHost || '').trim();
      setGatewayEnabled(Boolean(cfg.enabled));
      setExistingPublicHost(host);
      setEditingPublicHost(!host);
      setPublicHostInput(host);
      setListeners(list);
      setSelectedListenerIds(activeEncrypted.map((item) => item.id));
      setCreateNewListener(activeEncrypted.length === 0);
      setNewPort(String(findNextAvailablePort('shadowsocks', list)));
      setPortManuallyEdited(false);
    } catch (error) {
      if (loadSeqRef.current !== seq) return;
      setLoadError(errorMessage(t, error));
    } finally {
      if (loadSeqRef.current === seq) {
        setLoading(false);
      }
    }
  }, [t]);

  useEffect(() => {
    if (!open) {
      loadSeqRef.current += 1;
      return;
    }
    const initialNodes = Array.isArray(nodes) ? nodes.filter((n) => n && n.ID > 0) : [];
    setWorkingNodes(initialNodes);
    setNodesExpanded(false);
    setResult(null);
    setSubmitError('');
    setAttemptedSubmit(false);
    setTouchedFields({});
    setOpenQrIndex(-1);
    setDockerSnippetTab('compose');
    setCopiedKey('');
    setCustomName('');
    setRespectNodeDialer(false);
    setAdvancedOpen(false);
    setMode(initialNodes.length > 1 ? 'pool' : 'per_node');
    setNewProtocol('shadowsocks');
    setNewPort(String(GATEWAY_PROTOCOL_META.shadowsocks.quickRelayPort));
    setPortManuallyEdited(false);
    setNewPublicPort('');
    void loadGatewayState();
  }, [open, nodes, loadGatewayState]);

  const markTouched = (field) => {
    setTouchedFields((prev) => (prev[field] ? prev : { ...prev, [field]: true }));
  };

  const toggleListener = (id) => {
    markTouched('listeners');
    setSelectedListenerIds((prev) => (prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]));
  };

  const handleProtocolChange = (protocol) => {
    setNewProtocol(protocol);
    if (!portManuallyEdited) {
      setNewPort(String(findNextAvailablePort(protocol, listeners)));
    }
  };

  const handleToggleCreateNewListener = () => {
    setCreateNewListener((prev) => {
      const next = !prev;
      if (next && !portManuallyEdited) {
        setNewPort(String(findNextAvailablePort(newProtocol, listeners)));
      }
      return next;
    });
  };

  const handleRemoveNode = (id) => {
    setWorkingNodes((prev) => {
      if (prev.length <= 1) return prev;
      const next = prev.filter((n) => n.ID !== id);
      if (next.length <= 1) setMode('per_node');
      return next;
    });
  };

  const handleTrimToLimit = () => {
    setWorkingNodes((prev) => prev.slice(0, MAX_QUICK_RELAY_NODES));
  };

  // Current browser hostname check (F8)
  const currentBrowserHost = typeof window !== 'undefined' ? String(window.location?.hostname || '').trim() : '';
  const currentBrowserHostIsPrivate = isLocalOrPrivateHost(currentBrowserHost);

  // Check if all selected existing listeners already have their own publicHost override (F4)
  const selectedExistingListeners = useMemo(
    () => encryptedListeners.filter((item) => selectedListenerIds.includes(item.id)),
    [encryptedListeners, selectedListenerIds]
  );
  const allTargetsHaveOwnPublicHost =
    !createNewListener &&
    selectedExistingListeners.length > 0 &&
    selectedExistingListeners.every((item) => Boolean(String(item.publicHost || '').trim()));

  // Validations (F1, F2, F4, F8, F10)
  const customNameBytes = utf8ByteLength(customName.trim());
  const customNameError =
    (!isMulti || mode === 'pool') && customNameBytes > MAX_DISPLAY_NAME_BYTES
      ? t('nodes.quickRelay.validation.nameTooLong', { max: MAX_DISPLAY_NAME_BYTES, current: customNameBytes })
      : '';

  const trimmedNewPort = newPort.trim();
  const parsedNewPort = /^\d+$/.test(trimmedNewPort) ? Number(trimmedNewPort) : NaN;
  const newPortConflict = useMemo(() => {
    if (!createNewListener || !Number.isInteger(parsedNewPort) || parsedNewPort < 1 || parsedNewPort > 65535) return null;
    const wantedTransports = getListenerTransports(newProtocol);
    return (
      listeners.find((item) => {
        if (!item.enabled || item.port !== parsedNewPort) return false;
        const existingTransports = getListenerTransports(item.protocol, item.protocolOptions);
        return wantedTransports.some((tr) => existingTransports.includes(tr));
      }) || null
    );
  }, [createNewListener, parsedNewPort, newProtocol, listeners]);

  const newPortError = useMemo(() => {
    if (!createNewListener) return '';
    if (!trimmedNewPort || !Number.isInteger(parsedNewPort) || parsedNewPort < 1 || parsedNewPort > 65535) {
      return t('nodes.quickRelay.validation.portRange');
    }
    if (newPortConflict) {
      return t('nodes.quickRelay.validation.portConflict', { id: newPortConflict.id, port: parsedNewPort });
    }
    return '';
  }, [createNewListener, trimmedNewPort, parsedNewPort, newPortConflict, t]);

  const trimmedNewPublicPort = newPublicPort.trim();
  const parsedNewPublicPort = trimmedNewPublicPort === '' ? 0 : /^\d+$/.test(trimmedNewPublicPort) ? Number(trimmedNewPublicPort) : NaN;
  const newPublicPortError = useMemo(() => {
    if (!createNewListener || trimmedNewPublicPort === '') return '';
    if (!Number.isInteger(parsedNewPublicPort) || parsedNewPublicPort < 1 || parsedNewPublicPort > 65535) {
      return t('nodes.quickRelay.validation.portRange');
    }
    return '';
  }, [createNewListener, trimmedNewPublicPort, parsedNewPublicPort, t]);

  const sanitizedHost = sanitizeHostInput(publicHostInput);
  const effectivePublicHost = (editingPublicHost ? sanitizedHost : existingPublicHost).trim();
  const publicHostError = useMemo(() => {
    if (allTargetsHaveOwnPublicHost && !editingPublicHost) return '';
    if (!effectivePublicHost) {
      return allTargetsHaveOwnPublicHost ? '' : t('nodes.quickRelay.validation.publicHostRequired');
    }
    if (editingPublicHost && hasInvalidHostSyntax(publicHostInput)) {
      return t('nodes.quickRelay.validation.publicHostSyntax');
    }
    return '';
  }, [allTargetsHaveOwnPublicHost, editingPublicHost, effectivePublicHost, publicHostInput, t]);

  const publicHostIsPrivate = useMemo(
    () => Boolean(effectivePublicHost) && !publicHostError && isLocalOrPrivateHost(effectivePublicHost),
    [effectivePublicHost, publicHostError]
  );

  const hasAnyListener = selectedListenerIds.length > 0 || createNewListener;
  const totalSelectedListeners = selectedListenerIds.length + (createNewListener ? 1 : 0);

  const primaryBlocker = useMemo(() => {
    if (workingNodes.length === 0) return t('nodes.quickRelay.validation.noNodes');
    if (exceedsLimit) return t('nodes.quickRelay.tooManyNodes', { max: MAX_QUICK_RELAY_NODES });
    if (customNameError) return customNameError;
    if (!hasAnyListener) return t('nodes.quickRelay.validation.listenerRequired');
    if (newPortError) return newPortError;
    if (newPublicPortError) return newPublicPortError;
    if (publicHostError) return publicHostError;
    return '';
  }, [workingNodes.length, exceedsLimit, customNameError, hasAnyListener, newPortError, newPublicPortError, publicHostError, t]);

  // Show red errors on fields only after touch/submit or non-empty invalid input (F1)
  const showPublicHostError = Boolean(publicHostError && (attemptedSubmit || touchedFields.publicHost || publicHostInput.trim() !== ''));
  const showNewPortError = Boolean(newPortError && (attemptedSubmit || touchedFields.newPort || trimmedNewPort !== ''));
  const showNewPublicPortError = Boolean(
    newPublicPortError && (attemptedSubmit || touchedFields.newPublicPort || trimmedNewPublicPort !== '')
  );
  const showFooterError = Boolean(
    primaryBlocker &&
    (attemptedSubmit || Object.keys(touchedFields).length > 0 || exceedsLimit || Boolean(customNameError) || Boolean(newPortConflict))
  );

  const canSubmit = !loading && !submitting && !loadError && !primaryBlocker;

  const handleSubmit = async (event) => {
    if (event) event.preventDefault();
    setAttemptedSubmit(true);
    const cleanedHost = sanitizeHostInput(publicHostInput);
    if (editingPublicHost && cleanedHost !== publicHostInput.trim()) {
      setPublicHostInput(cleanedHost);
    }
    // Re-check using cleaned host so pasting a URL and pressing Enter works seamlessly (F8)
    const hostReady = Boolean(cleanedHost || existingPublicHost || allTargetsHaveOwnPublicHost);
    if (
      loading ||
      submitting ||
      loadError ||
      workingNodes.length === 0 ||
      exceedsLimit ||
      Boolean(customNameError) ||
      !hasAnyListener ||
      Boolean(newPortError) ||
      Boolean(newPublicPortError) ||
      !hostReady
    ) {
      return;
    }

    setSubmitting(true);
    setSubmitError('');
    try {
      const payload = {
        nodeIds: workingNodes.map((n) => n.ID),
        mode: isMulti ? mode : 'per_node',
        name: !isMulti || mode === 'pool' ? customName.trim() : '',
        locale: i18n.language || 'zh-CN',
        listenerIds: selectedListenerIds,
        publicHost: editingPublicHost ? cleanedHost : existingPublicHost,
        respectNodeDialer
      };
      if (createNewListener) {
        payload.newListener = {
          protocol: newProtocol,
          port: parsedNewPort,
          publicPort: parsedNewPublicPort,
          listenAddress: '0.0.0.0'
        };
      }
      const response = await quickCreateGatewayRelay(payload);
      setResult(response?.data || { nodes: [] });
      showMessage?.(t('nodes.quickRelay.messages.created'));
    } catch (error) {
      setSubmitError(errorMessage(t, error));
    } finally {
      setSubmitting(false);
    }
  };

  const handleFormKeyDown = (event) => {
    if ((event.metaKey || event.ctrlKey) && event.key === 'Enter') {
      event.preventDefault();
      void handleSubmit();
    }
  };

  const triggerCopiedFeedback = (key) => {
    setCopiedKey(key);
    if (copyTimerRef.current) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopiedKey(''), 1500);
  };

  const handleCopy = async (text, feedbackKey, msgKey = 'nodes.quickRelay.messages.copied') => {
    const ok = await copyText(text);
    if (ok && feedbackKey) triggerCopiedFeedback(feedbackKey);
    showMessage?.(t(ok ? msgKey : 'settings.socks5.page.copyFailed'), ok ? 'success' : 'error');
  };

  const handleCopyAll = async () => {
    const links = (result?.nodes || [])
      .map((item) => item.link)
      .filter(Boolean)
      .join('\n');
    if (!links) return;
    await handleCopy(links, 'copy-all', 'nodes.quickRelay.messages.copiedAll');
  };

  const handleGoToGateway = () => {
    onClose();
    navigate('/system/proxy-gateway');
  };

  const handleDialogClose = (_, reason) => {
    if (submitting) return;
    if (result && reason === 'backdropClick') return;
    onClose();
  };

  const displayedNodes = nodesExpanded ? workingNodes : workingNodes.slice(0, 6);
  const hiddenNodeCount = Math.max(0, workingNodes.length - displayedNodes.length);

  const expectedAccountCount = !isMulti || mode === 'pool' ? 1 : workingNodes.length;
  const expectedLinkCount = expectedAccountCount * totalSelectedListeners;

  const activeDockerText = dockerSnippetTab === 'flags' && result?.dockerFlags ? result.dockerFlags : result?.composeSnippet || '';
  const autoGenHintKey = `nodes.quickRelay.autoGenHints.${newProtocol}`;
  const newProtocolUdp = getListenerUdpCapability(newProtocol);

  return (
    <Dialog
      open={open}
      onClose={handleDialogClose}
      fullScreen={isMobile}
      maxWidth="sm"
      fullWidth
      PaperProps={{ sx: getNodeDialogPaperSx(theme, tokens) }}
    >
      <DialogTitle
        sx={{
          color: tokens.primaryText,
          bgcolor: tokens.mutedPanelSurface,
          borderBottom: '1px solid',
          borderColor: tokens.panelBorder,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          pr: 1.5
        }}
      >
        <Typography component="span" variant="h4" sx={{ fontSize: '1.05rem', fontWeight: 600 }}>
          {result ? t('nodes.quickRelay.resultTitle') : t('nodes.quickRelay.title')}
        </Typography>
        <IconButton size="small" onClick={onClose} disabled={submitting} aria-label={t('common.close')}>
          <CloseIcon fontSize="small" />
        </IconButton>
      </DialogTitle>

      <DialogContent dividers sx={{ bgcolor: 'transparent', borderColor: tokens.panelBorder }}>
        {loading ? (
          <Stack spacing={1.5} sx={{ py: 1 }} role="status" aria-busy="true" aria-label={t('settings.socks5.page.loading')}>
            <Skeleton variant="rounded" height={40} />
            <Skeleton variant="rounded" height={56} />
            <Skeleton variant="rounded" height={96} />
          </Stack>
        ) : loadError ? (
          <Alert
            severity="error"
            action={
              <Button color="inherit" size="small" onClick={() => void loadGatewayState()}>
                {t('settings.socks5.page.retry')}
              </Button>
            }
          >
            {loadError}
          </Alert>
        ) : result ? (
          <Stack spacing={2} aria-live="polite">
            {/* F7: Clear green success peak header + primary copy action */}
            <Alert severity="success" sx={{ '& .MuiAlert-message': { width: '100%' } }}>
              <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1} alignItems={{ sm: 'center' }} justifyContent="space-between">
                <Typography variant="body2" sx={{ fontWeight: 600 }}>
                  {t('nodes.quickRelay.resultSummary', { count: result.nodes?.length || 0 })}
                </Typography>
                {(result.nodes?.length || 0) > 1 && (
                  <Button
                    ref={primaryCopyBtnRef}
                    size="small"
                    variant="contained"
                    color={copiedKey === 'copy-all' ? 'success' : 'primary'}
                    startIcon={copiedKey === 'copy-all' ? <CheckIcon fontSize="small" /> : <ContentCopyIcon fontSize="small" />}
                    onClick={() => void handleCopyAll()}
                    sx={{ flexShrink: 0 }}
                  >
                    {copiedKey === 'copy-all' ? t('nodes.quickRelay.copiedShort') : t('nodes.quickRelay.copyAll')}
                  </Button>
                )}
              </Stack>
            </Alert>

            {/* Compact Docker port publish card right below success banner when a new listener was created */}
            {result.composeSnippet && (
              <Alert severity="warning" sx={{ '& .MuiAlert-message': { width: '100%' } }}>
                <Stack spacing={1}>
                  <Stack direction="row" alignItems="center" justifyContent="space-between" flexWrap="wrap" gap={1}>
                    <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                      {t('nodes.quickRelay.dockerPortsHint')}
                    </Typography>
                    <Stack direction="row" spacing={0.5} alignItems="center">
                      {result.dockerFlags && (
                        <ToggleButtonGroup
                          size="small"
                          exclusive
                          aria-label={t('nodes.quickRelay.dockerFormatToggle')}
                          value={dockerSnippetTab}
                          onChange={(_, v) => v && setDockerSnippetTab(v)}
                          sx={{ '& .MuiToggleButton-root': { py: 0.25, px: 0.75, fontSize: '0.72rem' } }}
                        >
                          <ToggleButton value="compose">Compose</ToggleButton>
                          <ToggleButton value="flags">docker run</ToggleButton>
                        </ToggleButtonGroup>
                      )}
                      <Button
                        size="small"
                        variant="outlined"
                        color={copiedKey === 'docker' ? 'success' : 'inherit'}
                        startIcon={copiedKey === 'docker' ? <CheckIcon fontSize="small" /> : <ContentCopyIcon fontSize="small" />}
                        onClick={() => void handleCopy(activeDockerText, 'docker', 'settings.socks5.page.copiedSnippet')}
                      >
                        {copiedKey === 'docker' ? t('nodes.quickRelay.copiedShort') : t('common.copy')}
                      </Button>
                    </Stack>
                  </Stack>
                  <Box
                    component="pre"
                    sx={{
                      m: 0,
                      p: 1,
                      borderRadius: 1,
                      bgcolor: panelSurface,
                      border: '1px solid',
                      borderColor: tokens.softBorder,
                      fontFamily: 'monospace',
                      fontSize: '0.78rem',
                      whiteSpace: 'pre-wrap',
                      wordBreak: 'break-all'
                    }}
                  >
                    {activeDockerText}
                  </Box>
                </Stack>
              </Alert>
            )}

            {/* F10: Avoid nested scroll on mobile fullScreen */}
            <Stack spacing={1} sx={isMobile ? undefined : { maxHeight: 360, overflowY: 'auto', pr: 0.25 }}>
              {(result.nodes || []).map((item, idx) => {
                const rowKey = `${item.listenerId}-${item.accountId}`;
                const qrExpanded = openQrIndex === idx;
                const isCopied = copiedKey === rowKey;
                return (
                  <Box
                    key={rowKey}
                    sx={{
                      p: 1.5,
                      borderRadius: 1.5,
                      border: '1px solid',
                      borderColor: tokens.softBorder,
                      bgcolor: panelSurface
                    }}
                  >
                    <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1} alignItems={{ sm: 'center' }} justifyContent="space-between">
                      <Box sx={{ minWidth: 0, flex: 1 }}>
                        <Typography variant="subtitle2" sx={{ fontWeight: 600, color: tokens.primaryText }} noWrap>
                          {item.name}
                        </Typography>
                        <Typography
                          variant="caption"
                          sx={{
                            color: tokens.secondaryText,
                            fontFamily: 'monospace',
                            fontVariantNumeric: 'tabular-nums',
                            display: 'block'
                          }}
                        >
                          {t(`settings.socks5.listeners.protocols.${item.protocol}`)} · {item.publicHost}:{item.publicPort}
                        </Typography>
                      </Box>
                      <Stack direction="row" spacing={0.5} flexShrink={0} justifyContent={{ xs: 'flex-end', sm: 'flex-start' }}>
                        <Tooltip title={t('nodes.quickRelay.toggleQr')}>
                          <IconButton
                            size="small"
                            color={qrExpanded ? 'primary' : 'default'}
                            aria-label={t('nodes.quickRelay.toggleQr')}
                            aria-expanded={qrExpanded}
                            onClick={() => setOpenQrIndex(qrExpanded ? -1 : idx)}
                          >
                            <QrCode2OutlinedIcon fontSize="small" />
                          </IconButton>
                        </Tooltip>
                        <Button
                          ref={idx === 0 && (result.nodes?.length || 0) === 1 ? primaryCopyBtnRef : undefined}
                          size="small"
                          variant="outlined"
                          color={isCopied ? 'success' : 'primary'}
                          startIcon={isCopied ? <CheckIcon fontSize="small" /> : <ContentCopyIcon fontSize="small" />}
                          onClick={() => void handleCopy(item.link, rowKey)}
                        >
                          {isCopied ? t('nodes.quickRelay.copiedShort') : t('common.copy')}
                        </Button>
                      </Stack>
                    </Stack>

                    <Typography
                      variant="caption"
                      title={item.link}
                      sx={{
                        mt: 0.75,
                        px: 1,
                        py: 0.5,
                        borderRadius: 1,
                        display: 'block',
                        fontFamily: 'monospace',
                        fontSize: '0.74rem',
                        color: tokens.secondaryText,
                        bgcolor: tokens.mutedPanelSurface,
                        border: '1px solid',
                        borderColor: tokens.softBorder,
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                        userSelect: 'all'
                      }}
                    >
                      {item.link}
                    </Typography>

                    <Collapse in={qrExpanded} unmountOnExit>
                      <Stack
                        alignItems="center"
                        spacing={1}
                        sx={{ mt: 1.5, pt: 1.5, borderTop: '1px solid', borderColor: tokens.softBorder }}
                      >
                        <Box
                          role="img"
                          aria-label={t('nodes.quickRelay.qrCodeAlt', { name: item.name })}
                          sx={{ p: 1.5, bgcolor: '#ffffff', borderRadius: 1.5, border: '1px solid', borderColor: tokens.softBorder }}
                        >
                          <QRCodeSVG value={item.link} size={172} includeMargin={false} />
                        </Box>
                        <TextField
                          fullWidth
                          size="small"
                          value={item.link}
                          slotProps={{
                            htmlInput: { 'aria-label': t('nodes.quickRelay.linkInputAria', { name: item.name }) },
                            input: { readOnly: true, sx: { fontFamily: 'monospace', fontSize: '0.78rem' } }
                          }}
                        />
                      </Stack>
                    </Collapse>
                  </Box>
                );
              })}
            </Stack>

            <Typography variant="caption" sx={{ color: tokens.secondaryText }}>
              {t('nodes.quickRelay.manageLaterHint')}
            </Typography>
          </Stack>
        ) : (
          <Box component="form" id="quick-relay-form" onSubmit={handleSubmit} onKeyDown={handleFormKeyDown} noValidate>
            <Stack spacing={2}>
              {/* Compact domain topology strip (neutral chips, no misleading green status color) */}
              <Stack
                direction="row"
                spacing={0.75}
                alignItems="center"
                flexWrap="wrap"
                useFlexGap
                sx={{
                  px: 1.25,
                  py: 0.9,
                  borderRadius: 1.5,
                  border: '1px solid',
                  borderColor: tokens.softBorder,
                  bgcolor: panelSurface
                }}
              >
                <Chip size="small" variant="outlined" label={t('nodes.quickRelay.topologyClient')} />
                <ArrowForwardIcon sx={{ fontSize: 15, color: tokens.secondaryText }} />
                <Chip size="small" color="primary" variant="outlined" label={t('nodes.quickRelay.topologyGateway')} />
                <ArrowForwardIcon sx={{ fontSize: 15, color: tokens.secondaryText }} />
                <Chip size="small" variant="outlined" label={t('nodes.quickRelay.topologyLanding', { count: workingNodes.length })} />
              </Stack>

              {/* Selected landing nodes summary (F5: always keep named chips removable even when cross-page items exist) */}
              <Box
                sx={{
                  p: 1.5,
                  borderRadius: 1.5,
                  border: '1px solid',
                  borderColor: tokens.softBorder,
                  bgcolor: panelSurface
                }}
              >
                <Stack direction="row" alignItems="center" justifyContent="space-between" sx={{ mb: 0.75 }}>
                  <Typography variant="caption" sx={{ color: tokens.secondaryText, fontWeight: 600 }}>
                    {t('nodes.quickRelay.selectedLandingNodes', { count: workingNodes.length })}
                  </Typography>
                  {workingNodes.length > 6 && (
                    <Button
                      size="small"
                      aria-expanded={nodesExpanded}
                      sx={{ minWidth: 'auto', px: 0.5, py: 0, fontSize: '0.75rem' }}
                      onClick={() => setNodesExpanded((prev) => !prev)}
                    >
                      {nodesExpanded ? t('nodes.quickRelay.collapseNodes') : t('nodes.quickRelay.expandAllNodes')}
                    </Button>
                  )}
                </Stack>
                <Stack
                  direction="row"
                  spacing={0.75}
                  flexWrap="wrap"
                  useFlexGap
                  sx={nodesExpanded ? { maxHeight: 120, overflowY: 'auto' } : undefined}
                >
                  {displayedNodes.map((node) => (
                    <Chip
                      key={node.ID}
                      size="small"
                      variant="outlined"
                      label={resolveNodeName(node) || `#${node.ID}`}
                      onDelete={workingNodes.length > 1 ? () => handleRemoveNode(node.ID) : undefined}
                    />
                  ))}
                  {hiddenNodeCount > 0 && (
                    <Chip
                      size="small"
                      clickable
                      aria-label={t('nodes.quickRelay.expandAllNodes')}
                      label={`+${hiddenNodeCount}`}
                      onClick={() => setNodesExpanded(true)}
                    />
                  )}
                </Stack>
                {unnamedNodesCount > 0 && (
                  <Typography variant="caption" sx={{ color: tokens.secondaryText, display: 'block', mt: 0.75 }}>
                    {t('nodes.quickRelay.crossPageSelectionHint', { count: unnamedNodesCount })}
                  </Typography>
                )}
              </Box>

              {exceedsLimit && (
                <Alert
                  severity="warning"
                  action={
                    <Button color="inherit" size="small" onClick={handleTrimToLimit}>
                      {t('nodes.quickRelay.keepFirstN', { max: MAX_QUICK_RELAY_NODES })}
                    </Button>
                  }
                >
                  {t('nodes.quickRelay.tooManyNodes', { max: MAX_QUICK_RELAY_NODES })}
                </Alert>
              )}

              {/* Multi-node strategy selector */}
              {isMulti && (
                <Box>
                  <Typography id="quick-relay-mode-label" variant="subtitle2" sx={{ mb: 0.75, color: tokens.primaryText }}>
                    {t('nodes.quickRelay.modeLabel')}
                  </Typography>
                  <ToggleButtonGroup
                    fullWidth
                    exclusive
                    size="small"
                    color="primary"
                    aria-labelledby="quick-relay-mode-label"
                    value={mode}
                    onChange={(_, next) => next && setMode(next)}
                  >
                    <ToggleButton value="pool">{t('nodes.quickRelay.modePool')}</ToggleButton>
                    <ToggleButton value="per_node">{t('nodes.quickRelay.modePerNode')}</ToggleButton>
                  </ToggleButtonGroup>
                  <Typography variant="caption" sx={{ color: tokens.secondaryText, display: 'block', mt: 0.5 }}>
                    {mode === 'pool' ? t('nodes.quickRelay.modePoolHelper') : t('nodes.quickRelay.modePerNodeHelper')}
                  </Typography>
                </Box>
              )}

              {/* Relay display name with 64-byte UTF-8 validation (F3, F10) */}
              {!isMulti || mode === 'pool' ? (
                <TextField
                  fullWidth
                  size="small"
                  label={t('nodes.quickRelay.nameLabel')}
                  placeholder={defaultNameHint}
                  value={customName}
                  onChange={(e) => setCustomName(e.target.value)}
                  error={Boolean(customNameError)}
                  helperText={
                    customNameError ||
                    (customName.trim() ? `${customNameBytes}/${MAX_DISPLAY_NAME_BYTES} B` : t('nodes.quickRelay.nameHelperConcise'))
                  }
                  sx={fieldControlSx}
                />
              ) : (
                <Typography variant="caption" sx={{ color: tokens.secondaryText }}>
                  {t('nodes.quickRelay.perNodeNameHelper', { example: defaultNameHint })}
                </Typography>
              )}

              {/* Target encrypted listeners (F2 P0 FIXED: non-nested role="checkbox" ListItemButton + keyboard Space/Enter) */}
              <Box>
                <Stack direction="row" alignItems="center" justifyContent="space-between" sx={{ mb: 0.75 }}>
                  <Typography variant="subtitle2" sx={{ color: tokens.primaryText }}>
                    {t('nodes.quickRelay.listenersLabel')}
                  </Typography>
                  {encryptedListeners.length > 0 && (
                    <Button size="small" sx={{ minWidth: 'auto', px: 0.75 }} onClick={handleToggleCreateNewListener}>
                      {createNewListener ? t('nodes.quickRelay.cancelNewListener') : t('nodes.quickRelay.addNewListener')}
                    </Button>
                  )}
                </Stack>

                {encryptedListeners.length > 0 ? (
                  <List disablePadding sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                    {encryptedListeners.map((listener) => {
                      const checked = selectedListenerIds.includes(listener.id);
                      const effectivePort = listener.publicPort > 0 ? listener.publicPort : listener.port;
                      const portDisplay =
                        listener.publicPort > 0 && listener.publicPort !== listener.port
                          ? `:${listener.publicPort} → :${listener.port}`
                          : `:${effectivePort}`;
                      const hostSuffix = listener.publicHost ? ` · ${listener.publicHost}` : '';
                      const { udpMode } = getListenerUdpCapability(listener);
                      const udpChipColor = getUdpChipColor(udpMode);
                      return (
                        <ListItemButton
                          key={listener.id}
                          role="checkbox"
                          aria-checked={checked}
                          selected={checked}
                          onClick={() => toggleListener(listener.id)}
                          sx={{
                            px: 1.25,
                            py: 0.75,
                            borderRadius: 1.5,
                            border: '1px solid',
                            borderColor: checked ? tokens.selectedBorder : tokens.softBorder,
                            bgcolor: checked ? panelSurface : 'transparent',
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            gap: 1
                          }}
                        >
                          <Stack direction="row" spacing={1} alignItems="center" sx={{ minWidth: 0 }}>
                            <Checkbox
                              edge="start"
                              size="small"
                              checked={checked}
                              tabIndex={-1}
                              disableRipple
                              slotProps={{ input: { 'aria-hidden': true } }}
                              sx={{ p: 0.25 }}
                            />
                            <Box sx={{ minWidth: 0 }}>
                              <Typography variant="body2" sx={{ fontWeight: 600, color: tokens.primaryText }} noWrap>
                                {t(`settings.socks5.listeners.protocols.${listener.protocol}`)}{' '}
                                <Box component="span" sx={{ fontFamily: 'monospace', fontVariantNumeric: 'tabular-nums' }}>
                                  {portDisplay}
                                </Box>
                              </Typography>
                              <Typography
                                variant="caption"
                                sx={{ color: tokens.secondaryText, fontFamily: 'monospace', display: 'block' }}
                                noWrap
                              >
                                {listener.id} · {listener.listenAddress || '0.0.0.0'}
                                {hostSuffix}
                              </Typography>
                            </Box>
                          </Stack>
                          <Tooltip title={t(`settings.socks5.listeners.udpCapability.tooltip.${udpMode}`)}>
                            <Chip
                              size="small"
                              variant="outlined"
                              color={udpChipColor}
                              label={t(`settings.socks5.listeners.udpCapability.short.${udpMode}`)}
                              sx={{ flexShrink: 0 }}
                            />
                          </Tooltip>
                        </ListItemButton>
                      );
                    })}
                  </List>
                ) : (
                  <Alert severity="info" sx={{ mb: 1 }}>
                    {t('nodes.quickRelay.noListenersHint')}
                  </Alert>
                )}

                {disabledEncryptedCount > 0 && (
                  <Typography variant="caption" sx={{ color: tokens.secondaryText, display: 'block', mt: 0.5 }}>
                    {t('nodes.quickRelay.disabledListenersHidden', { count: disabledEncryptedCount })}
                  </Typography>
                )}

                {!hasAnyListener && (attemptedSubmit || touchedFields.listeners) && (
                  <Typography variant="caption" color="error" sx={{ display: 'block', mt: 0.5 }}>
                    {t('nodes.quickRelay.validation.listenerRequired')}
                  </Typography>
                )}

                {/* F8, F9: Full-width protocol row + numeric text ports + publicPort helper + protocol-specific hint */}
                <Collapse in={createNewListener} unmountOnExit>
                  <Box
                    sx={{
                      mt: 1.25,
                      p: 1.5,
                      borderRadius: 1.5,
                      border: '1px solid',
                      borderColor: tokens.softBorder,
                      bgcolor: panelSurface
                    }}
                  >
                    <Typography variant="caption" sx={{ fontWeight: 600, display: 'block', mb: 1.25, color: tokens.primaryText }}>
                      {t('nodes.quickRelay.newListenerSection')}
                    </Typography>
                    <Stack spacing={1.25}>
                      <TextField
                        select
                        size="small"
                        fullWidth
                        label={t('settings.socks5.listeners.protocol')}
                        value={newProtocol}
                        onChange={(e) => handleProtocolChange(e.target.value)}
                        sx={fieldControlSx}
                      >
                        {ENCRYPTED_PROTOCOL_LIST.map((protoId) => (
                          <MenuItem key={protoId} value={protoId}>
                            {t(`nodes.quickRelay.protocolOptions.${protoId}`)}
                          </MenuItem>
                        ))}
                      </TextField>
                      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.25}>
                        <TextField
                          size="small"
                          fullWidth
                          type="text"
                          label={t('settings.socks5.form.port')}
                          value={newPort}
                          onChange={(e) => {
                            setPortManuallyEdited(true);
                            setNewPort(e.target.value.replace(/[^\d]/g, ''));
                          }}
                          onBlur={() => markTouched('newPort')}
                          error={showNewPortError}
                          helperText={showNewPortError ? newPortError : t('nodes.quickRelay.containerPortHelper')}
                          slotProps={{ htmlInput: { inputMode: 'numeric', maxLength: 5 } }}
                          sx={fieldControlSx}
                        />
                        <TextField
                          size="small"
                          fullWidth
                          type="text"
                          label={t('settings.socks5.listeners.publicPort')}
                          placeholder={newPort}
                          value={newPublicPort}
                          onChange={(e) => setNewPublicPort(e.target.value.replace(/[^\d]/g, ''))}
                          onBlur={() => markTouched('newPublicPort')}
                          error={showNewPublicPortError}
                          helperText={showNewPublicPortError ? newPublicPortError : t('nodes.quickRelay.publicPortShortHelper')}
                          slotProps={{ htmlInput: { inputMode: 'numeric', maxLength: 5 } }}
                          sx={fieldControlSx}
                        />
                      </Stack>
                    </Stack>
                    <Stack direction="row" spacing={0.75} alignItems="center" useFlexGap flexWrap="wrap" sx={{ mt: 0.75 }}>
                      <Chip
                        size="small"
                        variant="outlined"
                        color={getUdpChipColor(newProtocolUdp.udpMode)}
                        label={t(`settings.socks5.listeners.udpCapability.short.${newProtocolUdp.udpMode}`)}
                        sx={{ height: 20, fontSize: '0.7rem' }}
                      />
                      <Typography variant="caption" sx={{ color: tokens.secondaryText }}>
                        {t(autoGenHintKey)}
                      </Typography>
                    </Stack>
                  </Box>
                </Collapse>
              </Box>

              {/* Public host section (F1, F4, F8: editable existing host + private IP warning on both existing & new) */}
              <Stack spacing={1}>
                {editingPublicHost ? (
                  <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1} alignItems={{ sm: 'flex-start' }}>
                    <TextField
                      fullWidth
                      size="small"
                      required={!allTargetsHaveOwnPublicHost}
                      label={t('settings.socks5.form.publicHost')}
                      placeholder="relay.example.com"
                      value={publicHostInput}
                      onChange={(e) => setPublicHostInput(e.target.value)}
                      onBlur={() => {
                        markTouched('publicHost');
                        const cleaned = sanitizeHostInput(publicHostInput);
                        if (cleaned !== publicHostInput.trim()) setPublicHostInput(cleaned);
                      }}
                      error={showPublicHostError}
                      helperText={showPublicHostError ? publicHostError : t('nodes.quickRelay.publicHostRequiredHelper')}
                      sx={fieldControlSx}
                    />
                    <Stack direction="row" spacing={0.5} sx={{ mt: { sm: 0.5 }, flexShrink: 0 }}>
                      <Tooltip
                        title={
                          currentBrowserHostIsPrivate
                            ? t('nodes.quickRelay.validation.privateCurrentHostTooltip', { host: currentBrowserHost })
                            : ''
                        }
                      >
                        <span>
                          <Button
                            size="small"
                            variant="outlined"
                            disabled={!currentBrowserHost || currentBrowserHostIsPrivate}
                            onClick={() => {
                              markTouched('publicHost');
                              setPublicHostInput(currentBrowserHost);
                            }}
                          >
                            {t('settings.socks5.form.useCurrentHost')}
                          </Button>
                        </span>
                      </Tooltip>
                      {existingPublicHost && (
                        <Button
                          size="small"
                          color="inherit"
                          onClick={() => {
                            setPublicHostInput(existingPublicHost);
                            setEditingPublicHost(false);
                          }}
                        >
                          {t('common.cancel')}
                        </Button>
                      )}
                    </Stack>
                  </Stack>
                ) : (
                  <Stack direction="row" alignItems="center" justifyContent="space-between" spacing={1}>
                    <Typography variant="caption" sx={{ color: tokens.secondaryText }}>
                      {t('nodes.quickRelay.publicHostActive', { host: existingPublicHost })}
                    </Typography>
                    <Button size="small" sx={{ minWidth: 'auto', px: 0.75 }} onClick={() => setEditingPublicHost(true)}>
                      {t('common.edit')}
                    </Button>
                  </Stack>
                )}
                {publicHostIsPrivate && (
                  <Alert severity="warning">{t('nodes.quickRelay.validation.privateHostWarning', { host: effectivePublicHost })}</Alert>
                )}
              </Stack>

              {/* Progressive disclosure for advanced multi-hop option */}
              <Box>
                <Button
                  size="small"
                  color="inherit"
                  aria-expanded={advancedOpen}
                  sx={{ px: 0.5, color: tokens.secondaryText, textTransform: 'none' }}
                  endIcon={advancedOpen ? <ExpandLessIcon fontSize="small" /> : <ExpandMoreIcon fontSize="small" />}
                  onClick={() => setAdvancedOpen((prev) => !prev)}
                >
                  {t('nodes.quickRelay.advancedOptions')}
                </Button>
                <Collapse in={advancedOpen} unmountOnExit>
                  <Box
                    sx={{
                      mt: 0.75,
                      p: 1.25,
                      borderRadius: 1.5,
                      border: '1px solid',
                      borderColor: tokens.softBorder,
                      bgcolor: panelSurface
                    }}
                  >
                    <FormControlLabel
                      control={<Switch size="small" checked={respectNodeDialer} onChange={(e) => setRespectNodeDialer(e.target.checked)} />}
                      label={<Typography variant="body2">{t('settings.socks5.form.respectNodeDialer')}</Typography>}
                    />
                    <Typography variant="caption" sx={{ color: tokens.secondaryText, display: 'block', mt: 0.25 }}>
                      {t('settings.socks5.form.respectNodeDialerHelper')}
                    </Typography>
                  </Box>
                </Collapse>
              </Box>

              {/* F1: Impact & automatic rollback reassurance is ALWAYS visible */}
              <Alert severity="info">
                {t(gatewayEnabled ? 'nodes.quickRelay.impactSummaryRunning' : 'nodes.quickRelay.impactSummaryWillStart', {
                  accounts: expectedAccountCount,
                  listeners: totalSelectedListeners,
                  links: expectedLinkCount
                })}
              </Alert>

              {submitError && (
                <Alert ref={errorBannerRef} severity="error">
                  {submitError}
                </Alert>
              )}
            </Stack>
          </Box>
        )}
      </DialogContent>

      <DialogActions
        sx={{
          bgcolor: tokens.mutedPanelSurface,
          borderTop: '1px solid',
          borderColor: tokens.panelBorder,
          justifyContent: result || showFooterError ? 'space-between' : 'flex-end',
          gap: 1,
          flexWrap: 'wrap'
        }}
      >
        {result ? (
          <>
            <Button size="small" endIcon={<OpenInNewIcon fontSize="small" />} onClick={handleGoToGateway}>
              {t('nodes.quickRelay.openGatewaySettings')}
            </Button>
            <Button variant="contained" onClick={onClose}>
              {t('nodes.quickRelay.done')}
            </Button>
          </>
        ) : (
          <>
            {showFooterError && (
              <Typography id="quick-relay-submit-hint" variant="caption" sx={{ color: 'error.main', flex: 1, minWidth: 120 }}>
                {primaryBlocker}
              </Typography>
            )}
            <Stack direction="row" spacing={1}>
              <Button onClick={onClose} disabled={submitting}>
                {t('common.cancel')}
              </Button>
              <Button
                type="submit"
                form="quick-relay-form"
                variant="contained"
                disabled={!canSubmit}
                aria-describedby={showFooterError ? 'quick-relay-submit-hint' : undefined}
                startIcon={submitting ? <CircularProgress size={16} color="inherit" /> : undefined}
              >
                {submitting ? t('nodes.quickRelay.submitting') : t('nodes.quickRelay.submit')}
              </Button>
            </Stack>
          </>
        )}
      </DialogActions>
    </Dialog>
  );
}

QuickRelayDialog.propTypes = {
  open: PropTypes.bool.isRequired,
  nodes: PropTypes.array.isRequired,
  onClose: PropTypes.func.isRequired,
  showMessage: PropTypes.func
};
