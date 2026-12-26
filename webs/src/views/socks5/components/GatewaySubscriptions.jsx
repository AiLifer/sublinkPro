import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { QRCodeSVG } from 'qrcode.react';

import Alert from '@mui/material/Alert';
import Box from '@mui/material/Box';
import Button from '@mui/material/Button';
import Card from '@mui/material/Card';
import CardContent from '@mui/material/CardContent';
import CardHeader from '@mui/material/CardHeader';
import Chip from '@mui/material/Chip';
import Dialog from '@mui/material/Dialog';
import DialogActions from '@mui/material/DialogActions';
import DialogContent from '@mui/material/DialogContent';
import DialogTitle from '@mui/material/DialogTitle';
import FormControl from '@mui/material/FormControl';
import FormControlLabel from '@mui/material/FormControlLabel';
import FormHelperText from '@mui/material/FormHelperText';
import InputLabel from '@mui/material/InputLabel';
import MenuItem from '@mui/material/MenuItem';
import Select from '@mui/material/Select';
import Stack from '@mui/material/Stack';
import Switch from '@mui/material/Switch';
import TextField from '@mui/material/TextField';
import Typography from '@mui/material/Typography';
import ContentCopy from '@mui/icons-material/ContentCopy';
import QrCode2Outlined from '@mui/icons-material/QrCode2Outlined';
import RefreshOutlined from '@mui/icons-material/RefreshOutlined';

import {
  createGatewaySubscription,
  deleteGatewaySubscription,
  getGatewaySubscriptions,
  getSocks5Accounts,
  getSocks5Listeners,
  previewGatewaySubscription,
  resetGatewaySubscriptionToken,
  updateGatewaySubscription
} from 'api/proxyGateway';
import { getSystemDomain } from 'api/settings';
import { copyText } from 'utils/clipboard';
import { isEncryptedProtocol } from '../gatewaySettings';

const CLIENT_FORMATS = [
  { id: 'auto', labelKey: 'auto', query: '' },
  { id: 'clash', labelKey: 'clash', query: '&client=clash' },
  { id: 'mihomo', labelKey: 'mihomo', query: '&client=mihomo' },
  { id: 'singbox', labelKey: 'singbox', query: '&client=sing-box' },
  { id: 'v2ray', labelKey: 'v2ray', query: '&client=v2ray' },
  { id: 'surge', labelKey: 'surge', query: '&client=surge' }
];

const emptySub = {
  name: '',
  enabled: true,
  listenerIds: [],
  accountIds: [],
  nodeNameTemplate: '{{account}} · {{protocol}}',
  clashTemplate: '',
  surgeTemplate: '',
  expireType: 0,
  expireDays: 30,
  expireAt: ''
};

function errorMessage(t, error) {
  const response = error.response?.data;
  if (response?.i18nKey) return t(response.i18nKey, response.i18nParams || {});
  return response?.msg || error.message;
}

function toLocalDateTimeInput(value) {
  if (!value) return '';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  const pad = (num) => String(num).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function fromLocalDateTimeInput(value) {
  if (!value) return '';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  return date.toISOString();
}

function buildSubscriptionUrl(token, query = '', configuredDomain = '') {
  const trimmed = String(configuredDomain || '')
    .trim()
    .replace(/\/+$/, '');
  const origin = trimmed || (typeof window !== 'undefined' ? window.location.origin : '');
  return `${origin}/c/gateway?token=${encodeURIComponent(token)}${query}`;
}

export default function GatewaySubscriptions({ showMessage, globalPublicHost }) {
  const { t } = useTranslation();
  const [subscriptions, setSubscriptions] = useState([]);
  const [listeners, setListeners] = useState([]);
  const [accounts, setAccounts] = useState([]);
  const [systemDomain, setSystemDomain] = useState('');
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [busyId, setBusyId] = useState(null);

  const [dialogOpen, setDialogOpen] = useState(false);
  const [editingId, setEditingId] = useState(null);
  const [form, setForm] = useState(emptySub);
  const [saving, setSaving] = useState(false);
  const [previewNodes, setPreviewNodes] = useState([]);
  const [previewError, setPreviewError] = useState('');
  const previewSeqRef = useRef(0);

  const [shareDialog, setShareDialog] = useState({ open: false, sub: null, format: 'auto' });

  const load = useCallback(async () => {
    setLoading(true);
    setLoadError('');
    try {
      const [subsRes, listenersRes, accountsRes, domainRes] = await Promise.all([
        getGatewaySubscriptions(),
        getSocks5Listeners(),
        getSocks5Accounts(),
        getSystemDomain().catch(() => null)
      ]);
      setSubscriptions(Array.isArray(subsRes.data) ? subsRes.data : []);
      setListeners(Array.isArray(listenersRes.data) ? listenersRes.data : []);
      setAccounts(Array.isArray(accountsRes.data) ? accountsRes.data : []);
      setSystemDomain(domainRes?.data?.systemDomain ? String(domainRes.data.systemDomain).trim() : '');
    } catch (error) {
      setLoadError(errorMessage(t, error));
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => {
    void load();
  }, [load]);

  const encryptedListeners = useMemo(() => listeners.filter((item) => item.enabled && isEncryptedProtocol(item.protocol)), [listeners]);
  const enabledAccounts = useMemo(() => accounts.filter((item) => item.enabled), [accounts]);

  const listenerOptions = useMemo(() => {
    const map = new Map(encryptedListeners.map((item) => [item.id, { id: item.id, listener: item, unavailable: false }]));
    for (const id of form.listenerIds) {
      if (!map.has(id)) {
        const existing = listeners.find((item) => item.id === id) || null;
        map.set(id, { id, listener: existing, unavailable: true });
      }
    }
    return Array.from(map.values());
  }, [encryptedListeners, form.listenerIds, listeners]);

  const accountOptions = useMemo(() => {
    const map = new Map(enabledAccounts.map((item) => [item.id, { id: item.id, account: item, unavailable: false }]));
    for (const id of form.accountIds) {
      if (!map.has(id)) {
        const existing = accounts.find((item) => item.id === id) || null;
        map.set(id, { id, account: existing, unavailable: true });
      }
    }
    return Array.from(map.values());
  }, [enabledAccounts, form.accountIds, accounts]);

  useEffect(() => {
    if (!dialogOpen) {
      previewSeqRef.current += 1;
      return undefined;
    }
    let cancelled = false;
    const seq = ++previewSeqRef.current;
    const timer = window.setTimeout(async () => {
      setPreviewError('');
      try {
        const response = await previewGatewaySubscription({
          listenerIds: form.listenerIds,
          accountIds: form.accountIds,
          nodeNameTemplate: form.nodeNameTemplate
        });
        if (cancelled || previewSeqRef.current !== seq) return;
        setPreviewNodes(Array.isArray(response.data) ? response.data : []);
      } catch (error) {
        if (cancelled || previewSeqRef.current !== seq) return;
        setPreviewNodes([]);
        setPreviewError(errorMessage(t, error));
      }
    }, 180);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [dialogOpen, form.listenerIds, form.accountIds, form.nodeNameTemplate, t]);

  const closeEditor = () => {
    if (saving) return;
    previewSeqRef.current += 1;
    setPreviewNodes([]);
    setPreviewError('');
    setDialogOpen(false);
  };

  const openCreate = () => {
    previewSeqRef.current += 1;
    setPreviewNodes([]);
    setPreviewError('');
    setEditingId(null);
    setForm(emptySub);
    setDialogOpen(true);
  };

  const openEdit = (sub) => {
    previewSeqRef.current += 1;
    setPreviewNodes([]);
    setPreviewError('');
    setEditingId(sub.id);
    setForm({
      ...emptySub,
      name: sub.name || '',
      enabled: Boolean(sub.enabled),
      listenerIds: Array.isArray(sub.listenerIds) ? sub.listenerIds : [],
      accountIds: Array.isArray(sub.accountIds) ? sub.accountIds : [],
      nodeNameTemplate: sub.nodeNameTemplate || '{{account}} · {{protocol}}',
      clashTemplate: sub.clashTemplate || '',
      surgeTemplate: sub.surgeTemplate || '',
      expireType: sub.expireType || 0,
      expireDays: sub.expireDays || 30,
      expireAt: toLocalDateTimeInput(sub.expireAt)
    });
    setDialogOpen(true);
  };

  const save = async () => {
    setSaving(true);
    const expireType = Number(form.expireType) || 0;
    const payload = {
      name: form.name.trim(),
      enabled: Boolean(form.enabled),
      listenerIds: form.listenerIds,
      accountIds: form.accountIds,
      nodeNameTemplate: form.nodeNameTemplate.trim(),
      clashTemplate: form.clashTemplate.trim(),
      surgeTemplate: form.surgeTemplate.trim(),
      expireType,
      expireDays: Number(form.expireDays) || 0,
      expireAt: expireType === 2 ? fromLocalDateTimeInput(form.expireAt) : ''
    };
    try {
      if (editingId) await updateGatewaySubscription(editingId, payload);
      else await createGatewaySubscription(payload);
      previewSeqRef.current += 1;
      setDialogOpen(false);
      showMessage(t(editingId ? 'settings.socks5.subscriptions.messages.updated' : 'settings.socks5.subscriptions.messages.created'));
      await load();
    } catch (error) {
      showMessage(errorMessage(t, error), 'error');
    } finally {
      setSaving(false);
    }
  };

  const remove = async (sub) => {
    if (!window.confirm(t('settings.socks5.subscriptions.deleteConfirm', { name: sub.name }))) return;
    setBusyId(sub.id);
    try {
      await deleteGatewaySubscription(sub.id);
      showMessage(t('settings.socks5.subscriptions.messages.deleted'));
      await load();
    } catch (error) {
      showMessage(errorMessage(t, error), 'error');
    } finally {
      setBusyId(null);
    }
  };

  const resetToken = async (sub) => {
    if (!window.confirm(t('settings.socks5.subscriptions.resetTokenConfirm', { name: sub.name }))) return;
    setBusyId(sub.id);
    try {
      const response = await resetGatewaySubscriptionToken(sub.id);
      showMessage(t('settings.socks5.subscriptions.messages.tokenReset'));
      await load();
      if (shareDialog.open && shareDialog.sub?.id === sub.id && response.data) {
        setShareDialog((prev) => ({ ...prev, sub: response.data }));
      }
    } catch (error) {
      showMessage(errorMessage(t, error), 'error');
    } finally {
      setBusyId(null);
    }
  };

  const copyLink = async (url) => {
    const ok = await copyText(url);
    showMessage(t(ok ? 'settings.socks5.page.copiedSnippet' : 'settings.socks5.page.copyFailed'), ok ? 'success' : 'error');
  };

  const selectedFormat = CLIENT_FORMATS.find((item) => item.id === shareDialog.format) || CLIENT_FORMATS[0];
  const activeShareUrl = shareDialog.sub ? buildSubscriptionUrl(shareDialog.sub.token, selectedFormat.query, systemDomain) : '';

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
          title={t('settings.socks5.subscriptions.title')}
          subheader={t('settings.socks5.subscriptions.subheader')}
          action={
            <Button variant="contained" onClick={openCreate} disabled={loading || Boolean(loadError)}>
              {t('settings.socks5.subscriptions.create')}
            </Button>
          }
        />
        <CardContent sx={{ pt: 0 }}>
          {!globalPublicHost && encryptedListeners.some((l) => !l.publicHost) && (
            <Alert severity="warning" sx={{ mb: 1.5 }}>
              {t('settings.socks5.docker.publicHostMissingAlert')}
            </Alert>
          )}
          {encryptedListeners.length === 0 && !loading && (
            <Alert severity="info" sx={{ mb: 1.5 }}>
              {t('settings.socks5.subscriptions.noEncryptedListeners')}
            </Alert>
          )}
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
            {!loading && !loadError && subscriptions.length === 0 && (
              <Typography color="text.secondary">{t('settings.socks5.subscriptions.empty')}</Typography>
            )}
            {subscriptions.map((sub) => (
              <Box key={sub.id} sx={{ p: 1.75, border: 1, borderColor: 'divider', borderRadius: 1.5 }}>
                <Stack direction={{ xs: 'column', lg: 'row' }} spacing={1.5} alignItems={{ lg: 'center' }}>
                  <Box sx={{ flex: 1, minWidth: 0 }}>
                    <Stack direction="row" spacing={1} alignItems="center" useFlexGap flexWrap="wrap">
                      <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
                        {sub.name}
                      </Typography>
                      <Chip
                        size="small"
                        color={sub.enabled ? 'success' : 'default'}
                        label={t(sub.enabled ? 'common.enabled' : 'common.disabled')}
                      />
                      <Chip
                        size="small"
                        variant="outlined"
                        label={
                          sub.listenerIds?.length > 0
                            ? t('settings.socks5.subscriptions.listenerCount', { count: sub.listenerIds.length })
                            : t('settings.socks5.subscriptions.allEncryptedListeners')
                        }
                      />
                      <Chip
                        size="small"
                        variant="outlined"
                        label={
                          sub.accountIds?.length > 0
                            ? t('settings.socks5.subscriptions.accountCount', { count: sub.accountIds.length })
                            : t('settings.socks5.listeners.allEnabledAccounts')
                        }
                      />
                    </Stack>
                    <Typography
                      variant="caption"
                      color="text.secondary"
                      sx={{ display: 'block', mt: 0.5, fontVariantNumeric: 'tabular-nums' }}
                    >
                      {t('settings.socks5.subscriptions.accessStats', { count: sub.accessCount || 0 })}
                      {sub.expireAt
                        ? ` · ${t('settings.socks5.subscriptions.expiresAt', { date: new Date(sub.expireAt).toLocaleString() })}`
                        : ''}
                    </Typography>
                  </Box>

                  <Stack direction="row" spacing={1} useFlexGap flexWrap="wrap">
                    <Button
                      size="small"
                      variant="outlined"
                      startIcon={<QrCode2Outlined fontSize="small" />}
                      onClick={() => setShareDialog({ open: true, sub, format: 'auto' })}
                    >
                      {t('settings.socks5.subscriptions.share')}
                    </Button>
                    <Button size="small" disabled={busyId === sub.id} onClick={() => openEdit(sub)}>
                      {t('common.edit')}
                    </Button>
                    <Button size="small" color="error" disabled={busyId === sub.id} onClick={() => remove(sub)}>
                      {t('common.delete')}
                    </Button>
                  </Stack>
                </Stack>
              </Box>
            ))}
          </Stack>
        </CardContent>
      </Card>

      {/* Create / Edit Subscription Dialog */}
      <Dialog open={dialogOpen} onClose={closeEditor} fullWidth maxWidth="md">
        <DialogTitle>{t(editingId ? 'settings.socks5.subscriptions.editTitle' : 'settings.socks5.subscriptions.createTitle')}</DialogTitle>
        <DialogContent dividers>
          <Box sx={{ display: 'grid', gap: 2.5, gridTemplateColumns: { xs: '1fr', md: '1.15fr 1fr' }, mt: 0.5 }}>
            <Stack spacing={2}>
              <TextField
                fullWidth
                label={t('settings.socks5.subscriptions.name')}
                value={form.name}
                onChange={(e) => setForm((prev) => ({ ...prev, name: e.target.value }))}
              />
              <FormControl fullWidth>
                <InputLabel id="gw-sub-listeners-label">{t('settings.socks5.subscriptions.listeners')}</InputLabel>
                <Select
                  multiple
                  labelId="gw-sub-listeners-label"
                  value={form.listenerIds}
                  label={t('settings.socks5.subscriptions.listeners')}
                  onChange={(e) => setForm((prev) => ({ ...prev, listenerIds: e.target.value }))}
                  renderValue={(selected) =>
                    selected.length === 0 ? t('settings.socks5.subscriptions.allEncryptedListeners') : selected.join(', ')
                  }
                >
                  {listenerOptions.map(({ id, listener, unavailable }) => (
                    <MenuItem key={id} value={id}>
                      {listener ? `${listener.id} (${t(`settings.socks5.listeners.protocols.${listener.protocol}`)})` : id}
                      {unavailable ? ` · ${t('settings.socks5.subscriptions.unavailableOption')}` : ''}
                    </MenuItem>
                  ))}
                </Select>
                <Stack direction="row" alignItems="center" justifyContent="space-between" spacing={1}>
                  <FormHelperText sx={{ mx: 0 }}>{t('settings.socks5.subscriptions.listenersHelper')}</FormHelperText>
                  {form.listenerIds.length > 0 && (
                    <Button
                      size="small"
                      sx={{ minWidth: 'auto', px: 0.75, flexShrink: 0 }}
                      onClick={() => setForm((prev) => ({ ...prev, listenerIds: [] }))}
                    >
                      {t('settings.socks5.subscriptions.clearScope')}
                    </Button>
                  )}
                </Stack>
              </FormControl>

              <FormControl fullWidth>
                <InputLabel id="gw-sub-accounts-label">{t('settings.socks5.subscriptions.accounts')}</InputLabel>
                <Select
                  multiple
                  labelId="gw-sub-accounts-label"
                  value={form.accountIds}
                  label={t('settings.socks5.subscriptions.accounts')}
                  onChange={(e) => setForm((prev) => ({ ...prev, accountIds: e.target.value }))}
                  renderValue={(selected) =>
                    selected.length === 0
                      ? t('settings.socks5.listeners.allEnabledAccounts')
                      : selected
                          .map((id) => accounts.find((a) => a.id === id)?.displayName || accounts.find((a) => a.id === id)?.username || id)
                          .join(', ')
                  }
                >
                  {accountOptions.map(({ id, account, unavailable }) => (
                    <MenuItem key={id} value={id}>
                      {account ? (account.displayName ? `${account.displayName} (${account.username})` : account.username) : id}
                      {unavailable ? ` · ${t('settings.socks5.subscriptions.unavailableOption')}` : ''}
                    </MenuItem>
                  ))}
                </Select>
                <Stack direction="row" alignItems="center" justifyContent="space-between" spacing={1}>
                  <FormHelperText sx={{ mx: 0 }}>{t('settings.socks5.subscriptions.accountsHelper')}</FormHelperText>
                  {form.accountIds.length > 0 && (
                    <Button
                      size="small"
                      sx={{ minWidth: 'auto', px: 0.75, flexShrink: 0 }}
                      onClick={() => setForm((prev) => ({ ...prev, accountIds: [] }))}
                    >
                      {t('settings.socks5.subscriptions.clearScope')}
                    </Button>
                  )}
                </Stack>
              </FormControl>

              <TextField
                fullWidth
                label={t('settings.socks5.subscriptions.nodeNameTemplate')}
                value={form.nodeNameTemplate}
                onChange={(e) => setForm((prev) => ({ ...prev, nodeNameTemplate: e.target.value }))}
                helperText={t('settings.socks5.subscriptions.nodeNameTemplateHelper')}
              />

              <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
                <TextField
                  select
                  fullWidth
                  label={t('settings.socks5.subscriptions.expireType')}
                  value={form.expireType}
                  onChange={(e) => setForm((prev) => ({ ...prev, expireType: Number(e.target.value) }))}
                >
                  <MenuItem value={0}>{t('settings.socks5.subscriptions.expireNever')}</MenuItem>
                  <MenuItem value={1}>{t('settings.socks5.subscriptions.expireDays')}</MenuItem>
                  <MenuItem value={2}>{t('settings.socks5.subscriptions.expireDateTime')}</MenuItem>
                </TextField>
                {form.expireType === 1 && (
                  <TextField
                    type="number"
                    fullWidth
                    label={t('settings.socks5.subscriptions.expireDaysInput')}
                    value={form.expireDays}
                    onChange={(e) => setForm((prev) => ({ ...prev, expireDays: e.target.value }))}
                    slotProps={{ htmlInput: { min: 1, max: 3650 } }}
                  />
                )}
                {form.expireType === 2 && (
                  <TextField
                    type="datetime-local"
                    fullWidth
                    label={t('settings.socks5.subscriptions.expireDateTimeInput')}
                    value={form.expireAt}
                    onChange={(e) => setForm((prev) => ({ ...prev, expireAt: e.target.value }))}
                    slotProps={{ inputLabel: { shrink: true } }}
                  />
                )}
              </Stack>

              <FormControlLabel
                control={
                  <Switch checked={Boolean(form.enabled)} onChange={(e) => setForm((prev) => ({ ...prev, enabled: e.target.checked }))} />
                }
                label={t('common.enabled')}
              />
            </Stack>

            {/* Live Expanded Nodes Preview */}
            <Stack
              spacing={1.25}
              sx={{
                p: 1.75,
                border: 1,
                borderColor: 'divider',
                borderRadius: 1.5,
                bgcolor: 'background.default',
                maxHeight: 420,
                overflowY: 'auto'
              }}
            >
              <Stack direction="row" alignItems="center" justifyContent="space-between">
                <Typography variant="subtitle2">{t('settings.socks5.subscriptions.previewTitle')}</Typography>
                <Chip size="small" color="primary" variant="outlined" label={previewNodes.length} />
              </Stack>
              {previewError && <Alert severity="warning">{previewError}</Alert>}
              {!previewError && previewNodes.length === 0 && (
                <Typography variant="caption" color="text.secondary">
                  {t('settings.socks5.subscriptions.previewEmpty')}
                </Typography>
              )}
              {previewNodes.map((node, index) => (
                <Box
                  key={`${node.listenerId}-${node.accountId}-${index}`}
                  sx={{ p: 1, border: 1, borderColor: 'divider', borderRadius: 1, bgcolor: 'background.paper' }}
                >
                  <Typography variant="body2" sx={{ fontWeight: 500 }} noWrap>
                    {node.name}
                  </Typography>
                  <Typography variant="caption" color="text.secondary" sx={{ fontFamily: 'monospace' }}>
                    {t(`settings.socks5.listeners.protocols.${node.protocol}`)} · {node.publicHost}:{node.publicPort} →{' '}
                    {node.profileName || node.profileId}
                  </Typography>
                </Box>
              ))}
            </Stack>
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={closeEditor} disabled={saving}>
            {t('common.cancel')}
          </Button>
          <Button variant="contained" onClick={save} disabled={saving || !form.name.trim()}>
            {saving ? t('common.saving') : t('common.save')}
          </Button>
        </DialogActions>
      </Dialog>

      {/* Share Subscription URL & QR Dialog */}
      <Dialog open={shareDialog.open} onClose={() => setShareDialog((prev) => ({ ...prev, open: false }))} fullWidth maxWidth="sm">
        <DialogTitle>{t('settings.socks5.subscriptions.shareTitle', { name: shareDialog.sub?.name || '' })}</DialogTitle>
        <DialogContent dividers>
          {shareDialog.sub && (
            <Stack spacing={2} alignItems="center">
              <Stack direction="row" spacing={0.75} useFlexGap flexWrap="wrap" justifyContent="center">
                {CLIENT_FORMATS.map((fmt) => (
                  <Chip
                    key={fmt.id}
                    clickable
                    color={shareDialog.format === fmt.id ? 'primary' : 'default'}
                    variant={shareDialog.format === fmt.id ? 'filled' : 'outlined'}
                    label={t(`settings.socks5.subscriptions.formats.${fmt.labelKey}`)}
                    onClick={() => setShareDialog((prev) => ({ ...prev, format: fmt.id }))}
                  />
                ))}
              </Stack>
              <Box sx={{ p: 1.5, bgcolor: '#ffffff', borderRadius: 1.5, border: 1, borderColor: 'divider' }}>
                <QRCodeSVG value={activeShareUrl} size={196} includeMargin={false} />
              </Box>
              <TextField
                fullWidth
                size="small"
                value={activeShareUrl}
                slotProps={{ input: { readOnly: true, sx: { fontFamily: 'monospace', fontSize: '0.82rem' } } }}
              />
              <Stack direction="row" spacing={1} useFlexGap flexWrap="wrap" justifyContent="center">
                <Button variant="contained" startIcon={<ContentCopy fontSize="small" />} onClick={() => void copyLink(activeShareUrl)}>
                  {t('settings.socks5.subscriptions.copyUrl')}
                </Button>
                <Button
                  variant="outlined"
                  color="warning"
                  disabled={busyId === shareDialog.sub.id}
                  startIcon={<RefreshOutlined fontSize="small" />}
                  onClick={() => void resetToken(shareDialog.sub)}
                >
                  {t('settings.socks5.subscriptions.resetToken')}
                </Button>
              </Stack>
            </Stack>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setShareDialog((prev) => ({ ...prev, open: false }))}>{t('common.close')}</Button>
        </DialogActions>
      </Dialog>
    </>
  );
}
