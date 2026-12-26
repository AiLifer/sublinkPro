import { useCallback, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';

import Alert from '@mui/material/Alert';
import Box from '@mui/material/Box';
import Button from '@mui/material/Button';
import Card from '@mui/material/Card';
import CardContent from '@mui/material/CardContent';
import CardHeader from '@mui/material/CardHeader';
import Checkbox from '@mui/material/Checkbox';
import Chip from '@mui/material/Chip';
import Dialog from '@mui/material/Dialog';
import DialogActions from '@mui/material/DialogActions';
import DialogContent from '@mui/material/DialogContent';
import DialogTitle from '@mui/material/DialogTitle';
import FormControl from '@mui/material/FormControl';
import FormControlLabel from '@mui/material/FormControlLabel';
import InputAdornment from '@mui/material/InputAdornment';
import InputLabel from '@mui/material/InputLabel';
import MenuItem from '@mui/material/MenuItem';
import Select from '@mui/material/Select';
import Stack from '@mui/material/Stack';
import Switch from '@mui/material/Switch';
import TextField from '@mui/material/TextField';
import Typography from '@mui/material/Typography';
import AutoFixHighOutlined from '@mui/icons-material/AutoFixHighOutlined';

import {
  createSocks5Account,
  deleteSocks5Account,
  generateGatewayKey,
  getSocks5Accounts,
  getSocks5Listeners,
  getSocks5RoutingProfiles,
  updateSocks5Account
} from 'api/proxyGateway';

const emptyAccount = {
  id: '',
  username: '',
  displayName: '',
  password: '',
  uuid: '',
  ss2022Key128: '',
  ss2022Key256: '',
  profileId: 'default',
  enabled: true,
  hasPassword: false,
  hasUuid: false,
  maskedUuid: '',
  hasSs2022Key128: false,
  hasSs2022Key256: false
};

function errorMessage(t, error) {
  const response = error.response?.data;
  if (response?.i18nKey) return t(response.i18nKey, response.i18nParams || {});
  return response?.msg || error.message;
}

export default function Socks5Accounts({ showMessage, onChanged }) {
  const { t } = useTranslation();
  const [accounts, setAccounts] = useState([]);
  const [profiles, setProfiles] = useState([]);
  const [listeners, setListeners] = useState([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [deleting, setDeleting] = useState('');
  const [deleteDialog, setDeleteDialog] = useState({
    open: false,
    account: null,
    profile: null,
    canDeleteProfile: false,
    profileReferencedElsewhere: false,
    deleteProfile: false
  });
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editingID, setEditingID] = useState('');
  const [form, setForm] = useState(emptyAccount);
  const [saving, setSaving] = useState(false);
  const [generating, setGenerating] = useState('');
  const dialogSessionRef = useRef(0);

  const load = useCallback(async () => {
    setLoading(true);
    setLoadError('');
    try {
      const [accountsResponse, profilesResponse, listenersResponse] = await Promise.all([
        getSocks5Accounts(),
        getSocks5RoutingProfiles(),
        getSocks5Listeners()
      ]);
      setAccounts(Array.isArray(accountsResponse.data) ? accountsResponse.data : []);
      setProfiles(Array.isArray(profilesResponse.data) ? profilesResponse.data : []);
      setListeners(Array.isArray(listenersResponse.data) ? listenersResponse.data : []);
    } catch (error) {
      setLoadError(errorMessage(t, error));
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => {
    load();
  }, [load]);

  const openCreate = () => {
    dialogSessionRef.current += 1;
    setGenerating('');
    setEditingID('');
    setForm(emptyAccount);
    setDialogOpen(true);
  };

  const openEdit = (account) => {
    dialogSessionRef.current += 1;
    setGenerating('');
    setEditingID(account.id);
    setForm({ ...emptyAccount, ...account, password: '', uuid: '', ss2022Key128: '', ss2022Key256: '' });
    setDialogOpen(true);
  };

  const closeDialog = () => {
    if (saving) return;
    dialogSessionRef.current += 1;
    setGenerating('');
    setDialogOpen(false);
  };

  const runKeygen = async (type, field, responseKey) => {
    const session = dialogSessionRef.current;
    setGenerating(type);
    try {
      const response = await generateGatewayKey({ type });
      if (dialogSessionRef.current !== session) return;
      const value = response.data?.[responseKey] || '';
      if (value) {
        setForm((previous) => ({ ...previous, [field]: value }));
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

  const save = async () => {
    setSaving(true);
    const payload = {
      id: form.id.trim().toLowerCase(),
      username: form.username.trim(),
      displayName: form.displayName.trim(),
      password: form.password,
      uuid: form.uuid.trim(),
      ss2022Key128: form.ss2022Key128.trim(),
      ss2022Key256: form.ss2022Key256.trim(),
      profileId: form.profileId,
      enabled: Boolean(form.enabled)
    };
    try {
      if (editingID) await updateSocks5Account(editingID, payload);
      else await createSocks5Account(payload);
      setDialogOpen(false);
      showMessage(t(editingID ? 'settings.socks5.accounts.messages.updated' : 'settings.socks5.accounts.messages.created'));
      await load();
      onChanged?.();
    } catch (error) {
      showMessage(errorMessage(t, error), 'error');
    } finally {
      setSaving(false);
    }
  };

  const openDeleteDialog = (account) => {
    const profile =
      account.profileId && account.profileId !== 'default' ? profiles.find((item) => item.id === account.profileId) || null : null;
    const otherAccountUses = Boolean(profile && accounts.some((item) => item.id !== account.id && item.profileId === profile.id));
    const listenerUses = Boolean(profile && listeners.some((item) => item.defaultProfileId === profile.id));
    const canDeleteProfile = Boolean(profile && !otherAccountUses && !listenerUses);
    setDeleteDialog({
      open: true,
      account,
      profile,
      canDeleteProfile,
      profileReferencedElsewhere: Boolean(profile && (otherAccountUses || listenerUses)),
      deleteProfile: Boolean(canDeleteProfile && profile.id.startsWith('qr_'))
    });
  };

  const closeDeleteDialog = () => {
    if (deleting) return;
    setDeleteDialog((previous) => ({ ...previous, open: false }));
  };

  const confirmRemove = async () => {
    const account = deleteDialog.account;
    if (!account) return;
    setDeleting(account.id);
    try {
      const response = await deleteSocks5Account(account.id, deleteDialog.deleteProfile ? { deleteProfile: true } : undefined);
      setDeleteDialog((previous) => ({ ...previous, open: false }));
      const deletedProfile = Boolean(response.data?.profileDeleted);
      showMessage(t(deletedProfile ? 'settings.socks5.accounts.messages.deletedWithProfile' : 'settings.socks5.accounts.messages.deleted'));
      await load();
      onChanged?.();
    } catch (error) {
      showMessage(errorMessage(t, error), 'error');
    } finally {
      setDeleting('');
    }
  };

  const idValid = /^[a-z0-9][a-z0-9_-]{0,31}$/.test(form.id.trim().toLowerCase());
  const usernameValid = form.username.trim().length > 0 && !form.username.includes('@') && !form.username.includes('\0');
  const invalid = (!editingID && !idValid) || !usernameValid || !form.profileId;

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
          title={t('settings.socks5.accounts.title')}
          subheader={t('settings.socks5.accounts.subheader')}
          action={
            <Button variant="contained" onClick={openCreate} disabled={loading || Boolean(loadError) || Boolean(deleting)}>
              {t('settings.socks5.accounts.create')}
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
            {!loading && !loadError && accounts.length === 0 && (
              <Typography color="text.secondary">{t('settings.socks5.accounts.empty')}</Typography>
            )}
            {accounts.map((account) => {
              const profile = profiles.find((item) => item.id === account.profileId);
              return (
                <Box key={account.id} sx={{ p: 1.5, border: 1, borderColor: 'divider', borderRadius: 1.5 }}>
                  <Stack direction={{ xs: 'column', md: 'row' }} spacing={1.5} alignItems={{ md: 'center' }}>
                    <Box sx={{ flex: 1, minWidth: 0 }}>
                      <Stack direction="row" spacing={1} alignItems="center" useFlexGap flexWrap="wrap">
                        <Typography variant="subtitle1">{account.displayName || account.username}</Typography>
                        <Chip size="small" label={account.username} variant="outlined" />
                        <Chip
                          size="small"
                          color={account.enabled ? 'success' : 'default'}
                          label={t(account.enabled ? 'common.enabled' : 'common.disabled')}
                        />
                        <Chip
                          size="small"
                          color="primary"
                          variant="outlined"
                          label={
                            account.profileId === 'default' ? t('settings.socks5.profiles.default') : profile?.name || account.profileId
                          }
                        />
                      </Stack>
                      <Stack direction="row" spacing={1} alignItems="center" useFlexGap flexWrap="wrap" sx={{ mt: 0.75 }}>
                        <Typography variant="caption" color="text.secondary">
                          ID: {account.id}
                        </Typography>
                        {account.hasUuid && (
                          <Chip
                            size="small"
                            variant="outlined"
                            label={`UUID ${account.maskedUuid || '✓'}`}
                            sx={{ fontFamily: 'monospace' }}
                          />
                        )}
                        {account.hasPassword && <Chip size="small" variant="outlined" label="HY2 / SOCKS5" />}
                        {account.hasSs2022Key128 && account.hasSs2022Key256 && <Chip size="small" variant="outlined" label="SS-2022" />}
                      </Stack>
                    </Box>
                    <Stack direction="row" spacing={1}>
                      <Button size="small" disabled={loading || Boolean(deleting)} onClick={() => openEdit(account)}>
                        {t('common.edit')}
                      </Button>
                      <Button size="small" color="error" disabled={Boolean(deleting)} onClick={() => openDeleteDialog(account)}>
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

      <Dialog open={dialogOpen} onClose={closeDialog} fullWidth maxWidth="sm">
        <DialogTitle>{t(editingID ? 'settings.socks5.accounts.editTitle' : 'settings.socks5.accounts.createTitle')}</DialogTitle>
        <DialogContent dividers>
          <Stack spacing={2} sx={{ mt: 1 }}>
            <Typography variant="body2" color="text.secondary">
              {t('settings.socks5.accounts.multiProtocolHint')}
            </Typography>
            <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
              <TextField
                fullWidth
                label={t('settings.socks5.accounts.id')}
                value={form.id}
                disabled={Boolean(editingID)}
                onChange={(event) => setForm((previous) => ({ ...previous, id: event.target.value.toLowerCase() }))}
                helperText={t('settings.socks5.accounts.idHelper')}
                error={!editingID && form.id !== '' && !idValid}
              />
              <TextField
                fullWidth
                label={t('settings.socks5.accounts.displayName')}
                placeholder={t('settings.socks5.accounts.displayNamePlaceholder')}
                value={form.displayName}
                onChange={(event) => setForm((previous) => ({ ...previous, displayName: event.target.value }))}
                helperText={t('settings.socks5.accounts.displayNameHelper')}
              />
            </Stack>
            <TextField
              label={t('settings.socks5.accounts.username')}
              value={form.username}
              onChange={(event) => setForm((previous) => ({ ...previous, username: event.target.value }))}
              helperText={t(
                form.username.includes(':') ? 'settings.socks5.form.httpUsernameWarning' : 'settings.socks5.accounts.usernameHelper'
              )}
              error={form.username !== '' && !usernameValid}
            />
            <FormControl fullWidth>
              <InputLabel id="gateway-account-profile-label">{t('settings.socks5.accounts.profile')}</InputLabel>
              <Select
                labelId="gateway-account-profile-label"
                value={form.profileId}
                label={t('settings.socks5.accounts.profile')}
                onChange={(event) => setForm((previous) => ({ ...previous, profileId: event.target.value }))}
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
            <TextField
              type="password"
              label={t('settings.socks5.accounts.password')}
              value={form.password}
              onChange={(event) => setForm((previous) => ({ ...previous, password: event.target.value }))}
              helperText={t(editingID ? 'settings.socks5.accounts.passwordEditHelper' : 'settings.socks5.accounts.passwordAutoHelper')}
              slotProps={{
                input: {
                  endAdornment: (
                    <InputAdornment position="end">
                      <Button
                        size="small"
                        disabled={Boolean(generating)}
                        startIcon={<AutoFixHighOutlined fontSize="small" />}
                        onClick={() => runKeygen('password', 'password', 'password')}
                      >
                        {t('settings.socks5.listeners.generate')}
                      </Button>
                    </InputAdornment>
                  )
                }
              }}
            />
            <TextField
              label={t('settings.socks5.accounts.uuid')}
              placeholder={editingID && form.maskedUuid ? form.maskedUuid : t('settings.socks5.accounts.autoGeneratedPlaceholder')}
              value={form.uuid}
              onChange={(event) => setForm((previous) => ({ ...previous, uuid: event.target.value }))}
              helperText={t('settings.socks5.accounts.uuidHelper')}
              slotProps={{
                input: {
                  sx: { fontFamily: 'monospace' },
                  endAdornment: (
                    <InputAdornment position="end">
                      <Button
                        size="small"
                        disabled={Boolean(generating)}
                        startIcon={<AutoFixHighOutlined fontSize="small" />}
                        onClick={() => runKeygen('uuid', 'uuid', 'uuid')}
                      >
                        {t('settings.socks5.listeners.generate')}
                      </Button>
                    </InputAdornment>
                  )
                }
              }}
            />
            <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1}>
              <Button
                size="small"
                variant="outlined"
                disabled={Boolean(generating)}
                onClick={() => runKeygen('ss2022_128', 'ss2022Key128', 'key')}
              >
                {form.ss2022Key128 ? t('settings.socks5.accounts.ss2022Key128Pending') : t('settings.socks5.accounts.rotateSs2022Key128')}
              </Button>
              <Button
                size="small"
                variant="outlined"
                disabled={Boolean(generating)}
                onClick={() => runKeygen('ss2022_256', 'ss2022Key256', 'key')}
              >
                {form.ss2022Key256 ? t('settings.socks5.accounts.ss2022Key256Pending') : t('settings.socks5.accounts.rotateSs2022Key256')}
              </Button>
            </Stack>
            <FormControlLabel
              control={
                <Switch
                  checked={Boolean(form.enabled)}
                  onChange={(event) => setForm((previous) => ({ ...previous, enabled: event.target.checked }))}
                />
              }
              label={t('settings.socks5.accounts.enabled')}
            />
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={closeDialog} disabled={saving}>
            {t('common.cancel')}
          </Button>
          <Button variant="contained" onClick={save} disabled={saving || Boolean(generating) || invalid}>
            {saving ? t('common.saving') : t('common.save')}
          </Button>
        </DialogActions>
      </Dialog>

      <Dialog open={deleteDialog.open} onClose={closeDeleteDialog} fullWidth maxWidth="xs">
        <DialogTitle>{t('settings.socks5.accounts.deleteTitle')}</DialogTitle>
        <DialogContent dividers>
          <Stack spacing={1.5}>
            <Typography variant="body2">
              {t('settings.socks5.accounts.deleteConfirm', {
                username: deleteDialog.account?.displayName || deleteDialog.account?.username || ''
              })}
            </Typography>
            {deleteDialog.canDeleteProfile && deleteDialog.profile && (
              <Box sx={{ p: 1.25, border: 1, borderColor: 'divider', borderRadius: 1.5, bgcolor: 'background.default' }}>
                <FormControlLabel
                  sx={{ alignItems: 'flex-start', m: 0 }}
                  control={
                    <Checkbox
                      size="small"
                      sx={{ pt: 0.25 }}
                      checked={deleteDialog.deleteProfile}
                      onChange={(event) => setDeleteDialog((previous) => ({ ...previous, deleteProfile: event.target.checked }))}
                    />
                  }
                  label={
                    <Stack spacing={0.25}>
                      <Typography variant="body2" sx={{ fontWeight: 500 }}>
                        {t('settings.socks5.accounts.deleteLinkedProfileLabel', {
                          name: deleteDialog.profile.name || deleteDialog.profile.id,
                          id: deleteDialog.profile.id
                        })}
                      </Typography>
                      <Typography variant="caption" color="text.secondary">
                        {t('settings.socks5.accounts.deleteLinkedProfileHelper')}
                      </Typography>
                    </Stack>
                  }
                />
              </Box>
            )}
            {deleteDialog.profileReferencedElsewhere && deleteDialog.profile && (
              <Typography variant="caption" color="text.secondary">
                {t('settings.socks5.accounts.linkedProfileKeptHint', {
                  name: deleteDialog.profile.name || deleteDialog.profile.id,
                  id: deleteDialog.profile.id
                })}
              </Typography>
            )}
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={closeDeleteDialog} disabled={Boolean(deleting)}>
            {t('common.cancel')}
          </Button>
          <Button variant="contained" color="error" onClick={confirmRemove} disabled={Boolean(deleting)}>
            {deleting ? t('settings.socks5.accounts.deleting') : t('common.delete')}
          </Button>
        </DialogActions>
      </Dialog>
    </>
  );
}
