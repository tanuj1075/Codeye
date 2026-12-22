import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Plus } from 'lucide-react';
import { api, getErrorMessage } from '../api/client';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import { ErrorState, LoadingState, Modal, StatusBadge } from '../components/ObsidianUI';

export const UserManagementPage: React.FC = () => {
  const { user: currentUser } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();

  const [createOpen, setCreateOpen] = useState(false);
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [title, setTitle] = useState('Security Analyst');
  const [role, setRole] = useState('ANALYST');
  const [password, setPassword] = useState('');

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['users-admin'],
    queryFn: async () => (await api.get('/api/users')).data,
  });

  const createMut = useMutation({
    mutationFn: async () =>
      (await api.post('/api/users', { email, full_name: fullName, title, role, password })).data,
    onSuccess: (res) => {
      pushToast({ type: 'success', title: `Created user ${res.email}` });
      setCreateOpen(false);
      setEmail('');
      setFullName('');
      setPassword('');
      queryClient.invalidateQueries({ queryKey: ['users-admin'] });
    },
    onError: (e) => pushToast({ type: 'error', title: 'User creation failed', detail: getErrorMessage(e) }),
  });

  const updateMut = useMutation({
    mutationFn: async ({ id, body }: { id: number; body: Record<string, unknown> }) =>
      (await api.put(`/api/users/${id}`, body)).data,
    onSuccess: () => {
      pushToast({ type: 'success', title: 'User updated' });
      queryClient.invalidateQueries({ queryKey: ['users-admin'] });
    },
    onError: (e) => pushToast({ type: 'error', title: 'Update failed', detail: getErrorMessage(e) }),
  });

  if (currentUser?.role !== 'ADMIN') {
    return <ErrorState message="Administrator privileges are required to access User & Role Administration." />;
  }
  if (isLoading) return <LoadingState />;
  if (error) return <ErrorState message={getErrorMessage(error)} onRetry={() => refetch()} />;

  return (
    <div className="flex flex-col gap-gutter-lg">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-outline pb-gutter-md">
        <div>
          <h1 className="font-headline text-display-md text-text-primary">User &amp; Role Administration</h1>
          <p className="text-body-md text-text-secondary mt-1">
            Manage analyst access across Admin, Analyst, and Viewer roles with backend-enforced permissions.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setCreateOpen(true)}
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-sm bg-primary text-on-primary font-label text-label-lg"
        >
          <Plus className="w-4 h-4" />
          <span>Create User</span>
        </button>
      </div>

      <div className="bg-surface border border-outline rounded overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-outline bg-surface-secondary text-label-sm uppercase text-text-secondary">
              <th className="px-4 py-2.5">User</th>
              <th className="px-4 py-2.5">Role</th>
              <th className="px-4 py-2.5">Title</th>
              <th className="px-4 py-2.5">Status</th>
              <th className="px-4 py-2.5">Last Login (UTC)</th>
              <th className="px-4 py-2.5">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-outline">
            {(data?.items || []).map((u: any) => (
              <tr key={u.id} className="hover:bg-surface-elevated">
                <td className="px-4 py-3">
                  <div className="font-label text-label-lg text-text-primary">{u.full_name}</div>
                  <div className="font-mono text-mono-sm text-text-secondary">{u.email}</div>
                </td>
                <td className="px-4 py-3">
                  <select
                    aria-label={`Role for ${u.email}`}
                    value={u.role}
                    onChange={(e) => updateMut.mutate({ id: u.id, body: { role: e.target.value } })}
                    className="rounded-xs bg-background border border-outline px-2 py-1 font-mono text-mono-sm text-primary"
                  >
                    <option value="ADMIN">ADMIN</option>
                    <option value="ANALYST">ANALYST</option>
                    <option value="VIEWER">VIEWER</option>
                  </select>
                </td>
                <td className="px-4 py-3 text-body-md text-text-secondary">{u.title}</td>
                <td className="px-4 py-3">
                  <StatusBadge value={u.is_active ? 'ACTIVE' : 'DISABLED'} />
                </td>
                <td className="px-4 py-3 font-mono text-mono-sm text-text-secondary">
                  {u.last_login_at ? new Date(u.last_login_at).toISOString().slice(0, 16).replace('T', ' ') : 'Never'}
                </td>
                <td className="px-4 py-3">
                  {u.id !== currentUser?.id && (
                    <button
                      type="button"
                      onClick={() => updateMut.mutate({ id: u.id, body: { is_active: !u.is_active } })}
                      className="font-mono text-mono-sm text-secondary hover:text-primary"
                    >
                      {u.is_active ? 'Disable' : 'Enable'}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <Modal open={createOpen} onClose={() => setCreateOpen(false)} title="Create Analyst Account">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            createMut.mutate();
          }}
          className="flex flex-col gap-4"
        >
          <label className="flex flex-col gap-1">
            <span className="font-label text-label-lg text-text-primary">Full Name *</span>
            <input required value={fullName} onChange={(e) => setFullName(e.target.value)} className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary" />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-label text-label-lg text-text-primary">Email *</span>
            <input required type="email" value={email} onChange={(e) => setEmail(e.target.value)} className="rounded-sm bg-background border border-outline px-3 py-2 font-mono text-body-md text-text-primary" />
          </label>
          <div className="grid grid-cols-2 gap-3">
            <label className="flex flex-col gap-1">
              <span className="font-label text-label-lg text-text-primary">Role</span>
              <select value={role} onChange={(e) => setRole(e.target.value)} className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary">
                <option value="ANALYST">ANALYST</option>
                <option value="VIEWER">VIEWER</option>
                <option value="ADMIN">ADMIN</option>
              </select>
            </label>
            <label className="flex flex-col gap-1">
              <span className="font-label text-label-lg text-text-primary">Title</span>
              <input value={title} onChange={(e) => setTitle(e.target.value)} className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary" />
            </label>
          </div>
          <label className="flex flex-col gap-1">
            <span className="font-label text-label-lg text-text-primary">Initial Password (8+ chars, upper/lower/digit) *</span>
            <input required type="password" value={password} onChange={(e) => setPassword(e.target.value)} className="rounded-sm bg-background border border-outline px-3 py-2 font-mono text-body-md text-text-primary" />
          </label>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setCreateOpen(false)} className="px-4 py-2 rounded-sm bg-surface-elevated border border-outline text-text-secondary">
              Cancel
            </button>
            <button type="submit" className="px-4 py-2 rounded-sm bg-primary text-on-primary font-label text-label-lg">
              Create User
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
