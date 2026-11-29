import { useState, useEffect, useRef } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { RotateCw, CheckCircle, Clock, Copy, Key, Plus, Shield, XCircle, Ban } from 'lucide-react'
import { QUERY_KEYS, api } from '../api/client'
import { useToastContext } from '../hooks/ToastContext'
import { usePagination } from '../hooks/usePagination'
import { useFocusTrap } from '../hooks/useFocusTrap'
import TableSkeleton from '../components/TableSkeleton'
import { useTableSort } from '../hooks/useTableSort'
import SortIndicator from '../components/SortIndicator'
import { formatRelativeTime } from '../utils/formatTime.js'
import SearchFilterPanel from '../components/SearchFilterPanel'
import PageHeader from '../components/PageHeader'
import Pagination from '../components/Pagination'
import { useTableFilter } from '../hooks/useTableFilter'
import { useAuth } from '../hooks/useAuth'

export default function SetupKeys() {
  const qc = useQueryClient()
  const { showToast } = useToastContext()
  const { isAdmin } = useAuth()
  const [showRotateModal, setShowRotateModal] = useState(null) // peer ID or 'bulk'
  const [rotationResult, setRotationResult] = useState(null) // { peerId, newKey, token }
  const [searchTerm, setSearchTerm] = useState('')
  const { sortConfig, handleSort } = useTableSort('setupKeys', { key: 'hostname', direction: 'asc' })
  const { sortConfig: tokenSortConfig, handleSort: handleTokenSort } = useTableSort('registrationTokens', { key: 'created_at', direction: 'desc' })
  const rotateConfirmModalRef = useRef(null)
  const rotateResultModalRef = useRef(null)

  const [activeTab, setActiveTab] = useState('keys') // 'keys' or 'tokens'

  const [showGenerateModal, setShowGenerateModal] = useState(false)
  const [showRevokeModal, setShowRevokeModal] = useState(null) // token ID
  const [generatedToken, setGeneratedToken] = useState(null) // { full_token, description }
  const [tokenDescription, setTokenDescription] = useState('')
  const [tokenSearchTerm, setTokenSearchTerm] = useState('')
  const generateModalRef = useRef(null)
  const generateResultModalRef = useRef(null)
  const revokeModalRef = useRef(null)

  const { data: peers, isLoading: peersLoading } = useQuery({
    queryKey: QUERY_KEYS.peers(),
    queryFn: ({ signal }) => api.get('/peers', signal),
  })

  const rotateMutation = useMutation({
    mutationFn: (peerId) => api.post(`/peers/${peerId}/rotate-key`),
    onSuccess: (data, peerId) => {
      setRotationResult({ peerId, ...data })
      setShowRotateModal(null)
      qc.invalidateQueries({ queryKey: QUERY_KEYS.peers() })
      showToast('Key rotated successfully', 'success')
    },
    onError: (err) => showToast(err.message, 'error'),
  })

  const bulkRotateMutation = useMutation({
    mutationFn: async () => {
      if (!peers) return
      const agentPeers = peers.filter(p => !p.is_manual)
      const results = await Promise.allSettled(
        agentPeers.map(peer => api.post(`/peers/${peer.id}/rotate-key`))
      )
      return results
    },
    onSuccess: (results) => {
      if (!results) return;
      const succeeded = results.filter(r => r.status === 'fulfilled').length
      const failed = results.filter(r => r.status === 'rejected').length
      qc.invalidateQueries({ queryKey: QUERY_KEYS.peers() })
      showToast(`Bulk rotation: ${succeeded} succeeded, ${failed} failed`, succeeded > 0 ? 'success' : 'error')
    },
    onError: (err) => showToast(err.message, 'error'),
  })

  const handleRotate = (peerId) => {
    rotateMutation.mutate(peerId)
  }

  const handleBulkRotate = () => {
    bulkRotateMutation.mutate()
    setShowRotateModal(null)
  }

  const { data: tokens, isLoading: tokensLoading } = useQuery({
    queryKey: ['registration-tokens'],
    queryFn: ({ signal }) => api.get('/registration-tokens', signal),
    enabled: activeTab === 'tokens' && isAdmin,
  })

  const generateTokenMutation = useMutation({
    mutationFn: (description) => api.post('/registration-tokens', { description }),
    onSuccess: (data) => {
      setGeneratedToken({ full_token: data.full_token || data.token, description: data.description || tokenDescription })
      setShowGenerateModal(false)
      setTokenDescription('')
      qc.invalidateQueries({ queryKey: ['registration-tokens'] })
      showToast('Registration token generated', 'success')
    },
    onError: (err) => showToast(err.message, 'error'),
  })

  const revokeTokenMutation = useMutation({
    mutationFn: (tokenId) => api.delete(`/registration-tokens/${tokenId}`),
    onSuccess: () => {
      setShowRevokeModal(null)
      qc.invalidateQueries({ queryKey: ['registration-tokens'] })
      showToast('Token revoked', 'success')
    },
    onError: (err) => showToast(err.message, 'error'),
  })

  const handleGenerateToken = () => {
    generateTokenMutation.mutate(tokenDescription || undefined)
  }

  const handleRevokeToken = (tokenId) => {
    revokeTokenMutation.mutate(tokenId)
  }

  const copyToClipboard = async (text) => {
    try {
      await navigator.clipboard.writeText(text)
      showToast('Copied to clipboard', 'success')
    } catch {
      showToast('Failed to copy to clipboard', 'error')
    }
  }

  const maskToken = (token) => {
    if (!token || token.length < 12) return '****'
    return `${token.slice(0, 8)}...${token.slice(-4)}`
  }

  const getTokenStatusBadge = (token) => {
    if (token.is_revoked) return { label: 'Revoked', color: 'bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-400' }
    if (token.used_at) return { label: 'Used', color: 'bg-yellow-100 text-yellow-700 dark:bg-yellow-900/30 dark:text-yellow-400' }
    return { label: 'Active', color: 'bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-400' }
  }

  const filteredTokens = useTableFilter(tokens || [], tokenSearchTerm, tokenSortConfig, {
    filterFn: (t, term) => {
      return (t.description || '').toLowerCase().includes(term) ||
        (t.used_by_hostname || '').toLowerCase().includes(term) ||
        (t.token || '').toLowerCase().includes(term)
    },
    fieldMap: {
      status: (t) => {
        if (t.is_revoked) return 2
        if (t.used_at) return 1
        return 0
      },
      used_by: (t) => t.used_by_hostname || '',
    },
  })

  const getRotationStatusString = (peer) => {
    if (!peer.hmac_key_last_rotated_at) return 'never'

    const lastRotated = new Date(peer.hmac_key_last_rotated_at)
    const now = new Date()
    const hoursSince = (now - lastRotated) / (1000 * 60 * 60)

    if (hoursSince < 24) return 'recent'
    if (hoursSince < 360) return 'today'
    if (hoursSince < 720) return 'aging'
    return 'old'
  }

  const getRotationStatus = (peer) => {
    const status = getRotationStatusString(peer)
    switch (status) {
      case 'never': return { status, icon: Clock, color: 'text-gray-400' }
      case 'recent':
      case 'today': return { status, icon: CheckCircle, color: 'text-green-500' }
      case 'aging': return { status, icon: Clock, color: 'text-yellow-500' }
      case 'old': return { status, icon: XCircle, color: 'text-red-500' }
    }
  }

  const agentPeers = (peers || []).filter(p => !p.is_manual)
  const filteredPeers = useTableFilter(agentPeers, searchTerm, sortConfig, {
    filterFn: (p, term) => {
      return (p.hostname || '').toLowerCase().includes(term) || (p.ip_address || '').toLowerCase().includes(term)
    },
    fieldMap: {
      status: (p) => {
        const statusOrder = { never: 0, old: 1, aging: 2, recent: 3, today: 4 }
        return statusOrder[getRotationStatusString(p)] ?? 0
      },
      lastRotation: (p) => p.hmac_key_last_rotated_at ? new Date(p.hmac_key_last_rotated_at).getTime() : 0
    }
  })

  const {
    paginatedData: paginatedPeers,
    totalPages,
    showingRange: peersShowingRange,
    page: peersPage,
    rowsPerPage: peersRowsPerPage,
    onPageChange: setPeersPage,
    onRowsPerPageChange: setPeersRowsPerPage,
    totalItems: peersTotal
  } = usePagination(filteredPeers, 'setupKeys')

  const {
    paginatedData: paginatedTokens,
    totalPages: tokensTotalPages,
    showingRange: tokensShowingRange,
    page: tokensPage,
    rowsPerPage: tokensRowsPerPage,
    onPageChange: setTokensPage,
    onRowsPerPageChange: setTokensRowsPerPage,
    totalItems: tokensTotal,
  } = usePagination(filteredTokens, 'registrationTokens')

  useEffect(() => {
    setPeersPage(1)
  }, [searchTerm, setPeersPage])

  useEffect(() => {
    setTokensPage(1)
  }, [tokenSearchTerm, setTokensPage])

  useFocusTrap(rotateConfirmModalRef, !!showRotateModal)
  useFocusTrap(rotateResultModalRef, !!rotationResult)
  useFocusTrap(generateModalRef, showGenerateModal)
  useFocusTrap(generateResultModalRef, !!generatedToken)
  useFocusTrap(revokeModalRef, !!showRevokeModal)

  if (peersLoading && activeTab === 'keys') return <TableSkeleton rows={5} columns={6} />
  if (tokensLoading && activeTab === 'tokens') return <TableSkeleton rows={5} columns={6} />

  return (
    <div className="space-y-4">
      <PageHeader
        title="Setup Keys"
        description="Manage per-peer HMAC key rotation and agent registration tokens"
        actions={
          activeTab === 'keys' ? (
            isAdmin && (
              <button
                onClick={() => setShowRotateModal('bulk')}
                disabled={bulkRotateMutation.isPending || !peers || peers.filter(p => !p.is_manual).length === 0}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm bg-purple-active hover:bg-purple-600 text-white rounded-none disabled:opacity-50 border border-purple-active/20 shadow-[0_0_15px_rgba(159,79,248,0.2)] transition-all"
              >
                <RotateCw className="w-4 h-4" />
                Rotate All Keys
              </button>
            )
          ) : (
            isAdmin && (
              <button
                onClick={() => setShowGenerateModal(true)}
                disabled={generateTokenMutation.isPending}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm bg-purple-active hover:bg-purple-600 text-white rounded-none disabled:opacity-50 border border-purple-active/20 shadow-[0_0_15px_rgba(159,79,248,0.2)] transition-all"
              >
                <Plus className="w-4 h-4" />
                Generate Token
              </button>
            )
          )
        }
      />

      {/* Tabs */}
      <div className="flex gap-2 border-b border-gray-200 dark:border-gray-border">
        <button
          onClick={() => setActiveTab('keys')}
className={`px-4 py-2 text-sm font-medium rounded-none transition-colors ${
              activeTab === 'keys'
                ? 'bg-white dark:bg-charcoal-dark text-purple-active border-b-2 border-purple-active'
                : 'text-gray-500 dark:text-amber-muted hover:text-gray-700 dark:hover:text-amber-primary'
            }`}
        >
          <span className="flex items-center gap-2">
            <Key className="w-4 h-4" />
            Setup Keys
          </span>
        </button>
        <button
          onClick={() => setActiveTab('tokens')}
className={`px-4 py-2 text-sm font-medium rounded-none transition-colors ${
              activeTab === 'tokens'
                ? 'bg-white dark:bg-charcoal-dark text-purple-active border-b-2 border-purple-active'
                : 'text-gray-500 dark:text-amber-muted hover:text-gray-700 dark:hover:text-amber-primary'
            }`}
        >
          <span className="flex items-center gap-2">
            <Shield className="w-4 h-4" />
            Registration Tokens
          </span>
        </button>
      </div>

      {/* Setup Keys Tab */}
      {activeTab === 'keys' && (
        <>
          {/* Search Bar and Rows per page */}
<SearchFilterPanel
          storageKey="setup-keys-search-filters-expanded"
          searchTerm={searchTerm}
          onSearchChange={setSearchTerm}
          onClearSearch={() => setSearchTerm('')}
          searchPlaceholder="Search by hostname or IP..."
          rowsPerPage={peersRowsPerPage}
          onRowsPerPageChange={setPeersRowsPerPage}
        />

          {/* Peers Rotation Table */}
          {filteredPeers.length === 0 ? (
<div className="border border-gray-200 dark:border-gray-border p-8 text-center">
                <p className="text-gray-500 dark:text-amber-muted">
                  {searchTerm ? 'No peers match your search.' : 'No peers found. Add peers to manage their keys.'}
                </p>
              </div>
          ) : (
<div className="border border-gray-200 dark:border-gray-border overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead className="bg-gray-50 dark:bg-charcoal-darkest border-b border-gray-200 dark:border-gray-border">
                    <tr>
                      <th className="text-left px-4 py-1 font-medium text-slate-500 text-[10px] uppercase tracking-wider hover:bg-gray-100 dark:hover:bg-charcoal-dark select-none">
                        <button type="button" onClick={() => handleSort('hostname')} className="flex items-center hover:text-runic-600 dark:hover:text-purple-active">
                          Peer <SortIndicator columnKey="hostname" sortConfig={sortConfig} />
                        </button>
                      </th>
                      <th className="text-left px-4 py-1 font-medium text-slate-500 text-[10px] uppercase tracking-wider hover:bg-gray-100 dark:hover:bg-charcoal-dark select-none">
                        <button type="button" onClick={() => handleSort('status')} className="flex items-center hover:text-runic-600 dark:hover:text-purple-active">
                          Status <SortIndicator columnKey="status" sortConfig={sortConfig} />
                        </button>
                      </th>
                      <th className="text-left px-4 py-1 font-medium text-slate-500 text-[10px] uppercase tracking-wider hover:bg-gray-100 dark:hover:bg-charcoal-dark select-none">
                        <button type="button" onClick={() => handleSort('lastRotation')} className="flex items-center hover:text-runic-600 dark:hover:text-purple-active">
                          Last Rotation <SortIndicator columnKey="lastRotation" sortConfig={sortConfig} />
                        </button>
                      </th>
                      <th className="text-left px-4 py-1 font-medium text-slate-500 text-[10px] uppercase tracking-wider">
                        Actions
                      </th>
                    </tr>
                  </thead>
<tbody className="divide-y divide-gray-200 dark:divide-gray-border">
        {paginatedPeers.map((peer) => {
          const rotationStatus = getRotationStatus(peer)
          const StatusIcon = rotationStatus.icon

          return (
          <tr key={peer.id} className="">
            <td className="px-4 py-1">
              <div className="flex items-center">
                <span className="font-sans font-bold text-gray-900 dark:text-light-neutral">{peer.hostname}</span>
                <span className="ml-2 text-xs font-mono text-gray-500 dark:text-amber-muted">{peer.ip_address}</span>
              </div>
            </td>
            <td className="px-4 py-1">
              <div className="flex items-center">
                <StatusIcon className={`w-4 h-4 mr-2 ${rotationStatus.color}`} />
                <span className="text-sm text-gray-900 dark:text-light-neutral capitalize">{rotationStatus.status}</span>
              </div>
            </td>
            <td className="px-4 py-1 font-mono text-gray-600 dark:text-amber-primary">
              {formatRelativeTime(peer.hmac_key_last_rotated_at)}
            </td>
            <td className="px-4 py-1">
              <div className="flex items-center gap-2">
                {isAdmin && (
                  <button
                    onClick={(e) => { e.stopPropagation(); setShowRotateModal(peer.id) }}
                    className="p-1.5 hover:bg-gray-100 dark:hover:bg-charcoal-darkest rounded-none"
                    title="Rotate Key"
                  >
                    <RotateCw className="w-4 h-4 text-gray-900 dark:text-white" />
                  </button>
                )}
              </div>
            </td>
          </tr>
          )
        })}
            </tbody>
                </table>
              </div>

              {/* Pagination Controls */}
              <Pagination
                showingRange={peersShowingRange}
                page={peersPage}
                totalPages={totalPages}
                onPageChange={setPeersPage}
                totalItems={peersTotal}
              />
            </div>
          )}
        </>
      )}

      {/* Registration Tokens Tab */}
      {activeTab === 'tokens' && (
        <>
          {/* Search Bar */}
        <SearchFilterPanel
          storageKey="setup-tokens-search-filters-expanded"
        searchTerm={tokenSearchTerm}
        onSearchChange={setTokenSearchTerm}
        onClearSearch={() => setTokenSearchTerm('')}
        searchPlaceholder="Search by description, hostname, or token..."
        rowsPerPage={tokensRowsPerPage}
        onRowsPerPageChange={setTokensRowsPerPage}
      />

          {/* Tokens Table */}
          {filteredTokens.length === 0 ? (
<div className="border border-gray-200 dark:border-gray-border p-8 text-center">
                <p className="text-gray-500 dark:text-amber-muted">
                  {tokenSearchTerm ? 'No tokens match your search.' : 'No registration tokens yet. Generate one to allow agents to register.'}
                </p>
              </div>
          ) : (
<div className="border border-gray-200 dark:border-gray-border overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead className="bg-gray-50 dark:bg-charcoal-darkest border-b border-gray-200 dark:border-gray-border">
                      <tr>
                        <th className="text-left px-4 py-1 font-medium text-slate-500 text-[10px] uppercase tracking-wider hover:bg-gray-100 dark:hover:bg-charcoal-dark select-none">
                          <button type="button" onClick={() => handleTokenSort('token')} className="flex items-center hover:text-runic-600 dark:hover:text-purple-active">
                            Token <SortIndicator columnKey="token" sortConfig={tokenSortConfig} />
                          </button>
                        </th>
                        <th className="text-left px-4 py-1 font-medium text-slate-500 text-[10px] uppercase tracking-wider hover:bg-gray-100 dark:hover:bg-charcoal-dark select-none">
                          <button type="button" onClick={() => handleTokenSort('description')} className="flex items-center hover:text-runic-600 dark:hover:text-purple-active">
                            Description <SortIndicator columnKey="description" sortConfig={tokenSortConfig} />
                          </button>
                        </th>
                        <th className="text-left px-4 py-1 font-medium text-slate-500 text-[10px] uppercase tracking-wider hover:bg-gray-100 dark:hover:bg-charcoal-dark select-none">
                          <button type="button" onClick={() => handleTokenSort('status')} className="flex items-center hover:text-runic-600 dark:hover:text-purple-active">
                            Status <SortIndicator columnKey="status" sortConfig={tokenSortConfig} />
                          </button>
                        </th>
                        <th className="text-left px-4 py-1 font-medium text-slate-500 text-[10px] uppercase tracking-wider hover:bg-gray-100 dark:hover:bg-charcoal-dark select-none">
                          <button type="button" onClick={() => handleTokenSort('created_at')} className="flex items-center hover:text-runic-600 dark:hover:text-purple-active">
                            Created <SortIndicator columnKey="created_at" sortConfig={tokenSortConfig} />
                          </button>
                        </th>
                        <th className="text-left px-4 py-1 font-medium text-slate-500 text-[10px] uppercase tracking-wider hover:bg-gray-100 dark:hover:bg-charcoal-dark select-none">
                          <button type="button" onClick={() => handleTokenSort('used_by')} className="flex items-center hover:text-runic-600 dark:hover:text-purple-active">
                            Used By <SortIndicator columnKey="used_by" sortConfig={tokenSortConfig} />
                          </button>
                        </th>
                        <th className="text-left px-4 py-1 font-medium text-slate-500 text-[10px] uppercase tracking-wider">
                          Actions
                        </th>
                      </tr>
                  </thead>
<tbody className="divide-y divide-gray-200 dark:divide-gray-border">
      {paginatedTokens.map((token) => {
        const statusBadge = getTokenStatusBadge(token)
        return (
          <tr key={token.id}>
            <td className="px-4 py-1">
              <code className="text-xs bg-gray-100 dark:bg-charcoal-darkest px-2 py-1 rounded font-mono text-gray-700 dark:text-amber-primary">
                {maskToken(token.token)}
              </code>
            </td>
            <td className="px-4 py-1 text-gray-700 dark:text-light-neutral">
              {token.description || <span className="text-gray-400 dark:text-amber-muted italic">No description</span>}
            </td>
            <td className="px-4 py-1">
              <span className={`inline-flex items-center px-2 py-0.5 text-xs font-medium ${statusBadge.color}`}>
                {statusBadge.label}
              </span>
            </td>
            <td className="px-4 py-1 font-mono text-gray-600 dark:text-amber-primary text-xs">
              {formatRelativeTime(token.created_at)}
            </td>
            <td className="px-4 py-1 font-sans font-bold text-gray-600 dark:text-amber-primary text-xs">
              {token.used_by_hostname || <span className="text-gray-400 dark:text-amber-muted italic">—</span>}
            </td>
            <td className="px-4 py-1">
              <div className="flex items-center gap-2">
                <button
                  onClick={(e) => { e.stopPropagation(); copyToClipboard(token.token) }}
                  className="p-1.5 hover:bg-gray-100 dark:hover:bg-charcoal-darkest rounded-none"
                  title="Copy Token"
                >
                  <Copy className="w-4 h-4 text-gray-900 dark:text-white" />
                </button>
                {isAdmin && !token.used_at && !token.is_revoked && (
                  <button
                    onClick={(e) => { e.stopPropagation(); setShowRevokeModal(token.id) }}
                    className="p-1.5 hover:bg-gray-100 dark:hover:bg-charcoal-darkest rounded-none"
                    title="Revoke"
                  >
                    <Ban className="w-4 h-4 text-red-500" />
                  </button>
                )}
              </div>
            </td>
          </tr>
        )
      })}
            </tbody>
</table>
          </div>

          <Pagination
            showingRange={tokensShowingRange}
            page={tokensPage}
            totalPages={tokensTotalPages}
            onPageChange={setTokensPage}
            totalItems={tokensTotal}
          />
        </div>
      )}
        </>
      )}

      {/* Rotation Confirmation Modal */}
      {showRotateModal && (
        <div ref={rotateConfirmModalRef} className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" tabIndex="-1" onKeyDown={(e) => { if (e.key === 'Escape') setShowRotateModal(null) }}>
          <div className="bg-white dark:bg-charcoal-dark rounded-none p-6 max-w-md w-full mx-4">
            <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-2">
              {showRotateModal === 'bulk' 
                ? 'Rotate All Peer Keys?'
                : `Rotate Key for ${peers?.find(p => p.id === showRotateModal)?.hostname || 'Peer'}?`
              }
            </h3>
            <p className="text-gray-600 dark:text-amber-muted mb-6">
              {showRotateModal === 'bulk'
                ? 'This will rotate HMAC keys for all peers. Each peer will need to retrieve their new key using the rotation token.'
                : 'This will generate a new HMAC key for this peer. The peer will need to retrieve the new key using the rotation token.'
              }
            </p>
            <div className="flex gap-3">
              <button
                onClick={() => setShowRotateModal(null)}
                className="flex-1 px-4 py-2 border border-gray-300 dark:border-gray-border rounded-none text-gray-700 dark:text-amber-primary hover:bg-gray-50 dark:hover:bg-charcoal-darkest"
              >
                Cancel
              </button>
              <button
                onClick={() => showRotateModal === 'bulk' ? handleBulkRotate() : handleRotate(showRotateModal)}
                disabled={rotateMutation.isPending || bulkRotateMutation.isPending}
                className="flex-1 px-4 py-2 bg-purple-active hover:bg-purple-600 text-white rounded-none disabled:opacity-50 border border-purple-active/20 shadow-[0_0_15px_rgba(159,79,248,0.2)] transition-all"
              >
                {(showRotateModal === 'bulk' ? bulkRotateMutation : rotateMutation).isPending ? 'Rotating...' : 'Rotate'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Rotation Result Modal */}
      {rotationResult && (
        <div ref={rotateResultModalRef} className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" tabIndex="-1" onKeyDown={(e) => { if (e.key === 'Escape') setRotationResult(null) }}>
          <div className="bg-white dark:bg-charcoal-dark rounded-none p-6 max-w-lg w-full mx-4">
            <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-4">
              Key Rotation Successful
            </h3>
        <div className="space-y-4">
          <div className="flex items-center gap-3 text-green-600 dark:text-green-400">
            <CheckCircle className="w-6 h-6" />
            <span className="font-medium">Key rotation initiated successfully</span>
          </div>
          <p className="text-sm text-gray-600 dark:text-amber-muted">
            The agent will automatically detect and apply the new key within 5 minutes. No manual action is required.
          </p>
          <div>
            <label className="block text-sm font-medium text-gray-700 dark:text-amber-muted mb-1">
              Rotation Reference ID
            </label>
            <div className="p-3 bg-gray-100 dark:bg-charcoal-darkest rounded font-mono text-sm text-gray-700 dark:text-amber-primary break-all">
              {rotationResult.rotation_token}
            </div>
          </div>
          <p className="text-xs text-gray-500 dark:text-amber-muted">
            The rotation will expire in 5 minutes if not picked up by the agent.
          </p>
        </div>
            <div className="mt-6">
              <button
                onClick={() => setRotationResult(null)}
                className="w-full px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-none"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Generate Token Modal */}
      {showGenerateModal && (
        <div ref={generateModalRef} className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" tabIndex="-1" onKeyDown={(e) => { if (e.key === 'Escape') setShowGenerateModal(false) }}>
          <div className="bg-white dark:bg-charcoal-dark rounded-none p-6 max-w-md w-full mx-4">
            <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-2">
              Generate Registration Token
            </h3>
            <p className="text-gray-600 dark:text-amber-muted mb-4">
              Create a single-use token for agent registration. The full token will be shown only once.
            </p>
            <div className="mb-4">
              <label className="block text-sm font-medium text-gray-700 dark:text-amber-muted mb-1">
                Description (optional)
              </label>
              <input
                type="text"
                value={tokenDescription}
                onChange={(e) => setTokenDescription(e.target.value)}
                placeholder="e.g., Production server #3"
                className="w-full px-3 py-2 border border-gray-300 dark:border-gray-border rounded-none bg-white dark:bg-charcoal-darkest text-gray-900 dark:text-light-neutral placeholder-gray-400 dark:placeholder-amber-muted focus:outline-none focus:ring-2 focus:ring-purple-active"
              />
            </div>
            <div className="flex gap-3">
              <button
                onClick={() => {
                  setShowGenerateModal(false)
                  setTokenDescription('')
                }}
                className="flex-1 px-4 py-2 border border-gray-300 dark:border-gray-border rounded-none text-gray-700 dark:text-amber-primary hover:bg-gray-50 dark:hover:bg-charcoal-darkest"
              >
                Cancel
              </button>
              <button
                onClick={handleGenerateToken}
                disabled={generateTokenMutation.isPending}
                className="flex-1 px-4 py-2 bg-purple-active hover:bg-purple-600 text-white rounded-none disabled:opacity-50 border border-purple-active/20 shadow-[0_0_15px_rgba(159,79,248,0.2)] transition-all"
              >
                {generateTokenMutation.isPending ? 'Generating...' : 'Generate'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Generated Token Result Modal */}
      {generatedToken && (
        <div ref={generateResultModalRef} className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" tabIndex="-1" onKeyDown={(e) => { if (e.key === 'Escape') setGeneratedToken(null) }}>
          <div className="bg-white dark:bg-charcoal-dark rounded-none p-6 max-w-lg w-full mx-4">
            <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-4">
              Registration Token Generated
            </h3>
            <div className="space-y-4">
              <div className="flex items-center gap-3 text-green-600 dark:text-green-400">
                <CheckCircle className="w-6 h-6" />
                <span className="font-medium">Token created successfully</span>
              </div>
              <div className="p-3 bg-yellow-50 dark:bg-yellow-900/20 border border-yellow-200 dark:border-yellow-800 rounded-none">
                <p className="text-sm text-yellow-800 dark:text-yellow-300 font-medium">
                  ⚠️ Copy this token now — it will never be shown again!
                </p>
              </div>
              {generatedToken.description && (
                <div>
                  <label className="block text-sm font-medium text-gray-700 dark:text-amber-muted mb-1">
                    Description
                  </label>
                  <p className="text-sm text-gray-900 dark:text-light-neutral">{generatedToken.description}</p>
                </div>
              )}
              <div>
                <label className="block text-sm font-medium text-gray-700 dark:text-amber-muted mb-1">
                  Registration Token
                </label>
                <div className="flex items-center gap-2">
                  <div className="flex-1 p-3 bg-gray-100 dark:bg-charcoal-darkest rounded font-mono text-sm text-gray-700 dark:text-amber-primary break-all">
                    {generatedToken.full_token}
                  </div>
                  <button
                    onClick={() => copyToClipboard(generatedToken.full_token)}
                    className="p-2 bg-blue-600 hover:bg-blue-700 text-white rounded-none shrink-0"
                    title="Copy to clipboard"
                  >
                    <Copy className="w-4 h-4" />
                  </button>
                </div>
              </div>
              <p className="text-xs text-gray-500 dark:text-amber-muted">
                The installer never accepts the token as an argument. Export it for the install run:
              </p>
              <pre className="p-3 bg-gray-100 dark:bg-charcoal-darkest rounded-none text-xs text-gray-700 dark:text-amber-primary overflow-x-auto">
                <code>{`read -rs RUNIC_REGISTRATION_TOKEN
export RUNIC_REGISTRATION_TOKEN
sudo -E ./install-agent.sh <url>
unset RUNIC_REGISTRATION_TOKEN`}</code>
              </pre>
            </div>
            <div className="mt-6">
              <button
                onClick={() => setGeneratedToken(null)}
                className="w-full px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-none"
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Revoke Token Confirmation Modal */}
      {showRevokeModal && (
        <div ref={revokeModalRef} className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" tabIndex="-1" onKeyDown={(e) => { if (e.key === 'Escape') setShowRevokeModal(null) }}>
          <div className="bg-white dark:bg-charcoal-dark rounded-none p-6 max-w-md w-full mx-4">
            <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-2">
              Revoke Registration Token?
            </h3>
            <p className="text-gray-600 dark:text-amber-muted mb-6">
              This will immediately invalidate the token. Any agents that haven&apos;t registered with this token will be unable to do so.
            </p>
            <div className="flex gap-3">
              <button
                onClick={() => setShowRevokeModal(null)}
                className="flex-1 px-4 py-2 border border-gray-300 dark:border-gray-border rounded-none text-gray-700 dark:text-amber-primary hover:bg-gray-50 dark:hover:bg-charcoal-darkest"
              >
                Cancel
              </button>
              <button
                onClick={() => handleRevokeToken(showRevokeModal)}
                disabled={revokeTokenMutation.isPending}
                className="flex-1 px-4 py-2 bg-red-600 hover:bg-red-700 text-white rounded-none disabled:opacity-50"
              >
                {revokeTokenMutation.isPending ? 'Revoking...' : 'Revoke'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
