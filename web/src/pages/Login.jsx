import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { useMutation } from '@tanstack/react-query'
import { api, BASE } from '../api/client'
import { useAuthStore } from '../store'
import { useSetup } from '../contexts/SetupContext'
import InlineError from '../components/InlineError'

// SETUP_SECRET_HEADER mirrors the backend's X-Runic-Setup-Secret requirement:
// first-run setup must prove the caller can read the one-time secret printed to
// the server journal, so the header cannot be added by the shared JSON client.
const SETUP_SECRET_HEADER = 'X-Runic-Setup-Secret'

export default function Login({ mode }) {
  const { needsSetup, loading } = useSetup()
  const [isSetup, setIsSetup] = useState(mode === 'setup')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [setupSecret, setSetupSecret] = useState('')
  const [error, setError] = useState('')
  const login = useAuthStore(s => s.login)
  const navigate = useNavigate()

  useEffect(() => {
    if (loading) return

    if (mode === 'setup' && !needsSetup) {
      navigate('/login', { replace: true })
    } else if (mode === undefined && needsSetup !== null) {
      setIsSetup(needsSetup)
    }
  }, [mode, needsSetup, loading, navigate])

  const loginMutation = useMutation({
    mutationFn: () => api.post('/auth/login', { username, password }),
    onSuccess: async () => {
      await login()
      if (useAuthStore.getState().isAuthenticated) {
        navigate('/')
      } else {
        setError('Login succeeded but session verification failed. Please try again.')
      }
    },
    onError: (err) => setError(err.message),
  })

  const setupMutation = useMutation({
    mutationFn: async () => {
      if (password !== confirmPassword) throw new Error('Passwords do not match')
      const res = await fetch(`${BASE}/setup`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          [SETUP_SECRET_HEADER]: setupSecret,
        },
        body: JSON.stringify({ username, password }),
      })
      const payload = await res.json().catch(() => ({}))
      if (!res.ok) {
        throw new Error(payload.error || 'Setup failed')
      }
      return payload
    },
    onSuccess: async () => {
      await login()
      if (useAuthStore.getState().isAuthenticated) {
        navigate('/')
      } else {
        setError('Setup succeeded but session verification failed. Please try again.')
      }
    },
    onError: (err) => {
      setError(err.message)
      if (err.message.includes('Setup already completed')) {
        setIsSetup(false)
      }
    },
  })

  const handleSubmit = (e) => {
    e.preventDefault()
    setError('')
    if (isSetup) {
      setupMutation.mutate()
    } else {
      loginMutation.mutate()
    }
  }

  return (
    <div className="min-h-screen bg-gray-50 dark:bg-charcoal-darkest flex items-center justify-center px-4">
      <div className="w-full max-w-md">
        <div className="text-center mb-8">
          <h1 className="text-3xl font-bold text-runic-600 dark:text-purple-active">Runic</h1>
          <p className="text-gray-500 dark:text-amber-muted mt-1">
            {isSetup ? 'Welcome — Set up your admin account' : 'Firewall Policy Management'}
          </p>
        </div>
        <div className="bg-white dark:bg-charcoal-dark rounded-none shadow-none p-8">
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-sm font-medium text-gray-700 dark:text-amber-primary mb-1">
                Username
              </label>
              <input
                type="text"
                value={username}
                onChange={e => setUsername(e.target.value)}
                required
                className="w-full px-3 py-2 border border-gray-300 dark:border-gray-border rounded-none bg-white dark:bg-charcoal-darkest text-gray-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-runic-500"
              />
            </div>
            <div>
              <label className="block text-sm font-medium text-gray-700 dark:text-amber-primary mb-1">
                Password
              </label>
              <input
                type="password"
                value={password}
                onChange={e => setPassword(e.target.value)}
                required
                className="w-full px-3 py-2 border border-gray-300 dark:border-gray-border rounded-none bg-white dark:bg-charcoal-darkest text-gray-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-runic-500"
              />
            </div>
            {isSetup && (
              <div>
                <label className="block text-sm font-medium text-gray-700 dark:text-amber-primary mb-1">
                  Confirm Password
                </label>
                <input
                  type="password"
                  value={confirmPassword}
                  onChange={e => setConfirmPassword(e.target.value)}
                  required
                  className="w-full px-3 py-2 border border-gray-300 dark:border-gray-border rounded-none bg-white dark:bg-charcoal-darkest text-gray-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-runic-500"
                />
              </div>
            )}
            {isSetup && (
              <div>
                <label className="block text-sm font-medium text-gray-700 dark:text-amber-primary mb-1">
                  Setup Secret
                </label>
                <input
                  type="password"
                  value={setupSecret}
                  onChange={e => setSetupSecret(e.target.value)}
                  required
                  className="w-full px-3 py-2 border border-gray-300 dark:border-gray-border rounded-none bg-white dark:bg-charcoal-darkest text-gray-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-runic-500"
                />
                <p className="text-xs text-gray-500 dark:text-amber-muted mt-1">
                  The one-time setup secret printed to the server journal on first boot.
                </p>
              </div>
            )}
            <InlineError message={error} />
            <button
              type="submit"
              disabled={loginMutation.isPending || setupMutation.isPending}
              className="w-full py-2.5 bg-purple-active hover:bg-purple-600 text-white font-bold uppercase rounded-none disabled:opacity-50 border border-purple-active/20 shadow-[0_0_15px_rgba(159,79,248,0.2)] transition-all"
            >
              {loginMutation.isPending || setupMutation.isPending ? 'Please wait...' : (isSetup ? 'Create Account' : 'Sign In')}
            </button>
          </form>
        </div>
      </div>
    </div>
  )
}
