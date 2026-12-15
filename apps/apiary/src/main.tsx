import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClientProvider } from '@tanstack/react-query'
import { RouterProvider } from '@tanstack/react-router'
import { router } from './router'
import { AndroidVpn } from './shell/AndroidVpn'
import { applyTheme, useTheme } from './state/theme'
import { useConnection } from './state/connection'
import { queryClient } from './state/queryClient'
import './styles/app.css'

function AppRouter() {
  const activeUpstreamId = useConnection((state) => state.activeUpstreamId)
  return <RouterProvider key={activeUpstreamId ?? 'no-upstream'} router={router} />
}

applyTheme(useTheme.getState().mode)

const container = document.getElementById('root')
if (!container) throw new Error('缺少 #root 挂载点')

createRoot(container).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      {'AndroidApiary' in window ? <AndroidVpn /> : <AppRouter />}
    </QueryClientProvider>
  </StrictMode>,
)
