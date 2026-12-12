import { createContext, useContext } from 'react'

export type AuthBootstrapState = { ready: boolean; error: string | null }

export const AuthBootstrapContext = createContext<AuthBootstrapState>({ ready: true, error: null })

export function useAuthBootstrapStatus(): AuthBootstrapState {
  return useContext(AuthBootstrapContext)
}
