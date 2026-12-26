export const TOKEN_KEY = 'contact_token'
export const TENANT_KEY = 'contact_tenant'
export const USERNAME_KEY = 'contact_username'

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY)
}

export function getUsername(): string | null {
  return localStorage.getItem(USERNAME_KEY)
}

export function saveLogin(token: string, tenant: string, username: string): void {
  localStorage.setItem(TOKEN_KEY, token)
  localStorage.setItem(TENANT_KEY, tenant)
  localStorage.setItem(USERNAME_KEY, username)
}

export function clear(): void {
  localStorage.removeItem(TOKEN_KEY)
  localStorage.removeItem(TENANT_KEY)
  localStorage.removeItem(USERNAME_KEY)
}
