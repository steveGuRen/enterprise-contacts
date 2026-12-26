export const TOKEN_KEY = 'contact_token'
export const TENANT_KEY = 'contact_tenant'
export const USERNAME_KEY = 'contact_username'
export const PERMS_KEY = 'contact_perms'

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
  localStorage.removeItem(PERMS_KEY)
}

export function clear(): void {
  localStorage.removeItem(TOKEN_KEY)
  localStorage.removeItem(TENANT_KEY)
  localStorage.removeItem(USERNAME_KEY)
  localStorage.removeItem(PERMS_KEY)
}

export function setPerms(codes: string[]): void {
  localStorage.setItem(PERMS_KEY, JSON.stringify(codes))
}

export function getPerms(): string[] {
  try {
    const raw = localStorage.getItem(PERMS_KEY)
    const parsed: unknown = raw ? JSON.parse(raw) : []
    if (!Array.isArray(parsed)) return []
    return parsed.filter((item): item is string => typeof item === 'string')
  } catch {
    return []
  }
}

export function hasPerm(code: string): boolean {
  return getPerms().includes(code)
}
