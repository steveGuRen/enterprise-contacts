import * as auth from './auth'

const BASE = '/api/v1'

export class ApiError extends Error {
  constructor(public code: number, msg: string) {
    super(msg)
  }
}

interface ApiResponse<T> {
  code: number
  msg: string
  data: T
}

export interface LoginBody {
  tenant: string
  username: string
  password: string
}

export interface LoginResult {
  token: string
}

export function login(body: LoginBody): Promise<LoginResult> {
  return request<LoginResult>('POST', '/auth/login', body)
}

export function logout(): Promise<null> {
  return request<null>('POST', '/auth/logout')
}

export interface ChangePasswordBody {
  old_password: string
  new_password: string
  confirm_password: string
}

export function changePassword(body: ChangePasswordBody): Promise<null> {
  return request<null>('PUT', '/auth/password', body)
}

export async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {}
  const token = auth.getToken()
  if (token) headers.Authorization = `Bearer ${token}`
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  const res = await fetch(BASE + path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const json = (await res.json()) as ApiResponse<T>
  if (json.code !== 0) {
    // 登录接口的 1001 是账号或密码错误，需要留给登录页提示，不能清态跳转
    if (json.code === 1001 && path !== '/auth/login') {
      auth.clear()
      location.href = '/login'
    }
    throw new ApiError(json.code, json.msg)
  }
  return json.data
}
