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

export const PERMISSIONS = [
  { code: 'contact:read', name: '查看通讯录' },
  { code: 'contact:write', name: '新增、修改、删除员工' },
  { code: 'contact:export', name: '导入导出' },
  { code: 'dept:manage', name: '部门增删改、移动' },
  { code: 'perm:manage', name: '角色、授权与账号管理' },
  { code: 'audit:read', name: '查看审计日志' },
]

export interface PermissionItem {
  code: string
  dept_ids: number[]
}

export function getMyPermissions(): Promise<{ items: PermissionItem[] }> {
  return request<{ items: PermissionItem[] }>('GET', '/me/permissions')
}

export interface DeptNode {
  id: number
  parent_id: number | null
  name: string
  code: string
  sort_no: number
  leader_id: number | null
  status: number
  children: DeptNode[]
}

export function getMyTree(): Promise<{ tree: DeptNode[] }> {
  return request<{ tree: DeptNode[] }>('GET', '/me/tree')
}

export function getDeptsTree(): Promise<{ tree: DeptNode[] }> {
  return request<{ tree: DeptNode[] }>('GET', '/depts/tree')
}

export interface Employee {
  id: number
  emp_no: string
  name: string
  pinyin_full: string
  pinyin_abbr: string
  mobile: string
  email: string
  title: string
  dept_id: number
  dept_name: string
  status: number
}

export interface EmployeePage {
  items: Employee[]
  total: number
  page: number
  page_size: number
}

export function getDeptMembers(
  deptId: number,
  page: number,
  pageSize: number,
): Promise<EmployeePage> {
  return request<EmployeePage>(
    'GET',
    `/depts/${deptId}/members?page=${page}&page_size=${pageSize}`,
  )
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
