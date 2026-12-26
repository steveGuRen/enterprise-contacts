import { useEffect, useState } from 'react'
import { Outlet, useLocation, useNavigate } from 'react-router-dom'
import { Dropdown, Form, Input, Layout, Menu, Modal, message } from 'antd'
import type { MenuProps } from 'antd'
import { ApartmentOutlined, DownOutlined, HomeOutlined, UserOutlined } from '@ant-design/icons'
import * as auth from './auth'
import { changePassword, getMyPermissions, logout } from './api'

const { Sider, Header, Content } = Layout

export interface AppOutletContext {
  perms: string[]
  permsLoading: boolean
}

const userMenuItems: MenuProps['items'] = [
  { key: 'password', label: '修改密码' },
  { key: 'logout', label: '退出登录' },
]

interface PasswordForm {
  old_password: string
  new_password: string
  confirm_password: string
}

export default function App() {
  const [collapsed, setCollapsed] = useState(false)
  const [passwordOpen, setPasswordOpen] = useState(false)
  const [changing, setChanging] = useState(false)
  const [perms, setPerms] = useState<string[]>(auth.getPerms())
  const [permsLoading, setPermsLoading] = useState(true)
  const [form] = Form.useForm<PasswordForm>()
  const navigate = useNavigate()
  const location = useLocation()
  const username = auth.getUsername()

  const menuItems: MenuProps['items'] = [
    { key: '/', icon: <HomeOutlined />, label: '首页' },
    ...(auth.hasPerm('contact:read')
      ? [{ key: '/depts', icon: <ApartmentOutlined />, label: '组织架构' }]
      : []),
  ]

  useEffect(() => {
    async function loadPerms() {
      try {
        const data = await getMyPermissions()
        const codes = data.items.map((item) => item.code)
        auth.setPerms(codes)
        setPerms(codes)
      } catch (e) {
        message.error((e as Error).message)
      } finally {
        setPermsLoading(false)
      }
    }
    loadPerms()
  }, [])

  function handleLogout() {
    Modal.confirm({
      title: '退出登录',
      content: '确定要退出当前账号吗？',
      okText: '退出登录',
      cancelText: '取消',
      onOk: async () => {
        try {
          await logout()
        } catch {
          // 退出以清理本地登录态为准，接口失败不阻断
        } finally {
          auth.clear()
          navigate('/login', { replace: true })
        }
      },
    })
  }

  function closePasswordModal() {
    setPasswordOpen(false)
    form.resetFields()
  }

  async function onChangePassword(values: PasswordForm) {
    setChanging(true)
    try {
      await changePassword(values)
      message.success('密码修改成功')
      closePasswordModal()
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setChanging(false)
    }
  }

  return (
    <>
      <Layout style={{ minHeight: '100vh' }}>
        <Sider
          theme="light"
          width={220}
          collapsible
          collapsed={collapsed}
          onCollapse={setCollapsed}
          style={{ borderRight: '1px solid #eef0f3' }}
        >
          <div
            style={{
              height: 56,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontSize: 16,
              fontWeight: 600,
              color: '#2563eb',
            }}
          >
            {collapsed ? '通讯录' : '企业通讯录'}
          </div>
          <Menu
            mode="inline"
            selectedKeys={[location.pathname]}
            items={menuItems}
            onClick={({ key }) => navigate(key)}
            style={{ borderInlineEnd: 'none' }}
          />
        </Sider>
        <Layout>
          <Header
            style={{
              height: 56,
              lineHeight: 'normal',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              padding: '0 24px',
              background: '#fff',
              borderBottom: '1px solid #eef0f3',
            }}
          >
            <span style={{ fontSize: 14, color: '#8c8c8c' }}>企业通讯录</span>
            <Dropdown
              trigger={['click']}
              menu={{
                items: userMenuItems,
                onClick: ({ key }) => {
                  if (key === 'password') setPasswordOpen(true)
                  if (key === 'logout') handleLogout()
                },
              }}
            >
              <span
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 6,
                  cursor: 'pointer',
                }}
              >
                <UserOutlined />
                {username}
                <DownOutlined style={{ fontSize: 10, color: '#8c8c8c' }} />
              </span>
            </Dropdown>
          </Header>
          <Content style={{ padding: 24 }}>
            <Outlet context={{ perms, permsLoading }} />
          </Content>
        </Layout>
      </Layout>
      <Modal
        title="修改密码"
        open={passwordOpen}
        onOk={() => form.submit()}
        onCancel={closePasswordModal}
        confirmLoading={changing}
        okText="保存"
        cancelText="取消"
      >
        <Form<PasswordForm> form={form} layout="vertical" onFinish={onChangePassword}>
          <Form.Item
            name="old_password"
            label="原密码"
            rules={[{ required: true, message: '请输入原密码' }]}
          >
            <Input.Password autoComplete="current-password" />
          </Form.Item>
          <Form.Item
            name="new_password"
            label="新密码"
            rules={[{ required: true, message: '请输入新密码' }]}
          >
            <Input.Password autoComplete="new-password" />
          </Form.Item>
          <Form.Item
            name="confirm_password"
            label="确认新密码"
            rules={[{ required: true, message: '请再次输入新密码' }]}
          >
            <Input.Password autoComplete="new-password" />
          </Form.Item>
        </Form>
      </Modal>
    </>
  )
}
