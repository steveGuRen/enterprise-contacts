import { useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { Card, Dropdown, Layout, Menu, Modal, Typography } from 'antd'
import type { MenuProps } from 'antd'
import { DownOutlined, HomeOutlined, UserOutlined } from '@ant-design/icons'
import * as auth from './auth'
import { logout } from './api'

const { Sider, Header, Content } = Layout

const userMenuItems: MenuProps['items'] = [{ key: 'logout', label: '退出登录' }]

export default function App() {
  const [collapsed, setCollapsed] = useState(false)
  const navigate = useNavigate()
  const location = useLocation()
  const username = auth.getUsername()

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

  return (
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
          selectedKeys={location.pathname === '/' ? ['home'] : []}
          items={[{ key: 'home', icon: <HomeOutlined />, label: '首页' }]}
          onClick={() => navigate('/')}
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
          <Typography.Title level={4} style={{ margin: '0 0 16px', fontSize: 20 }}>
            首页
          </Typography.Title>
          <Card>
            <Typography.Text type="secondary">
              前端骨架已就绪，后续节点将逐步接入登录与业务页面。
            </Typography.Text>
          </Card>
        </Content>
      </Layout>
    </Layout>
  )
}
