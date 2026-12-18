import { useState } from 'react'
import { Card, Layout, Menu, Typography } from 'antd'
import { HomeOutlined } from '@ant-design/icons'

const { Sider, Header, Content } = Layout

export default function App() {
  const [collapsed, setCollapsed] = useState(false)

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
          selectedKeys={['home']}
          items={[{ key: 'home', icon: <HomeOutlined />, label: '首页' }]}
          style={{ borderInlineEnd: 'none' }}
        />
      </Sider>
      <Layout>
        <Header
          style={{
            height: 56,
            lineHeight: '56px',
            padding: '0 24px',
            background: '#fff',
            borderBottom: '1px solid #eef0f3',
          }}
        >
          <span style={{ fontSize: 14, color: '#8c8c8c' }}>企业通讯录</span>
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
