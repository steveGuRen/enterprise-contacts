import { Card, Empty, Space, Tag, Typography } from 'antd'
import { PERMISSIONS } from '../api'

interface HomeProps {
  perms: string[]
  loading: boolean
}

const permNames = new Map(PERMISSIONS.map((item) => [item.code, item.name]))

export default function Home({ perms, loading }: HomeProps) {
  return (
    <>
      <Typography.Title level={4} style={{ margin: '0 0 16px', fontSize: 20 }}>
        首页
      </Typography.Title>
      <Card title="我的权限" loading={loading} style={{ marginBottom: 16 }}>
        {perms.length === 0 ? (
          <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无权限" />
        ) : (
          <Space wrap>
            {perms.map((code) => (
              <Tag key={code} color="blue">
                {permNames.get(code) ? `${permNames.get(code)}（${code}）` : code}
              </Tag>
            ))}
          </Space>
        )}
      </Card>
    </>
  )
}
