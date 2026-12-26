import { useEffect, useState } from 'react'
import { useOutletContext } from 'react-router-dom'
import { Card, Empty, Space, Tag, Tree, Typography, message } from 'antd'
import type { TreeDataNode } from 'antd'
import { PERMISSIONS, getMyTree } from '../api'
import type { DeptNode } from '../api'
import type { AppOutletContext } from '../App'

const permNames = new Map(PERMISSIONS.map((item) => [item.code, item.name]))

function toTreeData(node: DeptNode): TreeDataNode {
  return {
    key: node.id,
    title: (
      <span>
        {node.name}
        {node.status === 0 && <Tag style={{ marginLeft: 8 }}>停用</Tag>}
      </span>
    ),
    children: node.children.map(toTreeData),
  }
}

export default function Home() {
  const { perms, permsLoading } = useOutletContext<AppOutletContext>()
  const [tree, setTree] = useState<DeptNode[]>([])
  const [treeLoading, setTreeLoading] = useState(true)

  useEffect(() => {
    async function loadTree() {
      try {
        const data = await getMyTree()
        setTree(data.tree)
      } catch (e) {
        message.error((e as Error).message)
      } finally {
        setTreeLoading(false)
      }
    }
    loadTree()
  }, [])

  return (
    <>
      <Typography.Title level={4} style={{ margin: '0 0 16px', fontSize: 20 }}>
        首页
      </Typography.Title>
      <Card title="我的权限" loading={permsLoading} style={{ marginBottom: 16 }}>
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
      <Card title="可见组织" loading={treeLoading} style={{ marginBottom: 16 }}>
        {tree.length === 0 ? (
          <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无可查看的组织" />
        ) : (
          <Tree
            treeData={tree.map(toTreeData)}
            defaultExpandAll
            selectable={false}
            checkable={false}
          />
        )}
      </Card>
    </>
  )
}
