import { useEffect, useState } from 'react'
import { Card, Col, Descriptions, Empty, Row, Tag, Tree, Typography, message } from 'antd'
import type { TreeDataNode } from 'antd'
import { getDeptsTree } from '../api'
import type { DeptNode } from '../api'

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

function findDept(nodes: DeptNode[], id: number): DeptNode | null {
  for (const node of nodes) {
    if (node.id === id) return node
    const found = findDept(node.children, id)
    if (found) return found
  }
  return null
}

export default function Depts() {
  const [tree, setTree] = useState<DeptNode[]>([])
  const [loading, setLoading] = useState(false)
  const [selected, setSelected] = useState<DeptNode | null>(null)

  async function load() {
    setLoading(true)
    try {
      const data = await getDeptsTree()
      setTree(data.tree)
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  return (
    <>
      <Typography.Title level={4} style={{ margin: '0 0 16px', fontSize: 20 }}>
        组织架构
      </Typography.Title>
      <Row gutter={16}>
        <Col span={8}>
          <Card title="部门树" loading={loading}>
            {tree.length === 0 ? (
              <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无部门" />
            ) : (
              <Tree
                treeData={tree.map(toTreeData)}
                defaultExpandAll
                selectedKeys={selected ? [selected.id] : []}
                onSelect={(keys) => {
                  if (keys.length === 0) {
                    setSelected(null)
                    return
                  }
                  setSelected(findDept(tree, Number(keys[0])))
                }}
              />
            )}
          </Card>
        </Col>
        <Col span={16}>
          <Card title="部门详情">
            {selected ? (
              <Descriptions column={2}>
                <Descriptions.Item label="名称">{selected.name}</Descriptions.Item>
                <Descriptions.Item label="编码">{selected.code}</Descriptions.Item>
                <Descriptions.Item label="排序号">{selected.sort_no}</Descriptions.Item>
                <Descriptions.Item label="负责人 ID">
                  {selected.leader_id ?? '未设置'}
                </Descriptions.Item>
                <Descriptions.Item label="状态">
                  {selected.status === 1 ? <Tag color="green">启用</Tag> : <Tag>停用</Tag>}
                </Descriptions.Item>
              </Descriptions>
            ) : (
              <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="请选择部门" />
            )}
          </Card>
        </Col>
      </Row>
    </>
  )
}
