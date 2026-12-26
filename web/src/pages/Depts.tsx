import { useEffect, useState } from 'react'
import { Card, Col, Descriptions, Empty, Row, Table, Tag, Tree, Typography, message } from 'antd'
import type { TreeDataNode } from 'antd'
import { getDeptMembers, getDeptsTree } from '../api'
import type { DeptNode, Employee } from '../api'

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
  const [members, setMembers] = useState<Employee[]>([])
  const [memberTotal, setMemberTotal] = useState(0)
  const [memberPage, setMemberPage] = useState(1)
  const [membersLoading, setMembersLoading] = useState(false)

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

  async function loadMembers(deptId: number, page: number) {
    setMembersLoading(true)
    try {
      const data = await getDeptMembers(deptId, page, 10)
      setMembers(data.items)
      setMemberTotal(data.total)
    } catch (e) {
      message.error((e as Error).message)
      setMembers([])
      setMemberTotal(0)
    } finally {
      setMembersLoading(false)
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
                    setMembers([])
                    setMemberTotal(0)
                    return
                  }
                  const dept = findDept(tree, Number(keys[0]))
                  setSelected(dept)
                  setMemberPage(1)
                  if (dept) loadMembers(dept.id, 1)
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
          {selected && (
            <Card title="部门成员" style={{ marginTop: 16 }}>
              <Table<Employee>
                rowKey="id"
                size="middle"
                loading={membersLoading}
                dataSource={members}
                pagination={{
                  current: memberPage,
                  pageSize: 10,
                  total: memberTotal,
                  showTotal: (total) => `共 ${total} 条`,
                  onChange: (page) => {
                    setMemberPage(page)
                    loadMembers(selected.id, page)
                  },
                }}
                columns={[
                  { title: '工号', dataIndex: 'emp_no' },
                  { title: '姓名', dataIndex: 'name' },
                  { title: '岗位', dataIndex: 'title' },
                  { title: '手机', dataIndex: 'mobile' },
                  { title: '邮箱', dataIndex: 'email' },
                ]}
              />
            </Card>
          )}
        </Col>
      </Row>
    </>
  )
}
