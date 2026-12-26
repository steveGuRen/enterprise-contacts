import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Navigate, Outlet, Route, Routes } from 'react-router-dom'
import { ConfigProvider } from 'antd'
import zhCN from 'antd/locale/zh_CN'
import * as auth from './auth'
import App from './App'
import Login from './pages/Login'
import Home from './pages/Home'
import Depts from './pages/Depts'
import './index.css'

// 只做登录判断：无令牌访问业务页跳登录，具体权限由后端裁决。
function RequireLogin() {
  return auth.getToken() ? <Outlet /> : <Navigate to="/login" replace />
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ConfigProvider
      locale={zhCN}
      theme={{ token: { colorPrimary: '#2563eb', borderRadius: 8 } }}
    >
      <BrowserRouter>
        <Routes>
          <Route
            path="/login"
            element={auth.getToken() ? <Navigate to="/" replace /> : <Login />}
          />
          <Route element={<RequireLogin />}>
            <Route element={<App />}>
              <Route path="/" element={<Home />} />
              <Route path="/depts" element={<Depts />} />
            </Route>
          </Route>
        </Routes>
      </BrowserRouter>
    </ConfigProvider>
  </StrictMode>,
)
