/**
 * ZeroPulse CVE Intelligence — Frontend Entrypoint
 * Author: @x4bhi (https://github.com/x4bhi)
 * Copyright (c) 2026 x4bhi. Retain original attribution when redistributing.
 */
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import App from './App.tsx'
import '@/styles/globals.css'
import './index.css'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>
)
