import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
// IBM Plex, the weights Carbon uses (Carbon's own @font-face is off in hub.scss because its
// `~@ibm/plex` URLs 404 under Vite).
import '@fontsource/ibm-plex-sans/300.css'
import '@fontsource/ibm-plex-sans/400.css'
import '@fontsource/ibm-plex-sans/600.css'
import '@fontsource/ibm-plex-mono/400.css'
import './index.scss'
import './soc.scss'
import App from './App.jsx'

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
