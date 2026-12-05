import React from 'react'
import ReactDOM from 'react-dom/client'
import App from '@/App.jsx'
import { applyAppearance } from '@/lib/appearance'
import '@/index.css'
import { startApp } from '@/lib/pwa/app'
import { loadClientCore } from '@/lib/crypto/core.js'

// Theme and text size first, so the page doesn't flash the wrong colours.
applyAppearance()
// The installable app: its service worker keeps only the app's own code (src/lib/pwa/app.js).
startApp()

// Builds that carry the client core (core.js) load it first, so encryption never starts on the
// JavaScript copy by mistake. Elsewhere this resolves at once.
loadClientCore().then(
  () => ReactDOM.createRoot(document.getElementById('root')).render(<App />),
  (error) => {
    console.error(error)
    const p = document.createElement('p')
    p.setAttribute('role', 'alert')
    p.textContent = "Commonveil couldn't start its encryption code. Reload the page, and if this keeps happening, tell your site's admin."
    // A way back that doesn't need the app: reloading also lets a waiting update take over.
    const reload = document.createElement('button')
    reload.type = 'button'
    reload.textContent = 'Reload'
    reload.addEventListener('click', () => window.location.reload())
    document.getElementById('root').replaceChildren(p, reload)
  },
)
