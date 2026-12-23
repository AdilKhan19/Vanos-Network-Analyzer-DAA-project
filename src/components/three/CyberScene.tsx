import { useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import * as THREE from 'three'

// Keep the neon palette exactly as authored (no sRGB conversion) so it matches the CSS colours.
THREE.ColorManagement.enabled = false

interface SceneApi {
  pulse: () => void
  zoom: (k: number) => void
  home: () => void
  setAccent: (hex: string) => void
  setReduced: (v: boolean) => void
}

/**
 * Fixed, transparent WebGL backdrop: counter-rotating wireframe core, particles streaming toward the
 * camera (they live in camera space, so "toward the viewer" holds at any orbit angle) and a crimson
 * shockwave when a cut is applied. Drag on empty space to orbit; Shift/Ctrl + wheel, or the buttons, to zoom.
 */
export function CyberScene({ pulseKey, accent, reduced }: { pulseKey: number; accent: string; reduced: boolean }) {
  const host = useRef<HTMLDivElement>(null)
  const api = useRef<SceneApi | null>(null)
  // AppShell owns a backdrop slot beneath the sidebar, header and page content
  const [slot, setSlot] = useState<HTMLElement | null>(null)
  useEffect(() => { setSlot(document.getElementById('cyber-scene-slot')) }, [])

  useEffect(() => {
    const el = host.current
    if (!el || !slot) return
    let renderer: THREE.WebGLRenderer
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'low-power' })
    } catch {
      el.dataset.fail = '1' // no WebGL: the CSS grid behind the page still renders
      return
    }
    renderer.outputColorSpace = THREE.LinearSRGBColorSpace
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2))
    renderer.setClearColor(0x030712, 0)
    el.appendChild(renderer.domElement)

    const scene = new THREE.Scene()
    scene.fog = new THREE.FogExp2(0x030712, 0.0045)
    const camera = new THREE.PerspectiveCamera(55, 1, 0.1, 700)
    scene.add(camera)

    const accentColor = new THREE.Color(accent)
    const alertColor = new THREE.Color(0xff0055)
    let isReduced = reduced

    // core: wireframe icosahedra + tori
    const core = new THREE.Group()
    scene.add(core)
    const wireMat = new THREE.MeshBasicMaterial({ color: accentColor, wireframe: true, transparent: true, opacity: 0.28 })
    const innerMat = new THREE.MeshBasicMaterial({ color: 0x2e86ff, wireframe: true, transparent: true, opacity: 0.35 })
    const torusMat = new THREE.MeshBasicMaterial({ color: accentColor, wireframe: true, transparent: true, opacity: 0.14 })
    const ico = new THREE.Mesh(new THREE.IcosahedronGeometry(15, 2), wireMat)
    const inner = new THREE.Mesh(new THREE.IcosahedronGeometry(8, 1), innerMat)
    const torus = new THREE.Mesh(new THREE.TorusGeometry(30, 0.5, 6, 96), torusMat)
    const torus2 = new THREE.Mesh(new THREE.TorusGeometry(40, 0.4, 6, 120), torusMat)
    torus.rotation.x = Math.PI / 2.4
    torus2.rotation.y = Math.PI / 2.8
    const nodePts = new THREE.Points(
      new THREE.IcosahedronGeometry(15, 2),
      new THREE.PointsMaterial({ color: 0xffffff, size: 0.55, transparent: true, opacity: 0.8, depthWrite: false }),
    )
    core.add(ico, inner, torus, torus2, nodePts)

    // particles in camera space
    const COUNT = 1800
    const pos = new Float32Array(COUNT * 3)
    const col = new Float32Array(COUNT * 3)
    const spd = new Float32Array(COUNT)
    const palette = [new THREE.Color(0x00f0ff), new THREE.Color(0x2e86ff), new THREE.Color(0xa65bff), new THREE.Color(0xff0055)]
    const respawn = (i: number, far: boolean) => {
      pos[i * 3] = (Math.random() - 0.5) * 260
      pos[i * 3 + 1] = (Math.random() - 0.5) * 180
      pos[i * 3 + 2] = far ? -320 : -320 + Math.random() * 340
    }
    for (let i = 0; i < COUNT; i++) {
      respawn(i, false)
      spd[i] = 0.25 + Math.random() * 0.9
      const c = palette[Math.random() < 0.04 ? 3 : Math.floor(Math.random() * 3)]
      col.set([c.r, c.g, c.b], i * 3)
    }
    const geo = new THREE.BufferGeometry()
    const posAttr = new THREE.BufferAttribute(pos, 3)
    geo.setAttribute('position', posAttr)
    geo.setAttribute('color', new THREE.BufferAttribute(col, 3))
    const spriteCanvas = document.createElement('canvas')
    spriteCanvas.width = spriteCanvas.height = 32
    const sx = spriteCanvas.getContext('2d')
    if (sx) {
      const gr = sx.createRadialGradient(16, 16, 0, 16, 16, 16)
      gr.addColorStop(0, 'rgba(255,255,255,1)')
      gr.addColorStop(0.4, 'rgba(255,255,255,0.5)')
      gr.addColorStop(1, 'rgba(255,255,255,0)')
      sx.fillStyle = gr
      sx.fillRect(0, 0, 32, 32)
    }
    const sprite = new THREE.CanvasTexture(spriteCanvas)
    const pm = new THREE.PointsMaterial({ size: 1.9, map: sprite, vertexColors: true, transparent: true, opacity: 0.85, depthWrite: false, blending: THREE.AdditiveBlending })
    const field = new THREE.Points(geo, pm)
    field.frustumCulled = false
    camera.add(field)

    // shockwave pool
    const waves = Array.from({ length: 3 }, () => {
      const m = new THREE.Mesh(
        new THREE.RingGeometry(0.97, 1, 96),
        new THREE.MeshBasicMaterial({ color: 0xff0055, transparent: true, opacity: 0, side: THREE.DoubleSide, blending: THREE.AdditiveBlending, depthWrite: false }),
      )
      m.rotation.x = Math.PI / 2.2
      m.visible = false
      core.add(m)
      return { m, t: -1 }
    })
    let alert = 0

    // orbit camera
    const o = { th: 0.5, ph: 1.28, r: 100, tth: 0.5, tph: 1.28, tr: 100, drag: false, x: 0, y: 0 }
    const place = () => {
      camera.position.set(o.r * Math.sin(o.ph) * Math.sin(o.th), o.r * Math.cos(o.ph), o.r * Math.sin(o.ph) * Math.cos(o.th))
      camera.lookAt(0, 0, 0)
    }
    // The canvas sits behind the page, so orbit input comes from the window and only counts
    // when the pointer is over empty space inside <main> (not a panel, button, link or the header).
    const BLOCK = '.cy-panel, .cy-kpis, .cy-auto, .cy-foot, .cy-orbit-hud, button, a, input, select, textarea, [role="button"], [role="log"]'
    const emptySpace = (t: EventTarget | null) => t instanceof Element && !!t.closest('main') && !t.closest(BLOCK)
    let pointerId = -1
    const down = (e: PointerEvent) => {
      if (!emptySpace(e.target)) return
      o.drag = true
      pointerId = e.pointerId
      o.x = e.clientX
      o.y = e.clientY
    }
    const move = (e: PointerEvent) => {
      if (!o.drag || e.pointerId !== pointerId) return
      o.tth -= (e.clientX - o.x) * 0.006
      o.tph = Math.max(0.25, Math.min(Math.PI - 0.25, o.tph - (e.clientY - o.y) * 0.006))
      o.x = e.clientX
      o.y = e.clientY
    }
    const up = () => { o.drag = false }
    const wheel = (e: WheelEvent) => {
      if (!(e.shiftKey || e.ctrlKey || e.metaKey) || !emptySpace(e.target)) return // plain wheel keeps scrolling the page
      e.preventDefault()
      o.tr = Math.max(45, Math.min(170, o.tr * (1 + e.deltaY * 0.0012)))
    }
    window.addEventListener('pointerdown', down)
    window.addEventListener('pointermove', move)
    window.addEventListener('pointerup', up)
    window.addEventListener('pointercancel', up)
    window.addEventListener('wheel', wheel, { passive: false })

    api.current = {
      pulse: () => {
        alert = 1
        waves.forEach((w, i) => { w.t = -i * 0.22 })
      },
      zoom: (k) => { o.tr = Math.max(45, Math.min(170, o.tr * k)) },
      home: () => { o.tth = 0.5; o.tph = 1.28; o.tr = 100 },
      setAccent: (hex) => { accentColor.set(hex) },
      setReduced: (v) => { isReduced = v },
    }

    const resize = () => {
      const w = el.clientWidth || window.innerWidth
      const h = el.clientHeight || window.innerHeight
      renderer.setSize(w, h)
      camera.aspect = w / h
      camera.updateProjectionMatrix()
    }
    resize()
    const ro = new ResizeObserver(resize)
    ro.observe(el)

    const tint = new THREE.Color()
    let raf = 0
    let last = performance.now()
    const loop = (now: number) => {
      raf = requestAnimationFrame(loop)
      if (document.hidden) { last = now; return }
      const dt = Math.min(0.05, (now - last) / 1000)
      last = now
      const k = isReduced ? 0 : 1
      o.th += (o.tth - o.th) * 0.08
      o.ph += (o.tph - o.ph) * 0.08
      o.r += (o.tr - o.r) * 0.08
      if (!o.drag) o.tth += 0.045 * dt * k
      place()
      ico.rotation.y += 0.12 * dt * k
      ico.rotation.x += 0.04 * dt * k
      inner.rotation.y -= 0.25 * dt * k
      inner.rotation.z += 0.1 * dt * k
      torus.rotation.z += 0.18 * dt * k
      torus2.rotation.x -= 0.1 * dt * k
      torus2.rotation.z += 0.06 * dt * k
      alert = Math.max(0, alert - dt * 0.6)
      wireMat.color.copy(tint.copy(accentColor).lerp(alertColor, alert))
      torusMat.color.copy(tint.copy(accentColor).lerp(alertColor, alert * 0.8))
      for (const w of waves) {
        if (w.t === -1) continue
        w.t += dt
        if (w.t < 0) continue
        const p = w.t / 1.8
        if (p >= 1) { w.m.visible = false; w.t = -1; continue }
        w.m.visible = true
        w.m.scale.setScalar(6 + p * 80)
        ;(w.m.material as THREE.MeshBasicMaterial).opacity = 0.85 * (1 - p) * (1 - p)
      }
      if (k) {
        const boost = alert > 0 ? 1.8 : 1
        for (let i = 0; i < COUNT; i++) {
          pos[i * 3 + 2] += spd[i] * dt * 60 * boost
          if (pos[i * 3 + 2] > 25) respawn(i, true)
        }
        posAttr.needsUpdate = true
      }
      renderer.render(scene, camera)
    }
    raf = requestAnimationFrame(loop)

    return () => {
      cancelAnimationFrame(raf)
      api.current = null
      ro.disconnect()
      window.removeEventListener('pointerdown', down)
      window.removeEventListener('pointermove', move)
      window.removeEventListener('pointerup', up)
      window.removeEventListener('pointercancel', up)
      window.removeEventListener('wheel', wheel)
      scene.traverse((n) => {
        const mesh = n as THREE.Mesh
        mesh.geometry?.dispose()
        const m = mesh.material as THREE.Material | THREE.Material[] | undefined
        if (Array.isArray(m)) m.forEach((x) => x.dispose())
        else m?.dispose()
      })
      sprite.dispose()
      renderer.dispose()
      renderer.domElement.remove()
    }
    // the scene is created once; accent and motion are pushed in through `api`
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [slot])

  useEffect(() => { api.current?.setAccent(accent) }, [accent])
  useEffect(() => { api.current?.setReduced(reduced) }, [reduced])
  useEffect(() => { if (pulseKey > 0) api.current?.pulse() }, [pulseKey])

  if (!slot) return null
  return (
    <>
      {createPortal(<div ref={host} className="cy-scene" aria-hidden="true" />, slot)}
      {createPortal(
        <div className="cy-orbit-hud" role="group" aria-label="3D camera">
          <span className="cy-orbit-hint">DRAG · ORBIT &nbsp; SHIFT+WHEEL · ZOOM</span>
          <button type="button" aria-label="Zoom in" onClick={() => api.current?.zoom(0.82)}>+</button>
          <button type="button" aria-label="Zoom out" onClick={() => api.current?.zoom(1.22)}>−</button>
          <button type="button" aria-label="Reset camera" onClick={() => api.current?.home()}>⟲</button>
        </div>,
        document.body,
      )}
    </>
  )
}
