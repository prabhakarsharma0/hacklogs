# HackLogs motion system

The motion layer is progressively enhanced and shared across the production HTML pages.

## Libraries and where they are used

- **Lenis 1.3.30** — smooth desktop wheel scrolling on fine-pointer devices. Native scrolling remains enabled on mobile and whenever the library cannot load.
- **GSAP 3.15 + ScrollTrigger** — entrance sequencing for section headings, tool cards, research cards and page content; staggered card reveals; hero heading entrance; continuous field-notes ticker.
- **Vanta.NET 0.5.24 + Three.js r134** — subtle animated network-node background behind the homepage hero only. It is disabled on mobile, reduced-motion and Save-Data contexts.
- **React Bits** — the site is static HTML, not React. No React Bits component source is copied or bundled. Small native CSS/JavaScript interactions (pointer spotlight and card hover response) use similar design ideas without importing a React runtime or porting component packages.

## Accessibility and performance

- prefers-reduced-motion: reduce disables the animation runtime and Vanta canvas.
- Mobile retains native scroll; Vanta is desktop-only.
- Save-Data disables the animation runtime.
- If a CDN or animation library fails, page content remains visible and normal browser scrolling continues.
- Vanta is loaded only on the homepage and only for capable desktop contexts.
- Animation assets are loaded from pinned CDN versions rather than copied into the repository.

## Source projects

- https://github.com/darkroomengineering/lenis
- https://github.com/greensock/GSAP
- https://github.com/tengbao/vanta
- https://github.com/DavidHDev/react-bits

React Bits is distributed under MIT + Commons Clause. Its components are not redistributed or ported into this static site; the implementation uses original, small native effects instead.
