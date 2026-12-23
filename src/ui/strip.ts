/**
 * Exhibit strip, in the shared Crypto Lab layout: underline the exhibit being
 * read. The strip's links are plain anchors in index.html and work without
 * this; it only sets aria-current on the cell whose exhibit has scrolled up to
 * just under the sticky top bar. Targets are looked up on every pass because
 * the live finding card mounts after its RSA check resolves.
 */
export function watchExhibitStrip(): void {
  const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'))
  if (links.length === 0) return
  const target = (link: HTMLAnchorElement | undefined): HTMLElement | null =>
    link ? document.getElementById(link.hash.slice(1)) : null
  let frame = 0
  const mark = (): void => {
    frame = 0
    const line = (document.querySelector('.cl-topbar')?.getBoundingClientRect().bottom ?? 0) + 32
    let current = -1
    links.forEach((link, i) => {
      const t = target(link)
      if (t && t.getBoundingClientRect().top <= line) current = i
    })
    // Past the end of the last exhibit (scope, Further reading and below), no cell is current.
    if (current === links.length - 1 && (target(links[current])?.getBoundingClientRect().bottom ?? 0) < line) current = -1
    links.forEach((link, i) => {
      if (i === current) link.setAttribute('aria-current', 'true')
      else link.removeAttribute('aria-current')
    })
  }
  const schedule = (): void => {
    if (!frame) frame = requestAnimationFrame(mark)
  }
  window.addEventListener('scroll', schedule, { passive: true })
  window.addEventListener('resize', schedule)
  mark()
}
