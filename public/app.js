// Small behaviours shared by every page. Everything still works as plain links and forms without it.
const menu = document.querySelector('.menu-button')
menu?.addEventListener('click', () => menu.setAttribute('aria-expanded', String(document.getElementById('menu').classList.toggle('open'))))

async function copy(text) {
  try { await navigator.clipboard.writeText(text); return true } catch {
    // Browsers only allow the clipboard on https, so fall back for people on a home network.
    const box = Object.assign(document.createElement('textarea'), { value: text })
    document.body.append(box); box.select()
    const ok = document.execCommand('copy'); box.remove(); return ok
  }
}
document.addEventListener('click', async (e) => {
  const b = e.target.closest('[data-copy]')
  if (!b) return
  const label = b.textContent
  b.textContent = (await copy(b.dataset.copy)) ? 'Copied' : 'Press Ctrl+C'
  setTimeout(() => { b.textContent = label }, 1500)
})
document.addEventListener('submit', (e) => {
  const f = e.target
  if (f.dataset.sure && !f.dataset.asked) {
    e.preventDefault()
    const d = document.createElement('dialog')
    const p = Object.assign(document.createElement('p'), { textContent: f.dataset.sure })
    const yes = Object.assign(document.createElement('button'), { className: 'button bad', textContent: e.submitter?.textContent.trim() || 'Yes' })
    const no = Object.assign(document.createElement('button'), { className: 'button line', textContent: 'Cancel' })
    const row = Object.assign(document.createElement('div'), { className: 'actions' })
    row.append(yes, no); d.append(p, row); document.body.append(d)
    no.onclick = () => d.close(); d.onclose = () => d.remove()
    yes.onclick = () => { f.dataset.asked = '1'; d.close(); f.requestSubmit(e.submitter) }
    d.showModal(); return
  }
  const b = e.submitter
  if (b && !f.dataset.stay) setTimeout(() => { b.disabled = true; setTimeout(() => { b.disabled = false }, 6000) })
})
for (const s of document.querySelectorAll('select[data-go]')) s.addEventListener('change', () => s.form.requestSubmit())
// Times are typed in the visitor's own time zone and sent as UTC.
for (const i of document.querySelectorAll('input[data-utc]')) {
  if (i.dataset.utc) { const d = new Date(i.dataset.utc); i.value = new Date(d - d.getTimezoneOffset() * 6e4).toISOString().slice(0, 16) }
  i.form.addEventListener('formdata', (e) => { if (i.value) e.formData.set(i.name, new Date(i.value).toISOString()) })
}
// Pages that are waiting for something reload themselves, unless someone is typing.
const wait = document.querySelector('[data-refresh]')
if (wait) setInterval(() => { if (!document.activeElement?.matches('input')) location.reload() }, wait.dataset.refresh * 1000)
