import assert from 'node:assert/strict'
import { once } from 'node:events'
import { readdirSync, readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { join, relative, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createMarkdownProcessor } from '@astrojs/markdown-remark'
import { check, LinkState } from 'linkinator'

const site = new URL('https://calghar.github.io/HARIS/')
const readmeBase = new URL('https://github.com/calghar/HARIS/blob/main/README.md')
const repoAssets = new URL('assets/', readmeBase)
const dist = fileURLToPath(new URL('../dist/', import.meta.url))
const assetDir = fileURLToPath(new URL('../../assets/', import.meta.url))
const readme = new URL('../../README.md', import.meta.url)
const host = '127.0.0.1'

function listFiles(root) {
  return new Set(
    readdirSync(root, { recursive: true, withFileTypes: true })
      .filter((entry) => entry.isFile())
      .map((entry) => relative(root, join(entry.parentPath, entry.name)).split(sep).join('/')),
  )
}

function decodePath(pathname) {
  try {
    return decodeURIComponent(pathname)
  } catch (error) {
    if (!(error instanceof URIError)) throw error
  }
}

async function listen(server) {
  await once(server.listen(0, host), 'listening')
  return `http://${host}:${server.address().port}`
}

const files = listFiles(dist)
const pages = [...files].filter((file) => file.endsWith('.html'))
const legacy = pages.filter((file) => file.startsWith('docs/'))
assert.equal(legacy.length, 0, `Unexpected legacy pages: ${legacy.join(', ')}`)

const landing = readFileSync(join(dist, 'index.html'), 'utf8')
assert(landing.includes(`<link rel="canonical" href="${site.href}"`), `Missing canonical URL: ${site}`)
assert(landing.includes('<site-search'), 'Missing site search')
assert(files.has('pagefind/pagefind.js') && files.has('pagefind/pagefind-entry.json'), 'Missing Pagefind index')

const guide = readFileSync(join(dist, 'tutorials/first-look/index.html'), 'utf8')
const sections = [...guide.matchAll(/<span class="large"[^>]*>([^<]+)<\/span>/g)].map((match) => match[1])
assert.deepEqual(sections, ['Getting started', 'Concepts', 'Guides', 'Reference'])

const readmeSource = readFileSync(readme, 'utf8')
assert(!readmeSource.includes('raw.githubusercontent.com/calghar/HARIS/'), 'README must link repository files by relative path')
const markdown = await createMarkdownProcessor({ syntaxHighlight: false })
// Without fileURL, Astro keeps image src attributes instead of image-pipeline placeholders.
const { code } = await markdown.render(readmeSource)
const assets = listFiles(assetDir)
const assetsPath = '/assets/'
const readmePath = '/README.md'
const repoServer = createServer((request, response) => {
  const { pathname } = new URL(request.url, repoAssets)
  if (pathname === readmePath) {
    const base = `<base href="${readmeBase}">`
    return response.writeHead(200, { 'Content-Type': 'text/html' }).end(base + code)
  }
  const asset = pathname.startsWith(assetsPath) && decodePath(pathname.slice(assetsPath.length))
  if (!assets.has(asset)) return response.writeHead(404).end()
  response.writeHead(200, { 'Content-Type': 'application/octet-stream' }).end(readFileSync(join(assetDir, asset)))
})

// Serve the build at its Pages mount point, with exact case on all filesystems.
const siteServer = createServer((request, response) => {
  const { pathname, search } = new URL(request.url, site)
  let file
  if (pathname.startsWith(site.pathname)) {
    file = decodePath(pathname.slice(site.pathname.length))
    if (file === undefined) return response.writeHead(400).end()
    if (pathname.endsWith('/')) file += 'index.html'
  }
  if (pathname === site.pathname.slice(0, -1) || (!files.has(file) && files.has(`${file}/index.html`))) {
    return response.writeHead(301, { Location: `${pathname}/${search}` }).end()
  }
  if (!files.has(file)) return response.writeHead(404).end()
  const type = file.endsWith('.html') ? 'text/html' : file.endsWith('.css') ? 'text/css' : 'application/octet-stream'
  response.writeHead(200, { 'Content-Type': type }).end(readFileSync(join(dist, file)))
})

process.env.no_proxy = [process.env.no_proxy ?? process.env.NO_PROXY, host].filter(Boolean).join(',')
try {
  const [origin, repoOrigin] = await Promise.all([listen(siteServer), listen(repoServer)])
  const path = [...pages, ...[...files].filter((file) => file.endsWith('.css'))].map((file) => {
    const route = file.split('/').map(encodeURIComponent).join('/').replace(/(^|\/)index\.html$/, '$1')
    return `${origin}${site.pathname}${route}`
  })
  const { links, passed } = await check({
    path: [...path, repoOrigin + readmePath],
    checkCss: true,
    checkFragments: true,
    linksToSkip: async (href) =>
      ![origin, site.origin, repoOrigin].includes(new URL(href).origin) && !href.startsWith(repoAssets.href),
    urlRewriteExpressions: [
      { pattern: new RegExp(`^${RegExp.escape(site.origin)}(?=/|$)`), replacement: origin },
      { pattern: new RegExp(`^${RegExp.escape(repoAssets.href)}`), replacement: repoOrigin + assetsPath },
    ],
  })
  if (!passed) {
    for (const { parent, url } of links.filter((link) => link.state === LinkState.BROKEN)) {
      console.error(
        `${parent ?? 'Build output'} → ${url}`
          .replaceAll(origin, site.origin)
          .replaceAll(repoOrigin + assetsPath, repoAssets.href)
          .replaceAll(repoOrigin + readmePath, 'README.md'),
      )
    }
    process.exitCode = 1
  } else {
    console.log(`Checked README and ${pages.length} HTML pages under ${site.pathname}`)
  }
} finally {
  await Promise.all([siteServer[Symbol.asyncDispose](), repoServer[Symbol.asyncDispose]()])
}
