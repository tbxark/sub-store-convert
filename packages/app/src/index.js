import { Hono } from 'hono'
import { env } from 'hono/adapter'
import { timingSafeEqual } from 'hono/utils/buffer'
import { convert } from "@sub-store-convert/core"

const MAX_URLS = 10

const app = new Hono()

/**
 * Validate and deduplicate a `|` separated URL list
 * @param {string} input - Raw `url` query parameter
 * @returns {{urls?: string[], error?: string}} Normalized URLs or an error message
 */
function parseUrls(input) {
    const urls = new Set()
    for (const item of input.split('|')) {
        const value = item.trim()
        if (!value) continue
        let parsed
        try {
            parsed = new URL(value)
        } catch {
            return { error: 'Invalid url' }
        }
        // Bun's fetch also accepts file://, which would expose local files
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
            return { error: 'Only http and https urls are allowed' }
        }
        // The fragment is never sent, so it must not defeat deduplication
        parsed.hash = ''
        urls.add(parsed.href)
    }
    if (urls.size === 0) return { error: 'Missing target or url' }
    if (urls.size > MAX_URLS) return { error: `Too many urls, at most ${MAX_URLS} are allowed` }
    return { urls: [...urls] }
}

app.get('/', (c) => {
    return c.redirect('https://github.com/tbxark/sub-store-convert', 302)
})

app.get('/sub', async (c) => {
    const opts = c.req.query()
    const { TOKEN } = env(c)
    if (TOKEN && !(await timingSafeEqual(opts.token ?? '', TOKEN))) {
        return c.text('Unauthorized', 401)
    }
    delete opts.token
    const target = opts.target
    const url = opts.url
    if (!target || !url) {
        return c.text('Missing target or url', 400)
    }
    const { urls, error } = parseUrls(url)
    if (error) {
        return c.text(error, 400)
    }
    delete opts.target
    delete opts.url
    try {
        for (const key in opts) {
            const val = opts[key]
            if (typeof val !== 'string') continue
            if (val === 'true') {
                opts[key] = true
            } else if (val === 'false') {
                opts[key] = false
            } else if (val !== '' && val.trim() !== '' && !isNaN(val)) {
                opts[key] = Number(val)
            }
        }
        const res = await convert(urls.join('|'), target, opts, {
            userAgent: c.req.header('user-agent')
        })
        return c.text(res, 200)
    } catch (e) {
        const msg = e instanceof Error ? e.message : String(e)
        return c.text(msg, 500)
    }
})

export default app
