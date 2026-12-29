import parsersImport from  './vendors/Sub-Store/backend/src/core/proxy-utils/parsers/index.js'
import produceImport from './vendors/Sub-Store/backend/src/core/proxy-utils/producers/index.js'
import preprocessorsImport from './vendors/Sub-Store/backend/src/core/proxy-utils/preprocessors/index.js'

export const parsers = parsersImport;
export const produce = produceImport;
export const preprocessors = preprocessorsImport;

const FETCH_TIMEOUT_MS = 10_000
const MAX_RESPONSE_BYTES = 10 * 1024 * 1024

/**
 * Read a response body as text, aborting once it exceeds the size limit
 * @param {Response} response - Fetch response
 * @param {number} maxBytes - Maximum (decompressed) body size
 * @returns {Promise<string>} Response text
 */
async function readTextWithLimit(response, maxBytes) {
    if (!response.body) return ''
    const reader = response.body.getReader()
    const decoder = new TextDecoder()
    let size = 0
    let text = ''
    while (true) {
        const { done, value } = await reader.read()
        if (done) return text + decoder.decode()
        size += value.byteLength
        if (size > maxBytes) {
            reader.cancel().catch(() => {})
            throw new Error(`Response exceeds ${maxBytes} bytes`)
        }
        text += decoder.decode(value, { stream: true })
    }
}

/**
 * Find and load the producer for the target format
 * @param {string} target - Target format name
 * @returns {Object|null} Producer object or null
 */
export function loadProducer(target) {
    const targetLower = target.toLowerCase()
    for (const key of Object.keys(produce)) {
        if (key.toLowerCase() === targetLower) {
            return produce[key]
        }
    }
    return null
}

/**
 * Load and preprocess proxy data from remote URL
 * @param {string} url - Remote subscription URL
 * @param {Object} [requestOptions] - Request options
 * @param {string} [requestOptions.userAgent] - User-Agent to send; the runtime default is used when omitted
 * @returns {Promise<string[]>} Array of processed proxy lines
 */
export async function loadRemoteData(url, { userAgent } = {}) {
    try {
        const response = await fetch(url, {
            headers: userAgent ? { 'User-Agent': userAgent } : {},
            // Covers both the response headers and the body
            signal: AbortSignal.timeout(FETCH_TIMEOUT_MS)
        })
        const raw = await readTextWithLimit(response, MAX_RESPONSE_BYTES)
        
        for (const preprocessor of preprocessors) {
            try {
                if (preprocessor.test(raw)) {
                    return preprocessor.parse(raw)
                        .split('\n')
                        .map(line => line.trim())
                        .filter(line => line.length > 0)
                }
            } catch (error) {
                console.error('Preprocessor error:', error)
            }
        }
        return []
    } catch (error) {
        console.error('Failed to load remote data:', error)
        return []
    }
}

/**
 * Try to parse proxy line using specified parser
 * @param {Object} parser - Parser object
 * @param {string} line - Proxy configuration line
 * @returns {Object|null} Parsed proxy object or null
 */
export function tryParseProxy(parser, line) {
    try {
        if (parser.test(line)) {
            return parser.parse(line)
        }
    } catch {
        // skip unsupported / malformed line
    }
    return null
}

/**
 * Build proxy server object
 * @param {Object} proxy - Raw proxy object
 * @param {Object} opts - Additional options
 * @returns {Object} Merged proxy object
 */
export function buildProxyServer(proxy, opts) {
    const server = { ...proxy, ...opts }
    if (server.name) {
        server.name = server.name.trim()
    }
    return server
}

/**
 * Parse proxy line list
 * @param {string[]} lines - Array of proxy configuration lines
 * @param {Object} opts - Additional options
 * @returns {Object[]} Array of proxy objects
 */
export function parseProxyLines(lines, opts) {
    const proxyList = []
    let lastParser = null

    for (const line of lines) {
        if (line.length === 0) continue

        let proxy = null

        // Prefer using the last successful parser
        if (lastParser) {
            proxy = tryParseProxy(lastParser, line)
            if (proxy) {
                proxyList.push(buildProxyServer(proxy, opts))
                continue
            }
        }

        // Iterate through all parsers to try parsing
        for (const parser of parsers) {
            proxy = tryParseProxy(parser, line)
            if (proxy) {
                proxyList.push(buildProxyServer(proxy, opts))
                lastParser = parser
                break
            }
        }
    }

    return proxyList
}

/**
 * Generate target format using producer
 * @param {Object} producer - Producer object
 * @param {Object[]} proxyList - Array of proxy objects
 * @returns {string} Generated configuration text
 */
export function produceOutput(producer, proxyList) {
    if (producer.type === 'ALL') {
        return producer.produce(proxyList)
    }

    const results = []
    for (const proxy of proxyList) {
        try {
            results.push(producer.produce(proxy, proxy.type))
        } catch {
            // skip proxies the target producer does not support
        }
    }
    return results.join('\n')
}

/**
 * Convert subscription URL to target format
 * @param {string} url - Subscription URL (supports multiple URLs separated by |)
 * @param {string} target - Target format
 * @param {Object} opts - Additional options
 * @param {Object} [requestOptions] - Request options, see loadRemoteData
 * @returns {Promise<string>} Converted configuration text
 */
export async function convert(url, target, opts = {}, requestOptions = {}) {
    const producer = loadProducer(target)
    if (!producer) {
        throw new Error(`Unknown target: ${target}`)
    }

    // Load all subscription URLs in parallel
    const urls = url.split('|')
    const allLines = await Promise.all(urls.map(item => loadRemoteData(item, requestOptions)))
    const lines = allLines.flat()

    // Parse proxy list
    const proxyList = parseProxyLines(lines, opts)

    // Generate target format output
    return produceOutput(producer, proxyList)
}