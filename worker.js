const CACHE_TTL_SECONDS = 1800; // 30 minutes
const FETCH_TIMEOUT_MS = 8000;
const DEFAULT_ALLOWED_ORIGIN = 'https://your-domain.com'; // Replace with your site origin, or '*' for local testing
const MIN_VALID_TS = Date.UTC(2000, 0, 1);

const TZ_OFFSETS = {
  UTC: '+0000', GMT: '+0000', UT: '+0000', Z: '+0000',
  WET: '+0000', WEST: '+0100', BST: '+0100',
  CET: '+0100', CEST: '+0200',
  EET: '+0200', EEST: '+0300', MSK: '+0300',
  AST: '-0400', ADT: '-0300',
  EST: '-0500', EDT: '-0400',
  CST: '-0600', CDT: '-0500',
  MST: '-0700', MDT: '-0600',
  PST: '-0800', PDT: '-0700',
  IST: '+0530', JST: '+0900', KST: '+0900',
  AEST: '+1000', AEDT: '+1100',
  NZST: '+1200', NZDT: '+1300',
};

const SOURCES = [
  // News
  { id: '1', name: 'The Hacker News', kind: 'news', url: 'https://feeds.feedburner.com/TheHackersNews' },
  { id: '2', name: 'BleepingComputer', kind: 'news', url: 'https://www.bleepingcomputer.com/feed/' },
  { id: '3', name: 'SecurityWeek', kind: 'news', url: 'https://www.securityweek.com/feed/' },
  { id: '4', name: 'The Record', kind: 'news', url: 'https://therecord.media/feed' },
  { id: '5', name: 'Dark Reading', kind: 'news', url: 'https://www.darkreading.com/rss.xml' },
  { id: '6', name: 'Krebs on Security', kind: 'news', url: 'https://krebsonsecurity.com/feed/' },

  // Threat Intel
  { id: '7', name: 'Microsoft Security Blog', kind: 'intel', url: 'https://www.microsoft.com/en-us/security/blog/feed/' },
  { id: '8', name: 'CrowdStrike Blog', kind: 'intel', url: 'https://www.crowdstrike.com/en-us/blog/feed' },
  { id: '9', name: 'Unit 42', kind: 'intel', url: 'https://unit42.paloaltonetworks.com/feed/' },
  { id: '10', name: 'Cisco Talos', kind: 'intel', url: 'https://blog.talosintelligence.com/rss/' },
  { id: '11', name: 'SANS ISC', kind: 'intel', url: 'https://isc.sans.edu/rssfeed_full.xml' },
  { id: '12', name: 'ESET WeLiveSecurity', kind: 'intel', url: 'https://www.welivesecurity.com/en/rss/feed/' },
  { id: '13', name: 'Kaspersky Securelist', kind: 'intel', url: 'https://securelist.com/feed/' },
  { id: '17', name: 'Google Threat Intelligence', kind: 'intel', url: 'https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/' },
  { id: '19', name: 'GreyNoise Threat Briefs', kind: 'intel', url: 'https://www.greynoise.io/blog/rss.xml' },
  { id: '21', name: 'Huntress', kind: 'intel', url: 'https://www.huntress.com/blog/rss.xml' },

  // Vulnerabilities
  {
    id: '14',
    name: 'CISA Known Exploited Vulnerabilities',
    kind: 'vuln',
    type: 'kev',
    url: 'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json',
    fallbackUrl: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  },
  { id: '15', name: 'CERT-EU Advisories', kind: 'vuln', url: 'https://cert.europa.eu/publications/security-advisories-rss' },
  { id: '16', name: 'watchTowr Labs', kind: 'vuln', url: 'https://labs.watchtowr.com/rss/' },
  { id: '18', name: 'Google Project Zero', kind: 'vuln', url: 'https://googleprojectzero.blogspot.com/feeds/posts/default?alt=rss' },
  { id: '20', name: 'Horizon3.ai', kind: 'vuln', url: 'https://www.horizon3.ai/feed/' },
  { id: '22', name: 'Zero Day Initiative', kind: 'vuln', url: 'https://www.zerodayinitiative.com/rss/published/' },
];

export default {
  async fetch(request, env, ctx) {
    const allowedOrigin = env?.ALLOWED_ORIGIN || DEFAULT_ALLOWED_ORIGIN;
    const corsHeaders = {
      'Access-Control-Allow-Origin': allowedOrigin,
      'Access-Control-Allow-Methods': 'GET, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
    };

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (request.method !== 'GET') {
      return new Response('Method Not Allowed', { status: 405, headers: corsHeaders });
    }

    // Use a normalized cache key so query params can't bypass the edge cache
    const cache = caches.default;
    const cacheKey = new Request(new URL('/v2/threatfeed', request.url).toString(), { method: 'GET' });

    const cachedResponse = await cache.match(cacheKey);
    if (cachedResponse) {
      const resp = new Response(cachedResponse.body, cachedResponse);
      resp.headers.set('X-Cache', 'HIT');
      return resp;
    }

    const payload = await buildFeedPayload();
    const response = new Response(JSON.stringify(payload), {
      status: 200,
      headers: {
        ...corsHeaders,
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': `public, max-age=300, s-maxage=${CACHE_TTL_SECONDS}`,
        'X-Cache': 'MISS',
      },
    });

    ctx.waitUntil(cache.put(cacheKey, response.clone()));
    return response;
  },
};

async function buildFeedPayload() {
  const articles = [];
  let kevEntries = [];
  let kevSet = [];
  const sourceStatus = {};

  const results = await Promise.allSettled(
    SOURCES.map(async (source) => {
      if (source.type === 'kev') {
        const kev = await fetchCisaKev(source);
        return { source, kev };
      }
      const items = await fetchRssFeed(source);
      return { source, items };
    })
  );

  for (let i = 0; i < results.length; i++) {
    const source = SOURCES[i];
    const res = results[i];

    if (res.status === 'fulfilled') {
      if (source.type === 'kev') {
        kevEntries = res.value.kev.recentKev;
        kevSet = res.value.kev.fullSet;
        articles.push(...res.value.kev.feedItems);
        sourceStatus[source.id] = { status: 'ok', count: kevEntries.length, error: '' };
      } else {
        articles.push(...res.value.items);
        sourceStatus[source.id] = { status: 'ok', count: res.value.items.length, error: '' };
      }
    } else {
      sourceStatus[source.id] = {
        status: 'error',
        count: 0,
        error: res.reason?.message || 'Fetch failed',
      };
    }
  }

  return {
    lastFetched: Date.now(),
    articles: deduplicateArticles(articles).slice(0, 450),
    kevEntries,
    kevSet,
    sourceStatus,
  };
}

async function fetchText(url) {
  const res = await fetch(url, {
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    headers: {
      'User-Agent': 'ThreatFeed-Worker/1.0',
      'Accept': 'application/rss+xml, application/atom+xml, application/xml, text/xml, application/json, */*',
    },
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.text();
}

async function fetchCisaKev(source) {
  let raw;
  try {
    raw = await fetchText(source.url);
  } catch {
    raw = await fetchText(source.fallbackUrl);
  }

  const data = JSON.parse(raw);
  const vulns = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [];
  const fullSet = [];
  const cutoff = Date.now() - 30 * 24 * 60 * 60 * 1000;
  const recentKev = [];
  const feedItems = [];

  for (const v of vulns) {
    if (!v.cveID) continue;
    const cve = v.cveID.toUpperCase();
    fullSet.push(cve);

    const addedDate = new Date((v.dateAdded || '') + 'T12:00:00Z');
    if (!isNaN(addedDate) && addedDate.getTime() >= cutoff) {
      recentKev.push({
        cveID: cve,
        vendorProject: v.vendorProject || '',
        product: v.product || '',
        vulnerabilityName: v.vulnerabilityName || '',
        dateAdded: v.dateAdded || '',
        dueDate: v.dueDate || '',
        shortDescription: v.shortDescription || '',
        timestamp: addedDate.getTime(),
      });

      feedItems.push({
        id: `kev-${cve}`,
        sourceId: source.id,
        sourceName: source.name,
        kind: 'vuln',
        title: `${cve}: ${v.vulnerabilityName || `${v.vendorProject} ${v.product}`}`,
        link: `https://nvd.nist.gov/vuln/detail/${cve}`,
        summary: truncate(v.shortDescription || `${v.vendorProject} ${v.product} — Due ${v.dueDate}`, 280),
        timestamp: addedDate.getTime(),
        cves: [cve],
        isKevItem: true,
      });
    }
  }

  recentKev.sort((a, b) => b.timestamp - a.timestamp);
  return { fullSet, recentKev, feedItems };
}

function parseFeedDate(raw) {
  if (!raw) return null;
  let str = decodeEntities(raw).replace(/\s+/g, ' ').trim();
  if (!str) return null;

  // Normalize trailing timezone abbreviations (e.g. CET, CEST) to numeric offsets
  // because V8's Date.parse() returns NaN for non-US named timezones.
  str = str.replace(/\s+([A-Z]{1,5})$/, (match, tz) =>
    TZ_OFFSETS[tz] ? ` ${TZ_OFFSETS[tz]}` : match
  );

  const ts = Date.parse(str);
  if (!Number.isFinite(ts) || ts < MIN_VALID_TS) return null;
  if (ts > Date.now() + 24 * 60 * 60 * 1000) return null;

  return ts;
}

async function fetchRssFeed(source) {
  const xml = await fetchText(source.url);
  const items = [];

  // RSS <item> blocks
  const rssBlocks = xml.match(/<item\b[\s\S]*?<\/item>/gi) || [];
  if (rssBlocks.length > 0) {
    for (const block of rssBlocks) {
      const title = cleanText(extractTag(block, 'title'));
      const link = decodeEntities(extractTag(block, 'link')).trim();
      const desc = cleanText(extractTag(block, 'description') || extractTag(block, 'content:encoded'));
      const pubDate =
        extractTag(block, 'pubDate') ||
        extractTag(block, 'dc:date') ||
        extractTag(block, 'published') ||
        extractTag(block, 'updated');
      const ts = parseFeedDate(pubDate);

      if (title && link && ts !== null) {
        items.push({
          id: `${source.id}-${link}`,
          sourceId: source.id,
          sourceName: source.name,
          kind: source.kind,
          title,
          link,
          summary: truncate(desc, 280),
          timestamp: ts,
          cves: extractCVEs(`${title} ${desc}`),
        });
      }
    }
    return items;
  }

  // Atom <entry> blocks
  const atomBlocks = xml.match(/<entry\b[\s\S]*?<\/entry>/gi) || [];
  for (const block of atomBlocks) {
    const title = cleanText(extractTag(block, 'title'));
    const linkMatch =
      block.match(/<link[^>]*rel=["']alternate["'][^>]*href=["']([^"']+)["']/i) ||
      block.match(/<link[^>]*href=["']([^"']+)["']/i);
    const link = decodeEntities(linkMatch ? linkMatch[1] : extractTag(block, 'link')).trim();
    const desc = cleanText(extractTag(block, 'summary') || extractTag(block, 'content'));
    const pubDate =
      extractTag(block, 'published') ||
      extractTag(block, 'updated') ||
      extractTag(block, 'pubDate') ||
      extractTag(block, 'dc:date');
    const ts = parseFeedDate(pubDate);

    if (title && link && ts !== null) {
      items.push({
        id: `${source.id}-${link}`,
        sourceId: source.id,
        sourceName: source.name,
        kind: source.kind,
        title,
        link,
        summary: truncate(desc, 280),
        timestamp: ts,
        cves: extractCVEs(`${title} ${desc}`),
      });
    }
  }

  if (!items.length) throw new Error('No items parsed');
  return items;
}

function extractTag(xml, tag) {
  const rx = new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)<\\/${tag}>`, 'i');
  const m = xml.match(rx);
  if (!m) return '';
  return m[1].replace(/^<!\[CDATA\[([\s\S]*?)\]\]>$/i, '$1').trim();
}

function decodeEntities(str) {
  if (!str) return '';
  return str
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
}

function cleanText(str) {
  return decodeEntities(str)
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function truncate(str, max = 280) {
  if (!str || str.length <= max) return str;
  return str.slice(0, max).replace(/\s+\S*$/, '') + '…';
}

function extractCVEs(text) {
  const matches = text.match(/\bCVE-\d{4}-\d{4,7}\b/gi);
  return matches ? [...new Set(matches.map((m) => m.toUpperCase()))] : [];
}

function deduplicateArticles(articles) {
  const seenUrls = new Set();
  const seenTitles = new Set();
  const unique = [];

  for (const item of articles) {
    const normUrl = (item.link || '').replace(/\/+$/, '').toLowerCase();
    const normTitle = `${item.sourceId}::${(item.title || '').toLowerCase().replace(/[^a-z0-9]/g, '')}`;
    if (normUrl && seenUrls.has(normUrl)) continue;
    if (seenTitles.has(normTitle)) continue;
    if (normUrl) seenUrls.add(normUrl);
    seenTitles.add(normTitle);
    unique.push(item);
  }

  unique.sort((a, b) => b.timestamp - a.timestamp);
  return unique;
}
