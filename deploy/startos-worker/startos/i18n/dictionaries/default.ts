export const DEFAULT_LANG = 'en_US'

const dict = {
  // main
  'Starting Bitcoin Audit Worker': 0,
  'Worker API': 1,
  'Static + RAG worker ready': 2,
  'Worker RAG index error': 3,
  'Building historical bug index...': 4,
  'Starting Bitcoin Audit Worker...': 5,

  // configureWorker
  'Configure Worker': 6,
  'Set the default upstream git URL, RAG top-K limit, and historical bug triage confidence threshold.': 7,
  'Default Upstream Git URL': 8,
  'HTTPS git repository URL used as the default clone source.': 9,
  'Default RAG Top-K Matches': 10,
  'Maximum historical bug matches returned per /v1/analyze request (1 to 20).': 11,
  'RAG Triage Min Confidence': 12,
  'Minimum triage confidence threshold when indexing bugs.jsonl (0.0 to 1.0).': 13,
  'Default Upstream Git URL must be a valid https:// URL.': 14,
  'Worker Configuration Updated': 15,
  'Worker settings saved.': 16,

  // checkHealth
  'Check Worker Health & Index': 17,
  'Query live /v1/health status including RAG index readiness, indexed bug count, embedder model, and clone status.': 18,
  'Worker Health & Index': 19,
  'Worker is ready.': 20,
  'Worker is not ready yet.': 21,

  // rebuildIndex
  'Rebuild Historical Bug Index': 22,
  'Trigger an atomic rebuild of the FAISS vector index from the bundled historical bug dataset via POST /v1/reindex.': 23,
  'Historical Bug Index Rebuild': 24,
  'Triggered FAISS index rebuild via /v1/reindex.': 25,

  // rotateApiKey
  'Rotate Worker API Key': 26,
  'Generate a fresh 64-hex Bearer token, update public/credentials.json atomically, and refresh the bridge interface.': 27,
  'Dependent services such as Bitcoin Review Bot must be restarted to load the new Bearer token.': 28,
  'Worker API Key Rotated': 29,
  'Generated a new Bearer token and updated public/credentials.json atomically. Restart dependent services if already running.': 30,
} as const

/**
 * Plumbing. DO NOT EDIT.
 */
export type I18nKey = keyof typeof dict
export type LangDict = Record<(typeof dict)[I18nKey], string>
export default dict
