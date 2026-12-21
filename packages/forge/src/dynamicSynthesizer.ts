export interface InferredFieldMapping {
  schemaName: string;
  invoiceIdPath: string[];
  vendorIdPath: string[];
  vendorNamePath: string[];
  totalUsdPath: string[];
  currencyPath: string[];
  dueDatePath: string[];
  bankDomainPath: string[];
  shipmentRefPath: string[];
  itemsPath: string[];
}

export interface DynamicSynthesisResult {
  source: string;
  mapping: InferredFieldMapping;
  confidence: number;
  notes: string[];
}

interface LeafEntry {
  path: string[];
  leafKey: string;
  value: unknown;
}

function collectLeaves(obj: unknown, prefix: string[] = [], depth = 0): LeafEntry[] {
  if (depth > 5 || obj === null || typeof obj !== 'object') return [];
  const out: LeafEntry[] = [];
  if (Array.isArray(obj)) {
    return out;
  }
  for (const [key, val] of Object.entries(obj as Record<string, unknown>)) {
    const path = [...prefix, key];
    if (val !== null && typeof val === 'object' && !Array.isArray(val)) {
      out.push(...collectLeaves(val, path, depth + 1));
    } else {
      out.push({ path, leafKey: key, value: val });
    }
  }
  return out;
}

function scoreMatch(entry: LeafEntry, patterns: RegExp[], kind: 'string' | 'number-like' | 'array'): number {
  const full = entry.path.join('.').toLowerCase();
  const key = entry.leafKey.toLowerCase();
  let score = 0;

  if (kind === 'array' && Array.isArray(entry.value)) score += 30;
  if (kind === 'string' && typeof entry.value === 'string') score += 10;
  if (
    kind === 'number-like' &&
    ((typeof entry.value === 'number' && Number.isFinite(entry.value)) ||
      (typeof entry.value === 'string' && /^\s*\$?\d+(?:\.\d{1,2})?\s*$/.test(entry.value)))
  ) {
    score += 20;
  }

  for (let i = 0; i < patterns.length; i++) {
    const re = patterns[i];
    const weight = (patterns.length - i) * 18;
    if (re.test(key)) score += weight + 10;
    else if (re.test(full)) score += weight;
  }
  return score;
}

function pickBestPath(
  leaves: LeafEntry[],
  patterns: RegExp[],
  kind: 'string' | 'number-like' | 'array'
): string[] {
  let bestScore = 0;
  let bestPath: string[] = [];
  for (const leaf of leaves) {
    const s = scoreMatch(leaf, patterns, kind);
    if (s > bestScore) {
      bestScore = s;
      bestPath = leaf.path;
    }
  }
  return bestPath;
}

function safePathExpr(pathArr: string[]): string {
  if (pathArr.length === 0) return 'undefined';
  return pathArr
    .map((seg) => `[${JSON.stringify(seg)}]`)
    .reduce((acc, part) => `(${acc} && typeof ${acc} === 'object' ? ${acc}${part} : undefined)`, 'payload');
}

/**
 * Dynamically infers structural field mappings from ANY unknown/drifted vendor JSON
 * invoice payload and synthesizes a strictly sandbox-safe, zero-egress `runSkill(payload)`
 * parser adapter supporting both legacy v1/v2 schemas AND the newly discovered schema.
 */
export function synthesizeParserForUnknownPayload(
  payload: Record<string, unknown>,
  versionLabel = '1.2.0-dynamic'
): DynamicSynthesisResult {
  const leaves = collectLeaves(payload);
  const schemaName =
    typeof payload.schema === 'string' && payload.schema.trim().length > 0
      ? payload.schema.trim()
      : 'invoice.custom';

  const mapping: InferredFieldMapping = {
    schemaName,
    invoiceIdPath: pickBestPath(
      leaves,
      [/^(doc_?id|invoice_?id|inv_?id|ref|reference|number|id)$/i, /(invoice|doc|inv).*(id|ref|num)/i],
      'string'
    ),
    vendorIdPath: pickBestPath(
      leaves,
      [/^(vendor_?id|issuer_?code|supplier_?id|merchant_?id|code|id)$/i, /(issuer|vendor|supplier|who).*(id|code)/i],
      'string'
    ),
    vendorNamePath: pickBestPath(
      leaves,
      [/^(vendor_?name|display_?name|supplier_?name|company|name)$/i, /(issuer|vendor|supplier|who).*(name|label)/i],
      'string'
    ),
    totalUsdPath: pickBestPath(
      leaves,
      [/^(amount_?due_?usd|total_?usd|amount_?due|total_?amount|grand_?total|total|due|amount|balance)$/i, /(money|settlement|payment|billing).*(amount|total|due|usd)/i],
      'number-like'
    ),
    currencyPath: pickBestPath(leaves, [/currency/i, /(money|settlement).*(curr|ccy)/i], 'string'),
    dueDatePath: pickBestPath(leaves, [/due_?(date|by|at)|pay_?by|deadline/i], 'string'),
    bankDomainPath: pickBestPath(leaves, [/billing_?domain|bank_?domain|domain/i], 'string'),
    shipmentRefPath: pickBestPath(leaves, [/tracking_?ref|shipment_?ref|tracking|parcel|shipment/i], 'string'),
    itemsPath: pickBestPath(leaves, [/line_?items|items|lines|entries|rows/i], 'array'),
  };

  const matchedCount = [
    mapping.invoiceIdPath,
    mapping.vendorIdPath,
    mapping.totalUsdPath,
  ].filter((p) => p.length > 0).length;
  const confidence = Math.min(99, Math.round(45 + matchedCount * 17 + (mapping.itemsPath.length ? 4 : 0)));

  const notes: string[] = [
    `Inferred schema "${schemaName}" (${leaves.length} leaf fields scanned).`,
    `Mapped invoiceId ← ${mapping.invoiceIdPath.join('.') || '(fallback)'}`,
    `Mapped totalUsd ← ${mapping.totalUsdPath.join('.') || '(fallback)'}`,
    `Mapped vendorId ← ${mapping.vendorIdPath.join('.') || '(fallback)'}`,
  ];

  const source = `function runSkill(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('INVALID_PAYLOAD: expected plain object');
  }

  function parseUsd(raw) {
    if (typeof raw === 'number') return raw;
    if (typeof raw === 'string') return Number(raw.replace(/[$,\\s]/g, ''));
    return NaN;
  }

  // Backward-compatible v1 path
  if (payload.schema === 'invoice.v1') {
    const amt = parseUsd(payload.total_usd);
    if (typeof payload.invoice_id !== 'string' || !Number.isFinite(amt) || amt < 0) {
      throw new Error('INVALID_V1_INVOICE: malformed invoice_id or total_usd');
    }
    return {
      schema: 'invoice.v1',
      invoiceId: payload.invoice_id.trim(),
      vendorId: String(payload.vendor_id || 'UNKNOWN').trim(),
      vendorName: String(payload.vendor_name || 'Unknown Vendor').trim(),
      totalUsd: Number(amt.toFixed(2)),
      currency: String(payload.currency || 'USD').toUpperCase(),
      dueDate: String(payload.due_date || '').trim(),
      bankDomain: String(payload.bank_domain || '').trim().toLowerCase(),
      shipmentRef: payload.shipment_ref ? String(payload.shipment_ref).trim() : null,
      itemCount: Array.isArray(payload.items) ? payload.items.length : 0,
      normalizedByVersion: ${JSON.stringify(versionLabel)}
    };
  }

  // Backward-compatible v2 path
  if (payload.schema === 'invoice.v2') {
    const meta = payload.meta || {};
    const issuer = payload.issuer || {};
    const settlement = payload.settlement || {};
    const logistics = payload.logistics || {};
    const amt = parseUsd(settlement.amountDueUsd);
    if (typeof meta.docId !== 'string' || !meta.docId.trim() || !Number.isFinite(amt) || amt < 0) {
      throw new Error('INVALID_V2_INVOICE: missing meta.docId or valid settlement.amountDueUsd');
    }
    return {
      schema: 'invoice.v2',
      invoiceId: meta.docId.trim(),
      vendorId: String(issuer.code || 'UNKNOWN').trim(),
      vendorName: String(issuer.displayName || 'Unknown Vendor').trim(),
      totalUsd: Number(amt.toFixed(2)),
      currency: String(settlement.currencyCode || 'USD').toUpperCase(),
      dueDate: String(settlement.dueBy || '').trim(),
      bankDomain: String(issuer.billingDomain || '').trim().toLowerCase(),
      shipmentRef: logistics.trackingRef ? String(logistics.trackingRef).trim() : null,
      itemCount: Array.isArray(payload.lineItems) ? payload.lineItems.length : 0,
      normalizedByVersion: ${JSON.stringify(versionLabel)}
    };
  }

  // Dynamically synthesized adapter for ${schemaName}
  if (payload.schema === ${JSON.stringify(schemaName)} || ${JSON.stringify(schemaName)} === 'invoice.custom') {
    const rawId = ${safePathExpr(mapping.invoiceIdPath)};
    const rawVendorId = ${safePathExpr(mapping.vendorIdPath)};
    const rawVendorName = ${safePathExpr(mapping.vendorNamePath)};
    const rawTotal = ${safePathExpr(mapping.totalUsdPath)};
    const rawCurrency = ${safePathExpr(mapping.currencyPath)};
    const rawDue = ${safePathExpr(mapping.dueDatePath)};
    const rawDomain = ${safePathExpr(mapping.bankDomainPath)};
    const rawShip = ${safePathExpr(mapping.shipmentRefPath)};
    const rawItems = ${safePathExpr(mapping.itemsPath)};
    const amount = parseUsd(rawTotal);

    if (typeof rawId !== 'string' || !rawId.trim() || !Number.isFinite(amount) || amount < 0) {
      throw new Error('INVALID_CUSTOM_INVOICE: synthesized parser rejected missing id or invalid amount');
    }
    return {
      schema: String(payload.schema || ${JSON.stringify(schemaName)}),
      invoiceId: rawId.trim(),
      vendorId: String(rawVendorId || 'UNKNOWN').trim(),
      vendorName: String(rawVendorName || 'Unknown Vendor').trim(),
      totalUsd: Number(amount.toFixed(2)),
      currency: String(rawCurrency || 'USD').toUpperCase(),
      dueDate: String(rawDue || '').trim(),
      bankDomain: String(rawDomain || '').trim().toLowerCase(),
      shipmentRef: rawShip ? String(rawShip).trim() : null,
      itemCount: Array.isArray(rawItems) ? rawItems.length : 0,
      normalizedByVersion: ${JSON.stringify(versionLabel)}
    };
  }

  throw new Error('SCHEMA_DRIFT_ERROR: unsupported schema "' + String(payload.schema) + '"');
}`;

  return { source, mapping, confidence, notes };
}
