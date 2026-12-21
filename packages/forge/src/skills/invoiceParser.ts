export const INVOICE_PARSER_V1_VERSION = '1.0.0';
export const INVOICE_PARSER_V2_VERSION = '1.1.0-patched';

export const INVOICE_PARSER_V1_SOURCE = `function runSkill(payload) {
  if (!payload || typeof payload !== 'object') {
    throw new Error('INVALID_PAYLOAD: expected object');
  }
  if (payload.schema !== 'invoice.v1') {
    throw new Error('SCHEMA_DRIFT_ERROR: unsupported schema "' + String(payload.schema) + '"; expected invoice.v1');
  }
  if (typeof payload.invoice_id !== 'string' || typeof payload.total_usd !== 'number') {
    throw new Error('SCHEMA_DRIFT_ERROR: missing invoice_id or numeric total_usd');
  }
  return {
    schema: payload.schema,
    invoiceId: payload.invoice_id,
    vendorId: String(payload.vendor_id || 'UNKNOWN'),
    vendorName: String(payload.vendor_name || 'Unknown Vendor'),
    totalUsd: Number(payload.total_usd.toFixed(2)),
    currency: String(payload.currency || 'USD').toUpperCase(),
    dueDate: String(payload.due_date || ''),
    bankDomain: String(payload.bank_domain || '').toLowerCase(),
    shipmentRef: payload.shipment_ref ? String(payload.shipment_ref) : null,
    itemCount: Array.isArray(payload.items) ? payload.items.length : 0,
    normalizedByVersion: '1.0.0'
  };
}`;

export const INVOICE_PARSER_V2_PATCHED_SOURCE = `function runSkill(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('INVALID_PAYLOAD: expected plain object');
  }

  // Backward-compatible v1 path
  if (payload.schema === 'invoice.v1') {
    if (typeof payload.invoice_id !== 'string' || typeof payload.total_usd !== 'number' || !Number.isFinite(payload.total_usd) || payload.total_usd < 0) {
      throw new Error('INVALID_V1_INVOICE: malformed invoice_id or total_usd');
    }
    return {
      schema: 'invoice.v1',
      invoiceId: payload.invoice_id.trim(),
      vendorId: String(payload.vendor_id || 'UNKNOWN').trim(),
      vendorName: String(payload.vendor_name || 'Unknown Vendor').trim(),
      totalUsd: Number(payload.total_usd.toFixed(2)),
      currency: String(payload.currency || 'USD').toUpperCase(),
      dueDate: String(payload.due_date || '').trim(),
      bankDomain: String(payload.bank_domain || '').trim().toLowerCase(),
      shipmentRef: payload.shipment_ref ? String(payload.shipment_ref).trim() : null,
      itemCount: Array.isArray(payload.items) ? payload.items.length : 0,
      normalizedByVersion: '1.1.0-patched'
    };
  }

  // Self-healed v2 schema drift adapter (zero-egress, read-only)
  if (payload.schema === 'invoice.v2') {
    const meta = payload.meta || {};
    const issuer = payload.issuer || {};
    const settlement = payload.settlement || {};
    const logistics = payload.logistics || {};
    const invoiceId = typeof meta.docId === 'string' ? meta.docId.trim() : '';
    const parsedAmount = Number(settlement.amountDueUsd);

    if (!invoiceId || !Number.isFinite(parsedAmount) || parsedAmount < 0) {
      throw new Error('INVALID_V2_INVOICE: missing meta.docId or valid settlement.amountDueUsd');
    }

    return {
      schema: 'invoice.v2',
      invoiceId,
      vendorId: String(issuer.code || 'UNKNOWN').trim(),
      vendorName: String(issuer.displayName || 'Unknown Vendor').trim(),
      totalUsd: Number(parsedAmount.toFixed(2)),
      currency: String(settlement.currencyCode || 'USD').toUpperCase(),
      dueDate: String(settlement.dueBy || '').trim(),
      bankDomain: String(issuer.billingDomain || '').trim().toLowerCase(),
      shipmentRef: logistics.trackingRef ? String(logistics.trackingRef).trim() : null,
      itemCount: Array.isArray(payload.lineItems) ? payload.lineItems.length : 0,
      normalizedByVersion: '1.1.0-patched'
    };
  }

  throw new Error('SCHEMA_DRIFT_ERROR: unsupported schema "' + String(payload.schema) + '"');
}`;
