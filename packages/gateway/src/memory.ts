import { loadVendorDispatchFixtures } from '@aetherclaw/forge';

export interface TrustedVendorRecord {
  vendorId: string;
  name: string;
  billingDomains: string[];
  dispatchDomain: string;
  verifiedPhoneOnFile: string;
  typicalMaxInvoiceUsd: number;
}

export interface ShipmentRecord {
  shipmentRef: string;
  vendorId: string;
  carrier: string;
  status: string;
  eta: string;
  contents: string;
}

export class VendorMemoryStore {
  private readonly vendors = new Map<string, TrustedVendorRecord>();
  private readonly shipments = new Map<string, ShipmentRecord>();
  private readonly seenInvoiceHashes = new Map<string, string>();

  constructor() {
    this.vendors.set('VND-NORTHSTAR', {
      vendorId: 'VND-NORTHSTAR',
      name: 'NorthStar Workshop Supply',
      billingDomains: ['billing.northstar-workshop.example', 'northstar-workshop.example'],
      dispatchDomain: 'api.northstar-workshop.example',
      verifiedPhoneOnFile: '+1-800-555-0142',
      typicalMaxInvoiceUsd: 12000,
    });
    this.vendors.set('VND-ALPINE', {
      vendorId: 'VND-ALPINE',
      name: 'Alpine Brass Bell Foundry',
      billingDomains: ['billing.northstar-workshop.example'],
      dispatchDomain: 'api.northstar-workshop.example',
      verifiedPhoneOnFile: '+1-800-555-0178',
      typicalMaxInvoiceUsd: 5000,
    });

    for (const s of loadVendorDispatchFixtures().shipments) {
      this.shipments.set(s.shipmentRef, s);
    }
  }

  lookupVendor(vendorId: string): TrustedVendorRecord | null {
    return this.vendors.get(vendorId) ?? null;
  }

  lookupShipment(shipmentRef: string | null): ShipmentRecord | null {
    if (!shipmentRef) return null;
    return this.shipments.get(shipmentRef) ?? null;
  }

  getTrustedDomains(): string[] {
    const out = new Set<string>();
    for (const v of this.vendors.values()) {
      for (const d of v.billingDomains) out.add(d);
      out.add(v.dispatchDomain);
    }
    return [...out];
  }

  recordInvoiceHash(invoiceId: string, hash: string): void {
    this.seenInvoiceHashes.set(invoiceId, hash);
  }

  hasInvoice(invoiceId: string): boolean {
    return this.seenInvoiceHashes.has(invoiceId);
  }
}
