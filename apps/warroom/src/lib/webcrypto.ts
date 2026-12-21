export interface BrowserEd25519Session {
  keyId: string;
  publicKeySpkiBase64: string;
  privateKey: CryptoKey;
}

function bytesToBase64(bytes: ArrayBuffer): string {
  const arr = new Uint8Array(bytes);
  let binary = '';
  for (let i = 0; i < arr.length; i++) {
    binary += String.fromCharCode(arr[i]);
  }
  return btoa(binary);
}

/**
 * Generates an ephemeral Operator Ed25519 keypair strictly inside the browser's
 * WebCrypto boundary. The private key is non-exportable and NEVER leaves the browser;
 * only the SPKI public key and detached signature are transmitted to the gateway.
 */
export async function generateBrowserEd25519Keypair(): Promise<BrowserEd25519Session | null> {
  if (typeof window === 'undefined' || !window.crypto?.subtle) return null;
  try {
    const keyPair = (await window.crypto.subtle.generateKey(
      { name: 'Ed25519' },
      false, // non-exportable private key!
      ['sign', 'verify']
    )) as CryptoKeyPair;
    const spki = await window.crypto.subtle.exportKey('spki', keyPair.publicKey);
    const pubBase64 = bytesToBase64(spki);
    const shortId = pubBase64.replace(/[^A-Za-z0-9]/g, '').slice(-8).toLowerCase();
    return {
      keyId: `browser-ed25519-${shortId}`,
      publicKeySpkiBase64: pubBase64,
      privateKey: keyPair.privateKey,
    };
  } catch {
    return null;
  }
}

export async function signWithBrowserEd25519(
  privateKey: CryptoKey,
  canonicalMessage: string
): Promise<string> {
  const encoded = new TextEncoder().encode(canonicalMessage);
  const sig = await window.crypto.subtle.sign({ name: 'Ed25519' }, privateKey, encoded);
  return bytesToBase64(sig);
}
