import { createPublicKey, randomBytes, verify as cryptoVerify } from 'node:crypto';
import { inflateRawSync } from 'node:zlib';
import { DOMParser, type Element } from '@xmldom/xmldom';
import { SignedXml } from 'xml-crypto';
import type { SamlKey } from './keys.js';

export const NS = {
  protocol: 'urn:oasis:names:tc:SAML:2.0:protocol',
  assertion: 'urn:oasis:names:tc:SAML:2.0:assertion',
  metadata: 'urn:oasis:names:tc:SAML:2.0:metadata',
  ds: 'http://www.w3.org/2000/09/xmldsig#',
};
export const BINDING = {
  redirect: 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect',
  post: 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST',
};
export const NAMEID = {
  unspecified: 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified',
  email: 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
  persistent: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
  transient: 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient',
};
const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
const SHA256 = 'http://www.w3.org/2001/04/xmlenc#sha256';
const EXC_C14N = 'http://www.w3.org/2001/10/xml-exc-c14n#';
const ENVELOPED = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';

export class SamlError extends Error {}

const x = (s: unknown) =>
  String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' })[c]!);
const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, 'Z');
export const newId = () => `_${randomBytes(20).toString('hex')}`;
const certToPem = (b64: string) => `-----BEGIN CERTIFICATE-----\n${b64.replace(/\s+/g, '').replace(/(.{64})/g, '$1\n').replace(/\n$/, '')}\n-----END CERTIFICATE-----\n`;

/** Normalizes a pasted certificate (PEM or bare base64) to PEM; throws if it isn't a usable X.509 cert. */
export function normalizeCert(input: string): string {
  const b64 = input.replace(/-----(BEGIN|END) CERTIFICATE-----/g, '').replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/=]{100,}$/.test(b64)) throw new SamlError("That doesn't look like an X.509 certificate.");
  const pem = certToPem(b64);
  createPublicKey(pem); // throws on garbage
  return pem;
}

function parseXml(xml: string) {
  if (/<!DOCTYPE|<!ENTITY/i.test(xml)) throw new SamlError('DTDs are not allowed.');
  let failed: string | undefined;
  const doc = new DOMParser({
    onError: (level, msg) => {
      if (level !== 'warning') failed = msg;
    },
  }).parseFromString(xml, 'text/xml');
  if (failed || !doc?.documentElement) throw new SamlError('Malformed XML.');
  return doc;
}

export type AuthnRequest = {
  id: string;
  issuer: string;
  acsUrl: string | null;
  protocolBinding: string | null;
  forceAuthn: boolean;
  isPassive: boolean;
  nameIdFormat: string | null;
  signed: boolean;
};

const MAX_REQUEST_BYTES = 64 * 1024;

/** Decodes the SAMLRequest parameter for the given binding into XML text. */
export function decodeRequest(samlRequest: string, binding: 'redirect' | 'post'): string {
  const buf = Buffer.from(samlRequest, 'base64');
  if (buf.length === 0 || buf.length > MAX_REQUEST_BYTES) throw new SamlError('SAMLRequest is empty or too large.');
  if (binding === 'post') return buf.toString('utf8');
  try {
    return inflateRawSync(buf, { maxOutputLength: MAX_REQUEST_BYTES }).toString('utf8');
  } catch {
    throw new SamlError('SAMLRequest could not be inflated.');
  }
}

/**
 * Parses and authenticates an AuthnRequest.
 * - Redirect binding: if `redirectSig` is present it's verified over the raw query string (SAML bindings §3.4.4.1).
 * - POST binding: an enveloped <ds:Signature> must reference the root element.
 * When `spCertPem` is set and `requireSigned` is true, unsigned requests are rejected.
 */
export function parseAuthnRequest(
  xml: string,
  opts: {
    binding: 'redirect' | 'post';
    spCertPem?: string | null;
    requireSigned: boolean;
    /** Raw (still URL-encoded) query parameters, Redirect binding only. */
    redirectSig?: { samlRequest: string; relayState?: string; sigAlg: string; signature: string } | null;
  },
): AuthnRequest {
  const doc = parseXml(xml);
  const root = doc.documentElement!;
  if (root.localName !== 'AuthnRequest' || root.namespaceURI !== NS.protocol) throw new SamlError('Not a SAML AuthnRequest.');
  const id = root.getAttribute('ID') ?? '';
  if (!/^[A-Za-z_][\w.-]{0,255}$/.test(id)) throw new SamlError('AuthnRequest has no valid ID.');
  if (root.getAttribute('Version') !== '2.0') throw new SamlError('Only SAML 2.0 is supported.');

  let signed = false;
  if (opts.binding === 'redirect' && opts.redirectSig) {
    if (!opts.spCertPem) throw new SamlError('The request is signed but no service provider certificate is configured.');
    const algs: Record<string, string> = { [RSA_SHA256]: 'sha256', 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512': 'sha512' };
    const alg = algs[decodeURIComponent(opts.redirectSig.sigAlg)];
    if (!alg) throw new SamlError('Unsupported signature algorithm (use RSA-SHA256).');
    const r = opts.redirectSig;
    const data = `SAMLRequest=${r.samlRequest}${r.relayState !== undefined ? `&RelayState=${r.relayState}` : ''}&SigAlg=${r.sigAlg}`;
    const ok = cryptoVerify(alg, Buffer.from(data), opts.spCertPem, Buffer.from(decodeURIComponent(r.signature), 'base64'));
    if (!ok) throw new SamlError('AuthnRequest signature is invalid.');
    signed = true;
  } else if (opts.binding === 'post') {
    const sigs = Array.from(root.childNodes).filter((n) => (n as Element).localName === 'Signature' && (n as Element).namespaceURI === NS.ds) as Element[];
    if (sigs.length > 1) throw new SamlError('Multiple signatures.');
    if (sigs.length === 1) {
      if (!opts.spCertPem) throw new SamlError('The request is signed but no service provider certificate is configured.');
      const sx = new SignedXml({ publicCert: opts.spCertPem, getCertFromKeyInfo: () => null });
      sx.loadSignature(sigs[0]! as unknown as Node);
      let ok = false;
      try {
        ok = sx.checkSignature(xml);
      } catch {
        ok = false;
      }
      const ref = sx.getReferences()[0];
      if (!ok || sx.getReferences().length !== 1 || ref?.uri !== `#${id}`) throw new SamlError('AuthnRequest signature is invalid.');
      signed = true;
    }
  }
  if (opts.requireSigned && !signed) throw new SamlError('This application requires signed AuthnRequests.');

  const child = (ns: string, name: string) =>
    Array.from(root.childNodes).find((n) => (n as Element).localName === name && (n as Element).namespaceURI === ns) as Element | undefined;
  const issuer = child(NS.assertion, 'Issuer')?.textContent?.trim() ?? '';
  if (!issuer) throw new SamlError('AuthnRequest has no Issuer.');
  return {
    id,
    issuer,
    acsUrl: root.getAttribute('AssertionConsumerServiceURL') || null,
    protocolBinding: root.getAttribute('ProtocolBinding') || null,
    forceAuthn: root.getAttribute('ForceAuthn') === 'true',
    isPassive: root.getAttribute('IsPassive') === 'true',
    nameIdFormat: child(NS.protocol, 'NameIDPolicy')?.getAttribute('Format') || null,
    signed,
  };
}

export type ResponseInput = {
  idpEntityId: string;
  spEntityId: string;
  acsUrl: string;
  inResponseTo?: string | null;
  nameId: string;
  nameIdFormat: string;
  sessionIndex: string;
  authnInstant: Date;
  mfa: boolean;
  attributes: Record<string, string | string[]>;
  signAssertion: boolean;
  signResponse: boolean;
  key: SamlKey;
  /** Overridable for tests. */
  now?: Date;
  status?: { code: string; message?: string };
};

const SUCCESS = 'urn:oasis:names:tc:SAML:2.0:status:Success';
const SKEW_MS = 60_000;
const LIFETIME_MS = 5 * 60_000;

function sign(xml: string, key: SamlKey, refId: string, issuerXpath: string) {
  const sx = new SignedXml({
    privateKey: key.privateKeyPem,
    publicCert: key.certPem,
    signatureAlgorithm: RSA_SHA256,
    canonicalizationAlgorithm: EXC_C14N,
  });
  sx.addReference({ xpath: `//*[@ID='${refId}']`, transforms: [ENVELOPED, EXC_C14N], digestAlgorithm: SHA256 });
  sx.computeSignature(xml, { prefix: 'ds', location: { reference: issuerXpath, action: 'after' } });
  return sx.getSignedXml();
}

/** Builds a SAML 2.0 <Response> (base64-ready XML string) with a signed assertion and/or signed response. */
export function buildResponse(i: ResponseInput): string {
  const now = i.now ?? new Date();
  const notBefore = iso(new Date(now.getTime() - SKEW_MS));
  const notOnOrAfter = iso(new Date(now.getTime() + LIFETIME_MS));
  const responseId = newId();
  const assertionId = newId();
  const irt = i.inResponseTo ? ` InResponseTo="${x(i.inResponseTo)}"` : '';
  const status = i.status ?? { code: SUCCESS };

  const attrs = Object.entries(i.attributes).filter(([, v]) => (Array.isArray(v) ? v.length : v !== ''));
  const attrXml = attrs.length
    ? `<saml:AttributeStatement>${attrs
        .map(([name, v]) => {
          const fmt = /^(urn:|https?:\/\/)/.test(name) ? 'urn:oasis:names:tc:SAML:2.0:attrname-format:uri' : 'urn:oasis:names:tc:SAML:2.0:attrname-format:basic';
          const vals = (Array.isArray(v) ? v : [v]).map((val) => `<saml:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">${x(val)}</saml:AttributeValue>`);
          return `<saml:Attribute Name="${x(name)}" NameFormat="${fmt}">${vals.join('')}</saml:Attribute>`;
        })
        .join('')}</saml:AttributeStatement>`
    : '';

  let assertion = '';
  if (status.code === SUCCESS) {
    assertion =
      `<saml:Assertion xmlns:saml="${NS.assertion}" ID="${assertionId}" Version="2.0" IssueInstant="${iso(now)}">` +
      `<saml:Issuer>${x(i.idpEntityId)}</saml:Issuer>` +
      `<saml:Subject><saml:NameID Format="${x(i.nameIdFormat)}">${x(i.nameId)}</saml:NameID>` +
      `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData${irt} NotOnOrAfter="${notOnOrAfter}" Recipient="${x(i.acsUrl)}"/></saml:SubjectConfirmation></saml:Subject>` +
      `<saml:Conditions NotBefore="${notBefore}" NotOnOrAfter="${notOnOrAfter}"><saml:AudienceRestriction><saml:Audience>${x(i.spEntityId)}</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
      `<saml:AuthnStatement AuthnInstant="${iso(i.authnInstant)}" SessionIndex="${x(i.sessionIndex)}"><saml:AuthnContext><saml:AuthnContextClassRef>${
        i.mfa ? 'urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorUnregistered' : 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport'
      }</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>` +
      attrXml +
      `</saml:Assertion>`;
    if (i.signAssertion) assertion = sign(assertion, i.key, assertionId, "/*[local-name()='Assertion']/*[local-name()='Issuer']");
  }

  let response =
    `<samlp:Response xmlns:samlp="${NS.protocol}" xmlns:saml="${NS.assertion}" ID="${responseId}" Version="2.0" IssueInstant="${iso(now)}" Destination="${x(i.acsUrl)}"${irt}>` +
    `<saml:Issuer>${x(i.idpEntityId)}</saml:Issuer>` +
    `<samlp:Status><samlp:StatusCode Value="${x(status.code)}"/>${status.message ? `<samlp:StatusMessage>${x(status.message)}</samlp:StatusMessage>` : ''}</samlp:Status>` +
    assertion +
    `</samlp:Response>`;
  if (i.signResponse || status.code !== SUCCESS) response = sign(response, i.key, responseId, "/*[local-name()='Response']/*[local-name()='Issuer']");
  return response;
}

export const STATUS = {
  success: SUCCESS,
  requester: 'urn:oasis:names:tc:SAML:2.0:status:Requester',
  noPassive: 'urn:oasis:names:tc:SAML:2.0:status:NoPassive',
  requestDenied: 'urn:oasis:names:tc:SAML:2.0:status:RequestDenied',
};

/** IdP metadata for one application. */
export function idpMetadata(o: { entityId: string; ssoUrl: string; key: SamlKey; nameIdFormats: string[] }) {
  return (
    `<?xml version="1.0" encoding="UTF-8"?>\n` +
    `<md:EntityDescriptor xmlns:md="${NS.metadata}" xmlns:ds="${NS.ds}" entityID="${x(o.entityId)}">` +
    `<md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="${NS.protocol}">` +
    `<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${o.key.certB64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>` +
    o.nameIdFormats.map((f) => `<md:NameIDFormat>${x(f)}</md:NameIDFormat>`).join('') +
    `<md:SingleSignOnService Binding="${BINDING.redirect}" Location="${x(o.ssoUrl)}"/>` +
    `<md:SingleSignOnService Binding="${BINDING.post}" Location="${x(o.ssoUrl)}"/>` +
    `</md:IDPSSODescriptor></md:EntityDescriptor>\n`
  );
}

/** Reads entityID, ACS (HTTP-POST) and signing cert from pasted SP metadata. */
export function parseSpMetadata(xml: string): { entityId: string; acsUrl: string | null; certPem: string | null; wantsSignedAssertions: boolean } {
  const doc = parseXml(xml);
  const root = doc.documentElement!;
  const ed = root.localName === 'EntityDescriptor' ? root : (root.getElementsByTagNameNS(NS.metadata, 'EntityDescriptor')[0] as Element | undefined);
  if (!ed) throw new SamlError('No EntityDescriptor found in the metadata.');
  const entityId = ed.getAttribute('entityID') ?? '';
  if (!entityId) throw new SamlError('Metadata has no entityID.');
  const sp = ed.getElementsByTagNameNS(NS.metadata, 'SPSSODescriptor')[0] as Element | undefined;
  if (!sp) throw new SamlError('Metadata has no SPSSODescriptor (is this IdP metadata?).');
  const acs = Array.from(sp.getElementsByTagNameNS(NS.metadata, 'AssertionConsumerService')) as Element[];
  const post = acs.filter((a) => a.getAttribute('Binding') === BINDING.post);
  const chosen = post.find((a) => a.getAttribute('isDefault') === 'true') ?? post.sort((a, b) => Number(a.getAttribute('index') ?? 0) - Number(b.getAttribute('index') ?? 0))[0];
  let certPem: string | null = null;
  for (const kd of Array.from(sp.getElementsByTagNameNS(NS.metadata, 'KeyDescriptor')) as Element[]) {
    if (kd.getAttribute('use') && kd.getAttribute('use') !== 'signing') continue;
    const c = kd.getElementsByTagNameNS(NS.ds, 'X509Certificate')[0]?.textContent;
    if (c) {
      certPem = normalizeCert(c);
      break;
    }
  }
  return { entityId, acsUrl: chosen?.getAttribute('Location') ?? null, certPem, wantsSignedAssertions: sp.getAttribute('WantAssertionsSigned') === 'true' };
}
