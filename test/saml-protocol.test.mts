import { generateKeyPairSync, sign as csign } from 'node:crypto';
import { deflateRawSync } from 'node:zlib';
import forge from 'node-forge';
import { SignedXml } from 'xml-crypto';
import { DOMParser } from '@xmldom/xmldom';
import * as P from '../src/saml/protocol.ts';
let pass = 0, fail = 0;
const ok = (n: string, c: boolean) => { c ? pass++ : fail++; console.log(`  ${c ? 'PASS' : 'FAIL'} ${n}`); };
const throws = (n: string, f: () => unknown, re?: RegExp) => { try { f(); ok(n, false); } catch (e) { ok(n, !re || re.test(String((e as Error).message))); } };
function mkCert() {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pem = privateKey.export({ type: 'pkcs1', format: 'pem' }) as string;
  const fk = forge.pki.privateKeyFromPem(pem) as forge.pki.rsa.PrivateKey;
  const c = forge.pki.createCertificate(); c.publicKey = forge.pki.setRsaPublicKey(fk.n, fk.e); c.serialNumber = '01';
  c.validity.notBefore = new Date(); c.validity.notAfter = new Date(Date.now() + 1e10); c.setSubject([{ name: 'commonName', value: 't' }]); c.setIssuer([{ name: 'commonName', value: 't' }]);
  c.sign(fk, forge.md.sha256.create());
  const certPem = forge.pki.certificateToPem(c);
  return { certPem, privateKeyPem: pem, certB64: certPem.replace(/-----[^-]+-----|\s/g, ''), kid: 'k', notAfter: new Date(), fingerprint: '' };
}
const idp = mkCert(), sp = mkCert(), other = mkCert();
const base = { idpEntityId: 'https://idp/t/x/saml/1', spEntityId: 'https://sp', acsUrl: 'https://sp/acs', nameId: 'fed-123', nameIdFormat: P.NAMEID.unspecified, sessionIndex: '_s', authnInstant: new Date(), mfa: true, attributes: { email: 'a@b.c', 'User.Email': 'a@b.c' }, key: idp };

console.log('Response signing');
const verify = (xml: string, cert: string, which: 'Assertion' | 'Response') => {
  const doc = new DOMParser().parseFromString(xml, 'text/xml');
  const el = which === 'Response' ? doc.documentElement! : doc.getElementsByTagNameNS(P.NS.assertion, 'Assertion')[0]!;
  const sig = Array.from(el.childNodes).find((n: any) => n.localName === 'Signature') as any;
  if (!sig) return false;
  const sx = new SignedXml({ publicCert: cert, getCertFromKeyInfo: () => null }); sx.loadSignature(sig);
  try { return sx.checkSignature(xml) && sx.getReferences()[0]!.uri === `#${el.getAttribute('ID')}`; } catch { return false; }
};
const r1 = P.buildResponse({ ...base, inResponseTo: '_req1', signAssertion: true, signResponse: true });
ok('assertion signature verifies with IdP cert', verify(r1, idp.certPem, 'Assertion'));
ok('response signature verifies with IdP cert', verify(r1, idp.certPem, 'Response'));
ok('signature does not verify with another cert', !verify(r1, other.certPem, 'Assertion'));
ok('InResponseTo, Recipient, Audience present', r1.includes('InResponseTo="_req1"') && r1.includes('Recipient="https://sp/acs"') && r1.includes('<saml:Audience>https://sp</saml:Audience>'));
ok('NameID + attributes', r1.includes('>fed-123</saml:NameID>') && r1.includes('Name="User.Email"'));
const tampered = r1.replace('>fed-123<', '>admin<');
ok('tampered NameID fails assertion signature', !verify(tampered, idp.certPem, 'Assertion'));
const r2 = P.buildResponse({ ...base, signAssertion: true, signResponse: false, attributes: { n: '<x&"y>' } });
ok('assertion-only signing: no response signature', verify(r2, idp.certPem, 'Assertion') && !verify(r2, idp.certPem, 'Response'));
{ const d = new DOMParser().parseFromString(r2, 'text/xml'); const v = d.getElementsByTagNameNS(P.NS.assertion, 'AttributeValue');
  ok('attribute values escaped (round-trip, no injected nodes)', v.length === 1 && v[0]!.textContent === '<x&"y>' && v[0]!.childNodes.length === 1); }
const nd = new DOMParser().parseFromString(r1, 'text/xml'); ok('response is well-formed XML', !!nd.documentElement && nd.documentElement.localName === 'Response');

console.log('AuthnRequest parsing');
const req = (extra = '', id = '_abc123') => `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${id}" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" AssertionConsumerServiceURL="https://sp/acs" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"${extra}><saml:Issuer>https://sp</saml:Issuer></samlp:AuthnRequest>`;
const enc = (x: string) => deflateRawSync(Buffer.from(x)).toString('base64');
const a = P.parseAuthnRequest(P.decodeRequest(enc(req()), 'redirect'), { binding: 'redirect', requireSigned: false });
ok('redirect request parsed', a.id === '_abc123' && a.issuer === 'https://sp' && a.acsUrl === 'https://sp/acs' && !a.signed);
throws('DOCTYPE rejected', () => P.parseAuthnRequest('<!DOCTYPE x [<!ENTITY a "b">]>' + req(), { binding: 'post', requireSigned: false }), /DTD/);
throws('non-AuthnRequest rejected', () => P.parseAuthnRequest('<foo/>', { binding: 'post', requireSigned: false }), /Not a SAML/);
throws('unsigned rejected when required', () => P.parseAuthnRequest(req(), { binding: 'post', requireSigned: true, spCertPem: sp.certPem }), /requires signed/);
throws('garbage base64 inflate rejected', () => P.decodeRequest(Buffer.from('notdeflate').toString('base64'), 'redirect'));

// Redirect-binding signature
const sr = encodeURIComponent(enc(req())), rs = encodeURIComponent('/home'), sa = encodeURIComponent('http://www.w3.org/2001/04/xmldsig-more#rsa-sha256');
const signed = `SAMLRequest=${sr}&RelayState=${rs}&SigAlg=${sa}`;
const sig = encodeURIComponent(csign('sha256', Buffer.from(signed), sp.privateKeyPem).toString('base64'));
const ra = P.parseAuthnRequest(P.decodeRequest(decodeURIComponent(sr), 'redirect'), { binding: 'redirect', requireSigned: true, spCertPem: sp.certPem, redirectSig: { samlRequest: sr, relayState: rs, sigAlg: sa, signature: sig } });
ok('redirect signature verified', ra.signed);
throws('redirect signature with wrong cert rejected', () => P.parseAuthnRequest(req(), { binding: 'redirect', requireSigned: true, spCertPem: other.certPem, redirectSig: { samlRequest: sr, relayState: rs, sigAlg: sa, signature: sig } }), /invalid/);
throws('redirect signature over altered RelayState rejected', () => P.parseAuthnRequest(req(), { binding: 'redirect', requireSigned: true, spCertPem: sp.certPem, redirectSig: { samlRequest: sr, relayState: encodeURIComponent('/evil'), sigAlg: sa, signature: sig } }), /invalid/);

// POST-binding embedded signature
const sx = new SignedXml({ privateKey: sp.privateKeyPem, signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256', canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#' });
sx.addReference({ xpath: "//*[@ID='_abc123']", transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', 'http://www.w3.org/2001/10/xml-exc-c14n#'], digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256' });
sx.computeSignature(req(), { prefix: 'ds', location: { reference: "/*/*[local-name()='Issuer']", action: 'after' } });
const signedPost = sx.getSignedXml();
ok('POST signature verified', P.parseAuthnRequest(signedPost, { binding: 'post', requireSigned: true, spCertPem: sp.certPem }).signed);
throws('POST signature wrong cert rejected', () => P.parseAuthnRequest(signedPost, { binding: 'post', requireSigned: true, spCertPem: other.certPem }), /invalid/);
throws('POST tampered issuer rejected', () => P.parseAuthnRequest(signedPost.replace('>https://sp<', '>https://evil<'), { binding: 'post', requireSigned: true, spCertPem: sp.certPem }), /invalid/);
throws('POST tampered ACS rejected', () => P.parseAuthnRequest(signedPost.replace('AssertionConsumerServiceURL="https://sp/acs"', 'AssertionConsumerServiceURL="https://evil/acs"'), { binding: 'post', requireSigned: true, spCertPem: sp.certPem }), /invalid/);

console.log('Metadata');
const md = P.idpMetadata({ entityId: 'https://idp/e', ssoUrl: 'https://idp/sso', key: idp, nameIdFormats: [P.NAMEID.email] });
ok('IdP metadata has cert + SSO', md.includes(idp.certB64) && md.includes('Location="https://idp/sso"'));
const spMd = `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://sp.example"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${sp.certB64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://sp.example/bad" index="0"/><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example/acs" index="1"/></md:SPSSODescriptor></md:EntityDescriptor>`;
const pm = P.parseSpMetadata(spMd);
ok('SP metadata parsed (POST ACS, cert)', pm.entityId === 'https://sp.example' && pm.acsUrl === 'https://sp.example/acs' && !!pm.certPem);
throws('IdP metadata rejected as SP metadata', () => P.parseSpMetadata(md), /SPSSODescriptor/);
console.log(`== ${pass} passed, ${fail} failed`);
