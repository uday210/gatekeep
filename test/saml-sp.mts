// Tiny fake SAML SP for e2e tests: build AuthnRequests and verify responses like a real SP would.
import { readFileSync } from 'node:fs';
import { deflateRawSync } from 'node:zlib';
import { DOMParser } from '@xmldom/xmldom';
import { SignedXml } from 'xml-crypto';
const [cmd, ...a] = process.argv.slice(2);
const req = (id: string, issuer: string, acs: string) =>
  `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${id}" Version="2.0" IssueInstant="${new Date().toISOString()}" AssertionConsumerServiceURL="${acs}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"><saml:Issuer>${issuer}</saml:Issuer></samlp:AuthnRequest>`;
if (cmd === 'redirect') console.log(encodeURIComponent(deflateRawSync(Buffer.from(req(a[0]!, a[1]!, a[2]!))).toString('base64')));
else if (cmd === 'post') console.log(Buffer.from(req(a[0]!, a[1]!, a[2]!)).toString('base64'));
else if (cmd === 'verify') {
  // args: htmlFile metadataFile expectedAudience expectedAcs
  const html = readFileSync(a[0]!, 'utf8');
  const md = readFileSync(a[1]!, 'utf8');
  const cert = md.match(/<ds:X509Certificate>([^<]+)</)![1]!;
  const pem = `-----BEGIN CERTIFICATE-----\n${cert.match(/.{1,64}/g)!.join('\n')}\n-----END CERTIFICATE-----\n`;
  const action = html.match(/<form method="post" action="([^"]+)"/)?.[1]?.replace(/&amp;/g, '&');
  const b64 = html.match(/name="SAMLResponse" value="([^"]+)"/)?.[1];
  const relay = html.match(/name="RelayState" value="([^"]*)"/)?.[1]?.replace(/&amp;/g, '&') ?? null;
  if (!b64) { console.log(JSON.stringify({ ok: false, error: 'no SAMLResponse' })); process.exit(0); }
  const xml = Buffer.from(b64, 'base64').toString('utf8');
  const doc = new DOMParser().parseFromString(xml, 'text/xml');
  const NS = 'urn:oasis:names:tc:SAML:2.0:assertion';
  const check = (el: any) => {
    const sig = Array.from(el.childNodes as any[]).find((n) => n.localName === 'Signature');
    if (!sig) return false;
    const sx = new SignedXml({ publicCert: pem, getCertFromKeyInfo: () => null });
    sx.loadSignature(sig);
    try { return sx.checkSignature(xml) && sx.getReferences()[0]!.uri === `#${el.getAttribute('ID')}`; } catch { return false; }
  };
  const resp = doc.documentElement!;
  const asr = doc.getElementsByTagNameNS(NS, 'Assertion')[0] as any;
  const t = (name: string) => (asr?.getElementsByTagNameNS(NS, name)[0] as any);
  const attrs: Record<string, string> = {};
  for (const at of Array.from((asr?.getElementsByTagNameNS(NS, 'Attribute') ?? []) as any[])) attrs[at.getAttribute('Name')] = at.getElementsByTagNameNS(NS, 'AttributeValue')[0]?.textContent;
  const scd = t('SubjectConfirmationData');
  const cond = t('Conditions');
  const now = Date.now();
  console.log(JSON.stringify({
    ok: true,
    action,
    relay,
    status: resp.getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:protocol', 'StatusCode')[0]?.getAttribute('Value'),
    responseSigned: check(resp),
    assertionSigned: asr ? check(asr) : false,
    destination: resp.getAttribute('Destination'),
    inResponseTo: resp.getAttribute('InResponseTo'),
    scdInResponseTo: scd?.getAttribute('InResponseTo') ?? null,
    recipient: scd?.getAttribute('Recipient'),
    audience: t('Audience')?.textContent,
    nameId: t('NameID')?.textContent,
    nameIdFormat: t('NameID')?.getAttribute('Format'),
    timeOk: cond ? Date.parse(cond.getAttribute('NotBefore')) <= now && now < Date.parse(cond.getAttribute('NotOnOrAfter')) : false,
    issuer: t('Issuer')?.textContent,
    attrs,
  }));
}
